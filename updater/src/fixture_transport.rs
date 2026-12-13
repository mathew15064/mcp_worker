//! Bounded WSS transport for the loopback-only development control plane.
//! No command dispatch, process mutation or release acceptance is exposed.
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ring::signature::Ed25519KeyPair;
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use tungstenite::{Connector, Message, WebSocket, client::IntoClientRequest, protocol::WebSocketConfig, stream::MaybeTlsStream};

use crate::config::UpdateOrigin;
use crate::lifecycle::Lifecycle;
use crate::recovery::Transaction;
use crate::protocol::{ApprovedFixture, Challenge};
use crate::release::{ReleasePin, VerifiedArtifact};

type Socket = WebSocket<MaybeTlsStream<TcpStream>>;

pub struct FixtureSocket {
    socket: Socket,
    transaction: String,
    artifact_sha256: String,
    target: ReleasePin,
    deadline: Instant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    #[serde(rename = "type")]
    kind: String,
    transaction: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    #[serde(rename = "type")]
    kind: String,
    transaction: String,
    accepted: bool,
}

impl FixtureSocket {
    /// The local fixture pins its TLS CA and release tuple independently.
    /// A public endpoint cannot activate this transport.
    #[allow(deprecated)] // Same ring provider as the existing downloader.
    pub fn connect(
        origin: &UpdateOrigin, roots: RootCertStore,
        approved: &ApprovedFixture, key: &Ed25519KeyPair,
    ) -> io::Result<Self> {

        if roots.is_empty() {
            return Err(invalid("empty fixture TLS roots"));
        }
        let url = url::Url::parse(origin.as_str()).map_err(io::Error::other)?;
        let host: IpAddr = url.host_str().ok_or_else(|| invalid("missing fixture host"))?
            .parse().map_err(|_| invalid("fixture must use loopback IPv4"))?;
        if host != IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) || url.port().is_none() {
            return Err(invalid("fixture must use explicit loopback port"));
        }
        let address = SocketAddr::new(host, url.port().unwrap());
        let deadline = Instant::now() + Duration::from_secs(90);
        let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
        let tls = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().map_err(io::Error::other)?
            .with_root_certificates(roots).with_no_client_auth();
        let request = format!("wss://{address}/fixture/updater/connect").into_client_request().map_err(io::Error::other)?;
        let config = WebSocketConfig::default().max_message_size(Some(4096)).max_frame_size(Some(4096))
            .write_buffer_size(0).max_write_buffer_size(8192);
        let (mut socket, _) = tungstenite::client_tls_with_config(request, tcp, Some(config), Some(Connector::Rustls(Arc::new(tls))))
            .map_err(|_| invalid("fixture WSS handshake failed"))?;
        let challenge: Challenge = receive(&mut socket)?;
        let proof = approved.prove(&challenge, key)?;
        let transaction = challenge.transaction().to_owned();
        let payload = serde_json::to_string(&proof).map_err(io::Error::other)?;
        socket.send(Message::Text(payload.into())).map_err(io::Error::other)?;
        let grant: Grant = receive(&mut socket)?;
        if grant.kind != "maintenance_granted" || grant.transaction != transaction || Instant::now() >= deadline {
            return Err(invalid("maintenance grant differs"));
        }
        Ok(Self { socket, transaction, artifact_sha256: approved.artifact_sha256.clone(), target: approved.target.clone(), deadline })
    }

    /// Journal IDs use the same 128 bits as the authenticated Gateway UUID.
    /// The wire value remains unchanged for report_reconnect.
    pub fn journal_transaction_id(&self) -> String {
        self.transaction.replace('-', "")
    }

    /// Report only a verified live candidate from this exact locked transaction.
    /// A reconnect is observation, never permission to commit trust.
    pub fn report_reconnect(
        mut self,
        verified: &VerifiedArtifact,
        transaction: &Transaction,
        lifecycle: &mut impl Lifecycle,
    ) -> io::Result<()> {

        if Instant::now() >= self.deadline || verified.sha256() != self.artifact_sha256
            || verified.release() != &self.target || verified.filename() != "worker_mcp-linux-amd64" {
            return Err(invalid("fixture artifact or deadline differs"));
        }
        let journal_id = self.journal_transaction_id();
        transaction.validate_local_acceptance(&journal_id, verified, lifecycle)?;
        if Instant::now() >= self.deadline {
            return Err(invalid("fixture deadline expired during local verification"));
        }
        let payload = serde_json::json!({"transaction":self.transaction,"artifact_sha256":verified.sha256()});
        self.socket.send(Message::Text(payload.to_string().into())).map_err(io::Error::other)?;
        let receipt: Receipt = receive(&mut self.socket)?;
        if receipt.kind != "reconnect_observed" || receipt.transaction != self.transaction || receipt.accepted
            || Instant::now() >= self.deadline {
            return Err(invalid("unexpected fixture receipt"));
        }
        transaction.validate_local_acceptance(&journal_id, verified, lifecycle)?;
        if Instant::now() >= self.deadline {
            return Err(invalid("fixture deadline expired during local verification"));
        }
        Ok(())
    }
}

fn receive<T: serde::de::DeserializeOwned>(socket: &mut Socket) -> io::Result<T> {

    let message = socket.read().map_err(io::Error::other)?;
    let Message::Text(text) = message else { return Err(invalid("unexpected fixture message")); };
    if text.len() > 4096 {
        return Err(invalid("oversized fixture message"));
    }
    serde_json::from_str(&text).map_err(io::Error::other)
}

fn invalid(message: &'static str) -> io::Error {

    io::Error::new(ErrorKind::InvalidData, message)
}
