//! Bounded WSS transport for the loopback-only development control plane.
//! No generic command dispatch; signed DEV acceptance is separately authorized.
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ring::signature::Ed25519KeyPair;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize,Serialize};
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
    approval_sha256: String,
    previous_sha256: String,
    peer_sha256: String,
    target_id: String,
    peer_id: String,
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

/// Exact acceptance tuple. Only the authenticated TLS exchange constructs
/// a grant for the transaction core; generic journal/owner-dev paths do not.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedAcceptance {
    #[serde(default,skip_serializing_if="crate::release::ReleaseComponent::is_worker")]
    pub component:crate::release::ReleaseComponent,
    pub transaction:String,
    pub target_id:String,
    pub peer_id:String,
    pub approval_sha256:String,
    pub artifact_sha256:String,
    pub release:ReleasePin,
    pub key_sha256:String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedReceipt {
    #[serde(rename="type")]
    kind:String,
    accepted:bool,
    evidence:SignedAcceptance,
}

impl FixtureSocket {
    /// The local fixture pins its TLS CA and release tuple independently.
    /// A public endpoint cannot activate this transport.
    pub fn connect(
        origin: &UpdateOrigin, roots: RootCertStore,
        approved: &ApprovedFixture, key: &Ed25519KeyPair,
    ) -> io::Result<Self> {
        Self::connect_with_admission_wait(origin,roots,approved,key,Duration::from_secs(5))
    }

    fn connect_with_admission_wait(
        origin:&UpdateOrigin,roots:RootCertStore,approved:&ApprovedFixture,key:&Ed25519KeyPair,
        wait:Duration,
    )->io::Result<Self> {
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
        // Preserve the independently pinned fixture's existing ring TLS provider.
        #[allow(deprecated)]
        let tls = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().map_err(io::Error::other)?
            .with_root_certificates(roots).with_no_client_auth();
        let request = format!("wss://{address}/fixture/updater/connect").into_client_request().map_err(io::Error::other)?;
        let config = WebSocketConfig::default().max_message_size(Some(4096)).max_frame_size(Some(4096))
            .write_buffer_size(0).max_write_buffer_size(8192);
        let (mut socket, _) = tungstenite::client_tls_with_config(request, tcp, Some(config), Some(Connector::Rustls(Arc::new(tls))))
            .map_err(|_| invalid("fixture WSS handshake failed"))?;
        // The TLS handshake remains bounded to five seconds. Only the first
        // application challenge may wait for the preprovisioned MCP admission.
        let MaybeTlsStream::Rustls(stream)=socket.get_ref() else {
            return Err(invalid("fixture TLS required"));
        };
        stream.get_ref().set_read_timeout(Some(wait))?;
        let challenge: Challenge = receive(&mut socket)?;
        let MaybeTlsStream::Rustls(stream)=socket.get_ref() else {
            return Err(invalid("fixture TLS required"));
        };
        stream.get_ref().set_read_timeout(Some(Duration::from_secs(5)))?;
        if Instant::now()>=deadline { return Err(invalid("fixture deadline expired")); }
        let proof = approved.prove(&challenge, key)?;
        let transaction = approved.transaction().to_owned();
        let payload = serde_json::to_string(&proof).map_err(io::Error::other)?;
        socket.send(Message::Text(payload.into())).map_err(io::Error::other)?;
        let grant: Grant = receive(&mut socket)?;
        if grant.kind != "maintenance_granted" || grant.transaction != transaction || Instant::now() >= deadline {
            return Err(invalid("maintenance grant differs"));
        }
        Ok(Self { socket, transaction, artifact_sha256: approved.artifact_sha256().to_owned(),
            approval_sha256: approved.approval_sha256().to_owned(),
            previous_sha256: approved.previous_sha256().to_owned(), peer_sha256: approved.peer_sha256().to_owned(),
            target_id: approved.target_id().to_owned(), peer_id: approved.peer_id().to_owned(),
            target: approved.release().clone(), deadline })
    }

    /// The native owner path proves the locked target enrollment. The peer
    /// signs through its running connection; its key never enters this process.
    #[cfg(target_os = "linux")]
    pub fn connect_owner_dev(
        origin: &UpdateOrigin, roots: RootCertStore, approved: &ApprovedFixture,
        target: &Transaction,
    ) -> io::Result<Self> {
        let key=target.owner_dev_executor_key(approved)?;
        Self::connect_with_admission_wait(origin,roots,approved,&key,Duration::from_secs(60))
    }

    #[cfg(target_os="linux")]
    pub fn connect_signed_dev(
        origin:&UpdateOrigin,roots:RootCertStore,approved:&ApprovedFixture,target:&Transaction,
    )->io::Result<Self> {
        let key=target.signed_executor_key(approved)?;
        Self::connect_with_admission_wait(origin,roots,approved,&key,Duration::from_secs(60))
    }

    /// Journal IDs use the same 128 bits as the authenticated Gateway UUID.
    /// The wire value remains unchanged for report_reconnect.
    pub fn journal_transaction_id(&self) -> String {
        self.transaction.replace('-', "")
    }

    /// Connect the existing signed loopback grant to the paired trial.
    /// The local controller still supplies the two locked installations and
    /// lifecycle adapters. Network data cannot select a path or service.
    /// A missing or invalid receipt triggers the existing target rollback.
    /// The fixture receipt is observation only, not release acceptance.
    #[cfg(target_os = "linux")]
    pub fn apply_paired_trial(
        self,
        target: &Transaction,
        peer: &Transaction,
        peer_sha256: &str,
        peer_lifecycle: &mut impl Lifecycle,
        artifact: &VerifiedArtifact,
        target_lifecycle: &mut impl Lifecycle,
    ) -> io::Result<()> {

        if Instant::now() >= self.deadline
            || artifact.sha256() != self.artifact_sha256
            || artifact.release() != &self.target
            || artifact.filename() != "worker_mcp-linux-amd64"
        {
            return Err(invalid("fixture artifact or deadline differs"));
        }
        let journal_id = self.journal_transaction_id();
        if peer_sha256 != self.peer_sha256 {
            return Err(invalid("approved peer pin differs"));
        }
        target.validate_pair_binding(peer, &journal_id, &self.target_id, &self.peer_id, &self.previous_sha256)?;
        target.apply_paired_fixture(
            crate::recovery::PairedFixturePeer {transaction:peer,sha256:peer_sha256,lifecycle:peer_lifecycle}, &journal_id, artifact,
            target_lifecycle, |_, _, lifecycle| {
                self.report_reconnect(artifact, target, lifecycle)
            },
        )
    }

    /// Signed Worker DEV acceptance is explicit and separate from observing
    /// reconnect. The ordinary owner-managed path never calls this method.
    #[cfg(target_os="linux")]
    pub fn apply_signed_pair_and_accept(
        mut self,target:&Transaction,peer:&Transaction,peer_sha256:&str,
        peer_lifecycle:&mut impl Lifecycle,artifact:&VerifiedArtifact,
        lifecycle:&mut impl Lifecycle,
    )->io::Result<()> {
        if Instant::now()>=self.deadline || artifact.sha256()!=self.artifact_sha256
            || artifact.release()!=&self.target || !matches!(artifact.filename(),"worker_mcp-linux-amd64"|crate::release::UPDATER_ARTIFACT)
            || peer_sha256!=self.peer_sha256 {
            return Err(invalid("signed trial binding differs"));
        }
        let id=self.journal_transaction_id();
        target.validate_pair_binding(peer,&id,&self.target_id,&self.peer_id,&self.previous_sha256)?;
        let mut acceptance=None;
        target.apply_paired_fixture(crate::recovery::PairedFixturePeer {transaction:peer,sha256:peer_sha256,lifecycle:peer_lifecycle},&id,artifact,lifecycle,
            |_,_,life| {
                target.validate_local_acceptance(&id,artifact,life)?;
                self.exchange_reconnect()?;
                let evidence=SignedAcceptance {
                    component:artifact.component(),                    transaction:self.transaction.clone(),target_id:self.target_id.clone(),
                    peer_id:self.peer_id.clone(),approval_sha256:self.approval_sha256.clone(),
                    artifact_sha256:self.artifact_sha256.clone(),release:self.target.clone(),
                    key_sha256:artifact.fingerprint().to_owned(),
                };
                let request=serde_json::json!({"type":"accept_signed_release","evidence":evidence});
                self.socket.send(Message::Text(request.to_string().into())).map_err(io::Error::other)?;
                let receipt:SignedReceipt=receive(&mut self.socket)?;
                if receipt.kind!="release_accepted" || !receipt.accepted || receipt.evidence!=evidence
                    || Instant::now()>=self.deadline {
                    return Err(invalid("signed acceptance receipt differs"));
                }
                acceptance=Some(receipt.evidence);
                Ok(())
            })?;
        let accepted=acceptance.ok_or_else(||invalid("signed acceptance missing"))?;
        target.commit_signed_acceptance(&id,artifact,lifecycle,accepted)
    }

    /// Execute only the exact locally staged owner DEV trial authorized by this socket.
    #[cfg(target_os = "linux")]
    pub fn apply_owner_dev_trial(
        mut self, target: &Transaction, peer: &Transaction,
        approved: &ApprovedFixture,
        lifecycle: &mut crate::lifecycle::linux::OwnedDevAgent,
        peer_lifecycle: &mut crate::lifecycle::linux::DevPeer,
    ) -> io::Result<()> {
        if Instant::now() >= self.deadline
            || self.transaction != approved.transaction()
            || self.approval_sha256 != approved.approval_sha256()
            || self.artifact_sha256 != approved.artifact_sha256()
            || self.previous_sha256 != approved.previous_sha256()
            || self.peer_sha256 != approved.peer_sha256()
            || self.target_id != approved.target_id()
            || self.peer_id != approved.peer_id()
            || &self.target != approved.release()
        {
            return Err(invalid("owner DEV grant differs"));
        }
        target.apply_owner_dev(peer, approved, lifecycle, peer_lifecycle,
            || self.exchange_reconnect())
    }

    fn exchange_reconnect(&mut self) -> io::Result<()> {
        if Instant::now() >= self.deadline {
            return Err(invalid("fixture deadline expired"));
        }
        let payload = serde_json::json!({"transaction":self.transaction,"artifact_sha256":self.artifact_sha256});
        self.socket.send(Message::Text(payload.to_string().into())).map_err(io::Error::other)?;
        let receipt: Receipt = receive(&mut self.socket)?;
        if receipt.kind != "reconnect_observed" || receipt.transaction != self.transaction || receipt.accepted
            || Instant::now() >= self.deadline {
            return Err(invalid("unexpected fixture receipt"));
        }
        Ok(())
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
        self.exchange_reconnect()?;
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
