//! Active-active gateway cluster configuration.
//!
//! When several gateway processes share one SQLite database behind a load
//! balancer, each Worker has exactly one live socket on exactly one gateway.
//! A request that lands on a different gateway is forwarded to the owner over
//! the private peer URL. Peer URLs are deployment configuration; nothing from
//! a client request can change them.

use axum::http::HeaderMap;
use url::Url;

/// ClusterConfig
///
/// @description Immutable process identity inside an active-active cluster.
/// The gateway ID selects the ownership rows this process may write; the peer
/// map decides where a non-owner forwards a Worker request.
#[derive(Clone)]
pub struct ClusterConfig {
    pub gateway_id: String,
    peers: Vec<Peer>,
    client: reqwest::Client,
}

#[derive(Clone)]
struct Peer {
    id: String,
    base: String,
}

impl std::fmt::Debug for ClusterConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("ClusterConfig")
            .field("gateway_id", &self.gateway_id)
            .field("peers", &self.peer_ids())
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ClusterConfigError;

impl ClusterConfig {

    /// parse
    ///
    /// @description Parse the explicit cluster identity. Absent values mean a
    /// standalone gateway; a partial, malformed or self-referencing set is
    /// refused rather than silently degraded.
    pub fn parse(id: &str, peers: &str) -> Result<Self, ClusterConfigError> {

        let id = id.trim();
        if !valid_id(id) {
            return Err(ClusterConfigError);
        }
        let mut parsed = Vec::new();
        for entry in peers.split(',').map(str::trim).filter(|entry| !entry.is_empty()) {
            let (peer_id, base) = entry.split_once('=').ok_or(ClusterConfigError)?;
            let peer_id = peer_id.trim();
            if !valid_id(peer_id) || parsed.iter().any(|peer: &Peer| peer.id == peer_id) {
                return Err(ClusterConfigError);
            }
            let url = Url::parse(base.trim()).map_err(|_| ClusterConfigError)?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
            {
                return Err(ClusterConfigError);
            }
            // The same peer list is deployed on every node, so it normally
            // contains this gateway's own ID. Skip it rather than refusing.
            if peer_id == id {
                continue;
            }
            parsed.push(Peer { id: peer_id.to_owned(), base: base.trim().trim_end_matches('/').to_owned() });
        }
        if parsed.is_empty() {
            return Err(ClusterConfigError);
        }
        laravel_core::tls::install_crypto_provider();
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .build()
            .map_err(|_| ClusterConfigError)?;

        Ok(Self { gateway_id: id.to_owned(), peers: parsed, client })
    }

    fn peer_ids(&self) -> Vec<&str> {
        self.peers.iter().map(|peer| peer.id.as_str()).collect()
    }

    /// peer_base
    ///
    /// @description Private base URL of the gateway that owns a Worker.
    /// Unknown IDs return None; the caller answers a bounded failure instead
    /// of forwarding to an unconfigured destination.
    pub fn peer_base(&self, gateway_id: &str) -> Option<&str> {

        self.peers.iter().find(|peer| peer.id == gateway_id).map(|peer| peer.base.as_str())
    }

    /// owner_of
    ///
    /// @description Look up the gateway that currently holds a registered
    /// socket generation for a Worker. Returns None when no gateway owns it.
    pub async fn owner_of(&self, database: &crate::database::runtime::DatabaseRuntime, worker_id: &str) -> Option<String> {

        let connection = database.connection()?;
        let mut connection = connection.lock().await;
        crate::repositories::gateway_ownership_repository::owner(&mut connection, worker_id).await.ok().flatten()
    }
}

fn valid_id(id: &str) -> bool {

    !id.is_empty() && id.len() <= 64
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

/// forward_mcp
///
/// @description Replay one authenticated MCP POST to the owner gateway and
/// return its HTTP response for streaming back. The peer re-verifies the same
/// bearer token against the shared database, so no cluster credential is
/// introduced. Redirects and proxies are never followed, so a misconfigured
/// peer URL cannot leak the token to another destination.
pub async fn forward_mcp(cluster: &ClusterConfig, peer_base: &str, headers: &HeaderMap, authority: &str, token: &str, body: &[u8])
    -> Result<reqwest::Response, ()> {

    let mut request = cluster.client.post(format!("{peer_base}/mcp"))
        .header("host", authority)
        .header("authorization", format!("Bearer {token}"))
        .header("x-cluster-hop", "1");
    for name in ["content-type", "accept", "mcp-protocol-version", "mcp-session-id"] {
        if let Some(value) = headers.get(name) {
            request = request.header(name, value.clone());
        }
    }

    request.body(body.to_vec()).send().await.map_err(|_| ())
}
