use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use reqwest::blocking::{Client, Response};
use rustls::{ClientConfig, RootCertStore};
use tempfile::NamedTempFile;

use crate::config::UpdateOrigin;
use crate::release::{ReleasePin, TrustedRelease, VerifiedArtifact};
use crate::staging::{self, MAX_ARTIFACT_BYTES};

pub struct ReleaseDownloader {
    client: Client,
    origin: UpdateOrigin,
}

impl ReleaseDownloader {
    /// Uses native roots, or an explicitly supplied local trust store.
    /// No remote request may supply a CA, proxy, URL or redirect target.
    pub fn native(origin: UpdateOrigin) -> io::Result<Self> {

        let native = rustls_native_certs::load_native_certs();
        let mut roots = RootCertStore::empty();
        for cert in native.certs {
            roots.add(cert).map_err(io::Error::other)?;
        }
        Self::with_roots(origin, roots)
    }

    #[allow(deprecated)] // Match the Gateway ring provider; no post-quantum claim.
    pub fn with_roots(origin: UpdateOrigin, roots: RootCertStore) -> io::Result<Self> {

        if roots.is_empty() {
            return Err(io::Error::new(ErrorKind::InvalidInput, "empty TLS trust store"));
        }
        let tls = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(45))
            .build().map_err(io::Error::other)?;
        Ok(Self { client, origin })
    }

    /// Verify the signed envelope before requesting the platform artifact.
    pub fn download(
        &self,
        trust: &TrustedRelease,
        target: &ReleasePin,
        filename: &'static str,
        directory: &Path,
    ) -> io::Result<(VerifiedArtifact, NamedTempFile)> {

        let manifest = self.small("SHA256SUMS", 4096)?;
        let signature = self.small("SHA256SUMS.sig", 8192)?;
        let metadata = self.small("WORKER_RELEASE", 512)?;
        let verified = trust.verify(target, &manifest, &signature, &metadata, filename)?;
        let response = self.asset(verified.filename(), MAX_ARTIFACT_BYTES)?;
        let staged = staging::stage(&verified, response, directory)?;
        Ok((verified, staged))
    }

    fn small(&self, filename: &str, limit: u64) -> io::Result<Vec<u8>> {

        let mut bytes = Vec::new();
        self.asset(filename, limit)?.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(io::Error::new(ErrorKind::InvalidData, "release envelope exceeds limit"));
        }
        Ok(bytes)
    }

    fn asset(&self, filename: &str, limit: u64) -> io::Result<Response> {

        let url = format!("{}worker/dist/{filename}", self.origin.as_str());
        let response = self.client.get(url).send().map_err(io::Error::other)?;
        if response.status() != reqwest::StatusCode::OK
            || response.content_length().is_some_and(|length| length > limit)
        {
            return Err(io::Error::new(ErrorKind::InvalidData, "release HTTP status or size refused"));
        }
        Ok(response)
    }
}
