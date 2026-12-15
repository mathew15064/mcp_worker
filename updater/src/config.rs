use std::io::{self, ErrorKind};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use url::Url;

use crate::release::{ReleasePin, ReleaseComponent, TrustedRelease};

/// Enrolled origin only. Artifact names are fixed by the signed release contract.
pub struct UpdateOrigin(Url);

impl UpdateOrigin {
    pub fn new(origin: &str) -> io::Result<Self> {

        let invalid = || io::Error::new(ErrorKind::InvalidInput, "invalid enrolled HTTPS origin");
        let url = Url::parse(origin).map_err(|_| invalid())?;
        if url.scheme() != "https"
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || (origin != url.as_str() && format!("{origin}/") != url.as_str())
        {
            return Err(invalid());
        }
        Ok(Self(url))
    }

    pub fn as_str(&self) -> &str {

        self.0.as_str()
    }
}

/// Decode only the independently installed PUBLIC KEY record. The fingerprint
/// must come from the existing trusted installation, not downloaded metadata.
pub fn installed_trust(
    installed: ReleasePin,
    public_key_pem: &str,
    fingerprint: &str,
) -> io::Result<TrustedRelease> {

    installed_component_trust(installed,public_key_pem,fingerprint,ReleaseComponent::Worker)
}

/// Parse the independent locally installed Updater trust root.
pub fn installed_updater_trust(installed:ReleasePin,public_key_pem:&str,fingerprint:&str)->io::Result<TrustedRelease> {
    installed_component_trust(installed,public_key_pem,fingerprint,ReleaseComponent::Updater)
}

pub(crate) fn installed_component_trust(installed:ReleasePin,public_key_pem:&str,fingerprint:&str,component:ReleaseComponent)->io::Result<TrustedRelease> {
    let invalid = || io::Error::new(ErrorKind::InvalidData, "invalid installed public key");
    if public_key_pem.len() > 16384 {
        return Err(invalid());
    }
    let mut lines = public_key_pem.trim_end().lines();
    if lines.next() != Some("-----BEGIN PUBLIC KEY-----") {
        return Err(invalid());
    }
    let mut encoded = String::new();
    let mut ended = false;
    for line in lines {
        if ended {
            return Err(invalid());
        }
        if line == "-----END PUBLIC KEY-----" {
            ended = true;
        } else {
            encoded.push_str(line);
        }
    }
    if !ended {
        return Err(invalid());
    }
    let der = STANDARD.decode(encoded).map_err(|_| invalid())?;
    TrustedRelease::new_for_component(installed, &der, fingerprint,component)
}
