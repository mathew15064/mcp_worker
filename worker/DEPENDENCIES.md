# Offline dependency inventory

Observed local Cargo registry; license declarations only, not legal or vulnerability clearance.

| Crate | Version | Declared license | Archive present |
|---|---|---|---|
| itoa | 1.0.19 | MIT OR Apache-2.0 | True |
| memchr | 2.8.4 | Unlicense OR MIT | True |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | True |
| quote | 1.0.47 | MIT OR Apache-2.0 | True |
| serde | 1.0.229 | MIT OR Apache-2.0 | True |
| serde_core | 1.0.229 | MIT OR Apache-2.0 | True |
| serde_derive | 1.0.229 | MIT OR Apache-2.0 | True |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | True |
| syn | 3.0.10 | MIT OR Apache-2.0 | True |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | True |
| zmij | 1.0.23 | MIT | True |

## Gateway lock candidates

| Crate | Locked version | Exact extracted cache |
|---|---|---|
| base64 | 0.22.1 | False |
| base64 | 0.23.1 | False |
| libc | 0.2.191 | False |
| reqwest | 0.13.5 | False |
| ring | 0.17.14 | False |
| rustls | 0.23.48 | False |
| serde | 1.0.229 | True |
| serde_json | 1.0.154 | False |
| tokio | 1.54.1 | False |
| tokio-rustls | 0.26.6 | False |
| tokio-tungstenite | 0.29.0 | False |
| url | 2.5.9 | False |
| zeroize | 1.9.2 | False |

Scaffold has zero external crates. Missing transport/crypto graph blocks offline runtime implementation. No downloads. Full notices and vulnerability review required before release.
