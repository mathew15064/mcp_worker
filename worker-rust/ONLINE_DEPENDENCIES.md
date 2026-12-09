# Online dependency qualification — Linux x86_64 GNU

Direct pins match Gateway 4.1.2. All nine are dev-dependencies until runtime code exists. Independent lockfile; cross-target packages not qualified.

| Crate | Version | Declared license | Archive SHA256 verified | Gateway exact version/checksum |
|---|---|---|---|---|
| base64 | 0.22.1 | MIT OR Apache-2.0 | yes | yes |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 | yes | yes |
| bytes | 1.12.2 | MIT | yes | yes |
| cc | 1.13.0 | MIT OR Apache-2.0 | yes | different/new |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | yes | yes |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 | yes | yes |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | yes | different/new |
| data-encoding | 2.11.1 | MIT | yes | yes |
| digest | 0.10.7 | MIT OR Apache-2.0 | yes | yes |
| find-msvc-tools | 0.1.17 | MIT OR Apache-2.0 | yes | different/new |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | yes | yes |
| futures-sink | 0.3.34 | MIT OR Apache-2.0 | yes | yes |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | yes | yes |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | yes | yes |
| generic-array | 0.14.7 | MIT | yes | different/new |
| getrandom | 0.2.17 | MIT OR Apache-2.0 | yes | yes |
| getrandom | 0.3.4 | MIT OR Apache-2.0 | yes | yes |
| http | 1.6.0 | MIT OR Apache-2.0 | yes | yes |
| httparse | 1.10.1 | MIT OR Apache-2.0 | yes | yes |
| itoa | 1.0.19 | MIT OR Apache-2.0 | yes | yes |
| libc | 0.2.191 | MIT OR Apache-2.0 | yes | yes |
| log | 0.4.35 | MIT OR Apache-2.0 | yes | yes |
| memchr | 2.8.4 | Unlicense OR MIT | yes | different/new |
| mio | 1.2.5 | MIT | yes | yes |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | yes | yes |
| openssl-probe | 0.2.2 | MIT OR Apache-2.0 | yes | yes |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT | yes | yes |
| ppv-lite86 | 0.2.21 | MIT OR Apache-2.0 | yes | yes |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | yes | yes |
| quote | 1.0.47 | MIT OR Apache-2.0 | yes | yes |
| rand | 0.9.5 | MIT OR Apache-2.0 | yes | yes |
| rand_chacha | 0.9.0 | MIT OR Apache-2.0 | yes | yes |
| rand_core | 0.9.5 | MIT OR Apache-2.0 | yes | yes |
| ring | 0.17.14 | Apache-2.0 AND ISC | yes | yes |
| rustls | 0.23.48 | Apache-2.0 OR ISC OR MIT | yes | yes |
| rustls-native-certs | 0.8.5 | Apache-2.0 OR ISC OR MIT | yes | yes |
| rustls-pki-types | 1.16.0 | MIT OR Apache-2.0 | yes | yes |
| rustls-webpki | 0.103.17 | ISC | yes | yes |
| serde | 1.0.229 | MIT OR Apache-2.0 | yes | yes |
| serde_core | 1.0.229 | MIT OR Apache-2.0 | yes | yes |
| serde_derive | 1.0.229 | MIT OR Apache-2.0 | yes | yes |
| serde_json | 1.0.154 | MIT OR Apache-2.0 | yes | yes |
| sha1 | 0.10.7 | MIT OR Apache-2.0 | yes | yes |
| shlex | 2.0.1 | MIT OR Apache-2.0 | yes | yes |
| slab | 0.4.12 | MIT | yes | yes |
| socket2 | 0.6.5 | MIT OR Apache-2.0 | yes | yes |
| subtle | 2.6.1 | BSD-3-Clause | yes | yes |
| syn | 3.0.10 | MIT OR Apache-2.0 | yes | yes |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | yes | yes |
| thiserror-impl | 2.0.21 | MIT OR Apache-2.0 | yes | yes |
| tokio | 1.54.1 | MIT | yes | yes |
| tokio-macros | 2.7.2 | MIT | yes | yes |
| tokio-rustls | 0.26.6 | MIT OR Apache-2.0 | yes | yes |
| tokio-tungstenite | 0.29.0 | MIT | yes | yes |
| tungstenite | 0.29.0 | MIT OR Apache-2.0 | yes | yes |
| typenum | 1.20.1 | MIT OR Apache-2.0 | yes | yes |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | yes | yes |
| untrusted | 0.9.0 | ISC | yes | yes |
| version_check | 0.9.5 | MIT/Apache-2.0 | yes | yes |
| zerocopy | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT | yes | yes |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | yes | yes |
| zmij | 1.0.23 | MIT | yes | yes |

Linux archives verified: 62; registry packages in lock: 86. Other-target artifacts not fetched/qualified.
License metadata inventory, not legal clearance; notice texts and vulnerability audit remain release gates.
Rustls Ring provider is deprecated for lack of post-quantum algorithms; existing Gateway pin retained for compatibility testing only. Supported feature-selected builder used without suppressing warnings. Native trust/TLS negotiation not tested.
No network connection test; in-memory messages, signature fixture, TLS config construction and zeroization only. Offline reproduction deferred.

Batch 2: serde, serde_json, base64, ring and zeroize promoted to regular library dependencies. Tokio, tokio-tungstenite, rustls and futures-util remain dev-only. Lock SHA256 unchanged; no new crate versions.

Batch 3: existing qualified libc 0.2.191 promoted to direct dependency; only root package dependency list changed in lock, no new crate versions requested. Locked check/build/test/Clippy pass. Lock SHA256 dfe99c00e76542680a0f8f56ed6decba47b227e4f29413e824a522475fbcde54.
