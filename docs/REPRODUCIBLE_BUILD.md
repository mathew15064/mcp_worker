# Rust reproducible build foundation (development only)

The three Cargo projects retain separate lockfiles. The Gateway keeps Rust
1.99.1 and the pinned official Linux AMD64 Debian builder from release 4.1.2.
Worker and Updater retain Rust 1.100.1 and the Linux AMD64 MUSL release policy.
Do not install toolchains on production or change a pin just to make a build
pass. The root toolchain is the Gateway default; nested pins override it.

## Inputs and isolation

- Use an explicitly reviewed source tree, Cargo.lock, immutable builder image,
  checked registry cache and external build target directory. Mount source
  read-only; allow writes only to the designated Cargo cache and target.
- Gateway builder: `docker.io/library/rust@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c`.
  This image already contains GCC 12.2.0 (Debian 12.2.0-14+deb12u1),
  binutils 2.40-2 and libc6-dev 2.36-9+deb12u14. No mutable APT step.
- The released MUSL build used Arch Rust/rust-musl 1:1.100.1-1, musl
  1.2.6-2, GCC 16.2.1+r23+gd564253eb6c8-1 and binutils 2.47-4.
  The Gateway image does not contain the MUSL target or its C compiler.
  A separate immutable MUSL builder remains a qualification gate.
- Native MUSL builder: official Rust `1.100.1-alpine3.24` Linux AMD64,
  pinned to `docker.io/library/rust@sha256:1516edc7c08f794dd10cb88f2d23e07d1b95867cd381c1c2178030918166d391`.
  Batch 2C executed this exact image with networking disabled, non-root UID,
  read-only source/registry/root filesystem, dropped capabilities and resource
  limits. Compiler host is x86_64-unknown-linux-musl, rustc commit
  20ddd01716a87c0fcf06ae4752d85a4abc15bcdf, GCC 15.2.0-r5, MUSL 1.2.6-r3,
  and binutils 2.45.1-r1. This is not the historical Arch cross-toolchain.
- Rust's bundled self-contained libc lacks renameat2; Alpine's native libc
  exports it. Use the native static CRT/libc with link-self-contained=no and
  crt-static, and expose only Rust's matching libunwind.a through LIBRARY_PATH.
  The build script verifies both archive SHA256 values, checks the native
  compiler target/version, and refuses unexpected unwind directory entries.
  No filesystem operation was rewritten and no dynamic library was introduced.
- Run as a dedicated non-root builder account, without network during Cargo
  build, and bound memory/CPU/disk. Do not mount credentials, production
  database, service state, or the Docker socket into the builder.
- The scripts do not install tools, download dependencies, build images,
  publish, sign, activate, or copy files into release directories.
  They do not inject release labels. A separately reviewed clean source
  identity and release workflow are required for Worker/Updater release identity.

## Build and verify

From the approved isolated builder, with the repository mounted at a stable
absolute path, set CARGO_HOME to the existing checked offline cache and create
an external writable target directory. For example:

```sh
sh scripts/build.sh gateway /build/target
sh scripts/build.sh worker /build/worker-target
sh scripts/build.sh updater /build/updater-target
```

The optional third argument selects a crate snapshot under the same builder
root; the caller must verify that its source and lockfile match the reviewed
input. It exists to reuse already isolated build snapshots. No release identity
is claimed for this mode.

The Gateway uses the checked GNU host target and the existing host-target cache
layout. Its ELF policy is AMD64 PIE, the known GNU loader and four permitted
shared libraries, and maximum GLIBC_2.35. The native agents explicitly use
x86_64-unknown-linux-musl, native Alpine CRT/libc, static linking and the native MUSL C
compiler. No target-cpu=native, custom ambient flags or shared library
dependencies are accepted for the native agents. Do not infer kernel or
service-manager compatibility from ELF checks.

```sh
sh scripts/verify.sh worker /path/to/worker_mcp EXPECTED_SHA256
sh scripts/verify.sh updater /path/to/mcp-worker-updater EXPECTED_SHA256
sh scripts/verify.sh gateway /path/to/mcp-worker EXPECTED_SHA256
```

Use an independently trusted checksum for immutable release bytes.
Verification without an expected checksum reports linkage and a measured hash,
not authenticity. The verifier does not execute an untrusted binary.

## Independent reproducibility gate

For each component, start from the same checked source, exact builder digest,
cache/lockfile hashes, controlled environment and clean target directory.
Use the same absolute in-container source and target paths on two isolated
runs. Record compiler, native tools, source identity, flags, timings, hashes
and exit codes. Compare the unsigned binaries byte for byte. If space is
limited, retain the first binary/hash outside its disposable target and reuse
the target path only after an independently authorized clean reset. A cache
hit, repeated hash of the same binary or comparison to a differently built
historical artifact does not establish reproducibility.

## Batch 2C evidence (2026-12-09)

Two empty targets for each native agent were mounted independently at the
same in-container path. Both builds were locked/offline with the same pinned
Alpine image and read-only registry. `cmp` and SHA256 matched for both pairs:

| Component | Bytes | SHA256 (A and B) |
| --- | ---: | --- |
| Worker | 3756832 | `6a0a14dd0b047eac3a283b9298637eaabeeea6a6a547374deb04640f48764b8c` |
| Updater | 672432 | `cbfe9d76033205ff354bcf4b45323225d7e0141ae8a3b5bf749894d1c97730e3` |

All four builds and ELF verification passed. Worker private-state tests passed
26/26; protocol tests passed 16/17 (the unchanged baseline fixture asserts
version 3.0.0 while the package version is 3.0.2). Updater library tests passed
4/4. Full runtime/service qualification is not claimed. The Dockerfile stages
reference the exact images used directly; no wrapper image build is claimed.

## Batch 2D evidence (2026-12-09)

Worker's stale version assertion now uses Cargo's package version. The
identity, signature and protocol assertions are unchanged. Worker private-state
and protocol suites passed 43/43. The native agent A/B build evidence above
remains applicable: no production source, manifest, lockfile or build flags
changed for either agent.

Gateway A and B started from independent empty target directories, with the
same pinned GNU builder, qualified serde_json 1.0.157 source snapshot,
read-only shared registry and fixed in-container paths. All 449 registry
archives in the lockfile matched their recorded checksums. Both builds were
resumed within their respective independent targets after two execution
 timeouts each; no compiled outputs were shared across A and B. A's final
MCP invocation disconnected, but Docker wait returned container exit 0 and
the resulting ELF passed verification; its shell exit file was not recorded.
B's final invocation returned exit 0 and verifier PASS. Both binaries matched
byte for byte, including the earlier Batch 2A candidate:

- SHA256: `e7fe21990f5c8c8857da2a5776d68b848cfe65b5b009c8e7a5bb3650cf9ed178`
- Size: 39117136 bytes; AMD64 dynamic PIE; maximum GLIBC_2.35.
- Gateway lockfile SHA256: `e73ab37f4e632f70ac460d2b883ae0faf570592f6cd3962211fc25ad4d9b1295`.

The development M2 build and reproducibility gate is satisfied for all three
components on the pinned Linux AMD64 builders, on the same Arch host.
Uninterrupted clean-build timing, cross-host reproducibility, full regression
and runtime qualification are not claimed. No GitHub Actions are introduced;
builds remain manually orchestrated through MCP on Arch.

Open release gates: full regression and runtime qualification, controlled
performance benchmark, Gateway Debian runtime remediation, Chrono maintenance,
Serde yanked versions, VEX approval and signed distribution.
The existing HTTP 503 release gate and production artifacts remain unchanged.

## Batch 2 source consolidation checkpoint (2026-12-10)

Based on DEV commit `13c01c16aec25fbd0e07b0d8fbfa9d7f534c904e`,
the local dependency update retains Gateway 4.1.3, Worker 3.0.3 and Updater
0.1.2 package versions. Gateway serde_json is pinned to 1.0.157; all
three lockfiles resolve the Serde family to 1.0.230. The registry confirmed
the former 1.0.229 family is yanked and the replacement checksums match.

The refreshed RustSec database at
`33837d4d9887db71855120f476f7d72bcfc9dc50` passed GNU and MUSL
advisory checks for Worker and Updater. Gateway still reports
RUSTSEC-2026-0543 (Chrono unmaintained, no patched version); no exception
was added. Chrono is also transitive through rmcp and schemars.

Focused regression on this local candidate: Gateway 122 passed in the
pinned GNU builder, Worker 98 passed and Updater 25 passed on the Arch
Rust 1.100.1 GNU toolchain, with one pre-existing native-systemd test
ignored. Worker and Updater strict all-target Clippy passed. Gateway
optimized DEV ELF verification passed (maximum GLIBC_2.35).
The build/verify scripts passed syntax and refusal checks; the verifier
also passed on the three retained release binaries. The earlier A/B
reproducibility evidence is historical, not proof of byte-for-byte
reproducibility of this changed candidate.

Gateway strict Clippy, new native MUSL runtime/build A/B qualification,
Chrono migration, runtime image advisories, connected performance,
off-host recovery and signed distribution remain separate gates.
No release identity, publication or deployment is authorized here.
