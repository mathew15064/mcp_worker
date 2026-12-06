# Active dependency inventory

Cargo.lock, web/package-lock.json and worker-go/go.mod/go.sum define the
reviewed source dependency graph. Node/npm build React and support isolated
maintenance/test tooling only; there is no active Node server or native
Node SQLite addon in the Rust application image.

Batch 05 local locked offline graph evidence:
- Rust cargo tree and metadata (Linux x86_64): 380 metadata packages.
- React npm ci and npm ls --all: 349 installed packages, 22 top-level.
- Go module verify, go list across all eight targets, module graph and vet:
  explicit retained x/crypto security pin; x/sys direct; stale go.sum records
  removed. Do not use tidy to downgrade an approved security pin.
- Prior OSV checkpoint covered 878 package/version records and reported
  chrono 0.4.45 informational maintenance risk only. This is historical
  evidence, not a new scan or a complete reachability/OS audit.

Raw graph files: rust-backend/target/cleanup-b05-dependencies/ and
target/cleanup-b05-go/ (relative to rust-backend). Final release needs a
reviewed actual-image SBOM and license/notice inventory, dated vulnerability
database, selected module graph and explicit finding disposition. No new
license approval, supply-chain certification or publication is implied.
See [Release engineering](RELEASE_ENGINEERING.md).
