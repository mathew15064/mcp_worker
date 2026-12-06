# Contributing

This repository is the Rust 4.0 source candidate. Project source is
licensed under MIT (see LICENSE); third-party license and distribution
obligations remain separate. Stable signed releases require owner approval.

Keep changes focused on the 15-tool coding gateway. Do not add unrelated
business modules, private deployments, operational data or credentials.
Use a feature branch and a small reviewable change. Explain motivation,
compatibility, risks and test evidence; include a regression test for fixes.

Use the locked Rust toolchain, Node 22/npm for React build, Go 1.26.10,
Docker/Compose and existing browser fixtures. Follow AGENTS.md and
[release engineering](docs/RELEASE_ENGINEERING.md) for locked builds,
strict Clippy, React checks, Go regression and isolated runtime verification.
Use only disposable databases and Workers; the retired Node baseline is
an independent migration/rollback artifact, not the active application.
Never run installer tests on an enrolled host Worker or production DB.
Do not commit generated binaries, env files, private keys, backup files,
reports, screenshots containing credentials or local identity metadata.

Before proposing a release, verify the release checklist, document changes
in CHANGELOG.md, and obtain owner approval. Do not publish tags/images,
change licensing or rewrite existing history without authorization.
