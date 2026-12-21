# Development plan

See [DEPLOY.md](DEPLOY.md) for the working loop: code → test → build →
commit → deploy.

The long evidence log that used to live here recorded per-checkpoint test
counts and qualification notes. It was collapsed on 2026-12-21.

Current facts:

- branch `dev/no-approval-gate`, based on `0a91686`, head `ddb4a64` (Worker 3.0.12)
- Worker tests: 160 passed, 0 failed, 2 ignored (`cargo test --release --offline --locked`)
- Gateway 4.1.7, Worker 3.0.12, Updater 0.1.9 are the running versions on interdata
- interdata runs two independent Workers: A `f3c4c4ac-…`, B `ed67ca2f-…`
