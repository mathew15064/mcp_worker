# Rust Worker 3.0.3 — CWD hotfix

Fix explicit JSON null CWD rejected by Rust Worker 3.0.2. Missing, null and empty CWD now use the existing configured default; explicit and invalid paths retain validation. No dependency, gateway, database or authorization changes.

Linux amd64 static MUSL. Independent Updater 0.1.2 retained unchanged. Local release build only; publication, independent owner artifact pin and VPS Container smoke test pending. No signed release trust or automatic update.
