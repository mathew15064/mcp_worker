//! Atomic multi-file batch patching with private shadow checkpoints (outside user git index).
use std::{
    collections::BTreeMap,
    fs,
    io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};

use crate::{files::Roots, protocol::MAX_FILE_WRITE, resource::Cancellation};

pub const MAX_BATCH_EDITS: usize = 50;
const MAX_CHECKPOINTS: usize = 20;
const MAX_CHECKPOINT_STORE_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchEdit {
    pub path: String,
    pub old_text: String,
    pub new_text: String,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default = "default_expected_count")]
    pub expected_count: usize,
}

fn default_expected_count() -> usize {
    1
}

#[derive(Clone, Debug, Serialize)]
pub struct BatchEditSummary {
    pub path: String,
    pub replacements: usize,
    pub before_sha256: String,
    pub after_sha256: String,
    pub size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_preview: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BatchPatchResult {
    pub success: bool,
    pub checkpoint_id: String,
    pub files_modified: usize,
    #[serde(default)]
    pub dry_run: bool,
    pub edits: Vec<BatchEditSummary>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CheckpointSummary {
    pub checkpoint_id: String,
    pub created_at_ms: u64,
    pub file_count: usize,
    pub files: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PatchHistoryResult {
    pub count: usize,
    pub checkpoints: Vec<CheckpointSummary>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UndoResult {
    pub success: bool,
    pub checkpoint_id: String,
    pub restored_files: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CheckpointManifest {
    checkpoint_id: String,
    created_at_ms: u64,
    files: Vec<CheckpointFileEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CheckpointFileEntry {
    path: String,
    blob_name: String,
    before_sha256: String,
    after_sha256: String,
    size: usize,
}

struct PreparedFile {
    path: String,
    original: String,
    updated: String,
    before_sha256: String,
    after_sha256: String,
    replacements: usize,
}

pub struct CheckpointStore {
    dir: PathBuf,
}

impl CheckpointStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn ensure_dir(&self) -> io::Result<()> {
        if !self.dir.exists() {
            fs::create_dir_all(&self.dir)?;
            let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    /// Validate all edits across all files before touching disk, persist a shadow
    /// checkpoint outside the user's git index, then commit atomically per file
    /// with automatic rollback if any write fails midway.
    pub fn apply_batch_patch(
        &self,
        roots: &Roots,
        edits: &[BatchEdit],
        max_bytes: usize,
        cancel: &Cancellation,
    ) -> io::Result<BatchPatchResult> {
        self.apply_batch_patch_with_options(roots, edits, max_bytes, false, cancel)
    }

    pub fn apply_batch_patch_with_options(
        &self,
        roots: &Roots,
        edits: &[BatchEdit],
        max_bytes: usize,
        dry_run: bool,
        cancel: &Cancellation,
    ) -> io::Result<BatchPatchResult> {
        cancel.check()?;
        if edits.is_empty() || edits.len() > MAX_BATCH_EDITS {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "INVALID_PATCH"));
        }
        let byte_limit = max_bytes.clamp(1, MAX_FILE_WRITE);

        // Phase 1: Validate every edit in memory without modifying any file.
        let mut prepared_map: BTreeMap<String, PreparedFile> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();

        for edit in edits {
            cancel.check()?;
            if edit.path.trim().is_empty()
                || edit.old_text.is_empty()
                || edit.expected_count == 0
                || edit.expected_count > 1000
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "INVALID_PATCH"));
            }
            if let Some(expected) = edit.expected_sha256.as_deref()
                && (expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "INVALID_SHA256"));
            }

            let key = edit.path.trim().to_owned();
            if !prepared_map.contains_key(&key) {
                let artifact = roots.collect(Path::new(&key), byte_limit, cancel)?;
                if !artifact.is_text {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "BINARY_FILE_UNSUPPORTED",
                    ));
                }
                let source = artifact
                    .text
                    .ok_or_else(|| io::Error::other("WORKER_INVALID_RESULT"))?;
                let actual_sha = sha256_hex(source.as_bytes());
                if let Some(expected) = edit.expected_sha256.as_deref()
                    && !actual_sha.eq_ignore_ascii_case(expected)
                {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "FILE_CHANGED"));
                }
                order.push(key.clone());
                prepared_map.insert(
                    key.clone(),
                    PreparedFile {
                        path: key.clone(),
                        original: source.clone(),
                        updated: source,
                        before_sha256: actual_sha.clone(),
                        after_sha256: actual_sha,
                        replacements: 0,
                    },
                );
            } else if let Some(expected) = edit.expected_sha256.as_deref() {
                // Subsequent edits to the same file may pass the original file's sha256.
                let entry = prepared_map.get(&key).expect("present");
                if !entry.before_sha256.eq_ignore_ascii_case(expected)
                    && !entry.after_sha256.eq_ignore_ascii_case(expected)
                {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "FILE_CHANGED"));
                }
            }

            let entry = prepared_map.get_mut(&key).expect("present");
            let count = entry.updated.matches(edit.old_text.as_str()).count();
            if count != edit.expected_count {
                let hint = closest_line_hint(&entry.updated, edit.old_text.as_str());
                let msg = match hint {
                    Some((ln, snippet)) => format!(
                        "PATCH_CONTEXT_MISMATCH: {} (expected {}, found {}; closest line {}: {})",
                        key, edit.expected_count, count, ln, snippet
                    ),
                    None => format!(
                        "PATCH_CONTEXT_MISMATCH: {} (expected {}, found {})",
                        key, edit.expected_count, count
                    ),
                };
                return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
            }
            let unchanged = entry.updated.len() - edit.old_text.len() * count;
            let next_len = unchanged + edit.new_text.len() * count;
            if next_len > byte_limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "FILE_TOO_LARGE",
                ));
            }
            entry.updated = entry
                .updated
                .replace(edit.old_text.as_str(), edit.new_text.as_str());
            entry.after_sha256 = sha256_hex(entry.updated.as_bytes());
            entry.replacements += count;
        }

        let files: Vec<PreparedFile> = order
            .into_iter()
            .filter_map(|key| prepared_map.remove(&key))
            .collect();

        if dry_run {
            let summaries: Vec<BatchEditSummary> = files
                .iter()
                .map(|file| BatchEditSummary {
                    path: file.path.clone(),
                    replacements: file.replacements,
                    before_sha256: file.before_sha256.clone(),
                    after_sha256: file.after_sha256.clone(),
                    size: file.updated.len(),
                    diff_preview: Some(compact_diff_preview(&file.original, &file.updated)),
                })
                .collect();
            return Ok(BatchPatchResult {
                success: true,
                checkpoint_id: String::new(),
                files_modified: 0,
                dry_run: true,
                edits: summaries,
            });
        }

        // Phase 2: Save private shadow checkpoint before writing any target file.
        let checkpoint_id = self.save_checkpoint(&files)?;

        // Phase 3: Commit atomically per file; roll back already-written files on any error.
        let mut written_indices: Vec<usize> = Vec::with_capacity(files.len());
        for (idx, file) in files.iter().enumerate() {
            if let Err(err) =
                roots.write(Path::new(&file.path), file.updated.as_bytes(), false, cancel)
            {
                for prev_idx in written_indices.into_iter().rev() {
                    let prev = &files[prev_idx];
                    let _ = roots.write(
                        Path::new(&prev.path),
                        prev.original.as_bytes(),
                        false,
                        &Cancellation::default(),
                    );
                }
                return Err(err);
            }
            written_indices.push(idx);
        }

        let summaries: Vec<BatchEditSummary> = files
            .iter()
            .map(|file| BatchEditSummary {
                path: file.path.clone(),
                replacements: file.replacements,
                before_sha256: file.before_sha256.clone(),
                after_sha256: file.after_sha256.clone(),
                size: file.updated.len(),
                diff_preview: None,
            })
            .collect();

        Ok(BatchPatchResult {
            success: true,
            checkpoint_id,
            files_modified: summaries.len(),
            dry_run: false,
            edits: summaries,
        })
    }

    pub fn list_checkpoints(&self, limit: usize) -> io::Result<PatchHistoryResult> {
        let cap = limit.clamp(1, MAX_CHECKPOINTS);
        if !self.dir.exists() {
            return Ok(PatchHistoryResult {
                count: 0,
                checkpoints: Vec::new(),
            });
        }
        let mut items: Vec<CheckpointSummary> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            let Ok(bytes) = fs::read(&manifest_path) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_slice::<CheckpointManifest>(&bytes) else {
                continue;
            };
            let files: Vec<String> = manifest.files.into_iter().map(|f| f.path).collect();
            items.push(CheckpointSummary {
                checkpoint_id: manifest.checkpoint_id,
                created_at_ms: manifest.created_at_ms,
                file_count: files.len(),
                files,
            });
        }
        items.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        items.truncate(cap);
        Ok(PatchHistoryResult {
            count: items.len(),
            checkpoints: items,
        })
    }

    /// Restore all files from a previously created shadow checkpoint.
    /// Fails closed if any file changed since the checkpoint unless `force` is true.
    pub fn undo_checkpoint(
        &self,
        roots: &Roots,
        checkpoint_id: &str,
        force: bool,
        cancel: &Cancellation,
    ) -> io::Result<UndoResult> {
        cancel.check()?;
        if !valid_checkpoint_id(checkpoint_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "INVALID_CHECKPOINT_ID",
            ));
        }
        let cp_dir = self.dir.join(checkpoint_id);
        let manifest_bytes = fs::read(cp_dir.join("manifest.json"))
            .map_err(|_| io::Error::new(io::ErrorKind::NotFound, "CHECKPOINT_NOT_FOUND"))?;
        let manifest: CheckpointManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|_| io::Error::other("CHECKPOINT_CORRUPT"))?;

        // Verify current state before restoring unless force=true.
        let mut blobs: Vec<(&CheckpointFileEntry, Vec<u8>)> =
            Vec::with_capacity(manifest.files.len());
        for entry in &manifest.files {
            cancel.check()?;
            if !force {
                let current = roots.collect(Path::new(&entry.path), MAX_FILE_WRITE, cancel)?;
                if !current.sha256.eq_ignore_ascii_case(&entry.after_sha256) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "FILE_CHANGED",
                    ));
                }
            }
            let original_bytes = fs::read(cp_dir.join(&entry.blob_name))
                .map_err(|_| io::Error::other("CHECKPOINT_CORRUPT"))?;
            if !sha256_hex(&original_bytes).eq_ignore_ascii_case(&entry.before_sha256) {
                return Err(io::Error::other("CHECKPOINT_CORRUPT"));
            }
            blobs.push((entry, original_bytes));
        }

        let mut restored_files = Vec::with_capacity(blobs.len());
        for (entry, bytes) in blobs {
            roots.write(Path::new(&entry.path), &bytes, false, cancel)?;
            restored_files.push(entry.path.clone());
        }

        Ok(UndoResult {
            success: true,
            checkpoint_id: checkpoint_id.to_owned(),
            restored_files,
        })
    }

    fn save_checkpoint(&self, files: &[PreparedFile]) -> io::Result<String> {
        self.ensure_dir()?;
        let mut random = [0_u8; 8];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("random unavailable"))?;
        let checkpoint_id = format!(
            "brchk-{}",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let cp_dir = self.dir.join(&checkpoint_id);
        fs::create_dir(&cp_dir)?;
        let _ = fs::set_permissions(&cp_dir, fs::Permissions::from_mode(0o700));

        let mut entries = Vec::with_capacity(files.len());
        for (idx, file) in files.iter().enumerate() {
            let blob_name = format!("{idx}.orig");
            fs::write(cp_dir.join(&blob_name), file.original.as_bytes())?;
            entries.push(CheckpointFileEntry {
                path: file.path.clone(),
                blob_name,
                before_sha256: file.before_sha256.clone(),
                after_sha256: file.after_sha256.clone(),
                size: file.original.len(),
            });
        }
        let created_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let manifest = CheckpointManifest {
            checkpoint_id: checkpoint_id.clone(),
            created_at_ms,
            files: entries,
        };
        let manifest_json = serde_json::to_vec(&manifest).map_err(io::Error::other)?;
        fs::write(cp_dir.join("manifest.json"), manifest_json)?;

        let _ = self.prune();
        Ok(checkpoint_id)
    }

    fn prune(&self) -> io::Result<()> {
        let mut items: Vec<(u64, u64, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            let created_ms = fs::read(&manifest_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<CheckpointManifest>(&b).ok())
                .map(|m| m.created_at_ms)
                .unwrap_or(0);
            let dir_size = dir_bytes(&path);
            items.push((created_ms, dir_size, path));
        }
        // Newest first.
        items.sort_by(|a, b| b.0.cmp(&a.0));
        let mut total_bytes = 0_u64;
        for (idx, (_, size, path)) in items.into_iter().enumerate() {
            total_bytes = total_bytes.saturating_add(size);
            if idx >= MAX_CHECKPOINTS || total_bytes > MAX_CHECKPOINT_STORE_BYTES {
                let _ = fs::remove_dir_all(path);
            }
        }
        Ok(())
    }
}

pub fn valid_checkpoint_id(id: &str) -> bool {
    id.strip_prefix("brchk-").is_some_and(|suffix| {
        suffix.len() == 16
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn closest_line_hint(content: &str, old_text: &str) -> Option<(usize, String)> {
    let needle = old_text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    let mut best: Option<(usize, usize, &str)> = None;
    for (idx, raw) in content.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == needle {
            return Some((idx + 1, trimmed.chars().take(120).collect()));
        }
        if trimmed.contains(needle) || needle.contains(trimmed) {
            let score = trimmed.len().min(needle.len());
            if best.is_none_or(|(_, best_score, _)| score > best_score) {
                best = Some((idx + 1, score, trimmed));
            }
        }
    }
    best.map(|(ln, _, text)| (ln, text.chars().take(120).collect()))
}

fn compact_diff_preview(original: &str, updated: &str) -> String {
    const MAX_PREVIEW_BYTES: usize = 2048;
    let orig_lines: Vec<&str> = original.lines().collect();
    let new_lines: Vec<&str> = updated.lines().collect();
    let mut prefix = 0;
    while prefix < orig_lines.len()
        && prefix < new_lines.len()
        && orig_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix + prefix < orig_lines.len()
        && suffix + prefix < new_lines.len()
        && orig_lines[orig_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let mut out = String::new();
    let start_ctx = prefix.saturating_sub(2);
    let orig_end = orig_lines.len() - suffix;
    let new_end = new_lines.len() - suffix;
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        start_ctx + 1,
        (orig_end.saturating_sub(start_ctx)).max(1),
        start_ctx + 1,
        (new_end.saturating_sub(start_ctx)).max(1)
    ));
    for line in &orig_lines[start_ctx..prefix] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in &orig_lines[prefix..orig_end] {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in &new_lines[prefix..new_end] {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    let tail_ctx_end = (orig_end + 2).min(orig_lines.len());
    for line in &orig_lines[orig_end..tail_ctx_end] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    if out.len() > MAX_PREVIEW_BYTES {
        let mut cut = MAX_PREVIEW_BYTES;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str("\n... [diff preview truncated]\n");
    }
    out
}

fn dir_bytes(path: &Path) -> u64 {
    fs::read_dir(path)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_workspace() -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mcp-worker-batch-patch-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn batch_patch_is_atomic_on_validation_failure_and_supports_undo() {
        let dir = temp_workspace();
        let a_path = dir.join("a.txt");
        let b_path = dir.join("b.txt");
        fs::write(&a_path, "hello world\n").unwrap();
        fs::write(&b_path, "foo bar\n").unwrap();

        let roots = Roots::open(&[dir.clone()], &dir).unwrap();
        let store = CheckpointStore::new(dir.join(".checkpoints"));
        let cancel = Cancellation::default();

        // 1. Fail on second file -> first file must remain completely untouched.
        let bad = store.apply_batch_patch(
            &roots,
            &[
                BatchEdit {
                    path: a_path.to_string_lossy().into_owned(),
                    old_text: "hello".into(),
                    new_text: "hi".into(),
                    expected_sha256: None,
                    expected_count: 1,
                },
                BatchEdit {
                    path: b_path.to_string_lossy().into_owned(),
                    old_text: "NON_EXISTENT".into(),
                    new_text: "baz".into(),
                    expected_sha256: None,
                    expected_count: 1,
                },
            ],
            MAX_FILE_WRITE,
            &cancel,
        );
        assert!(bad.is_err());
        assert_eq!(fs::read_to_string(&a_path).unwrap(), "hello world\n");
        assert_eq!(fs::read_to_string(&b_path).unwrap(), "foo bar\n");

        // 2. Valid multi-file batch patch with expected_sha256.
        let a_sha = sha256_hex(b"hello world\n");
        let ok = store
            .apply_batch_patch(
                &roots,
                &[
                    BatchEdit {
                        path: a_path.to_string_lossy().into_owned(),
                        old_text: "hello".into(),
                        new_text: "hi".into(),
                        expected_sha256: Some(a_sha.clone()),
                        expected_count: 1,
                    },
                    BatchEdit {
                        path: b_path.to_string_lossy().into_owned(),
                        old_text: "bar".into(),
                        new_text: "baz".into(),
                        expected_sha256: None,
                        expected_count: 1,
                    },
                ],
                MAX_FILE_WRITE,
                &cancel,
            )
            .expect("batch patch should succeed");
        assert_eq!(ok.files_modified, 2);
        assert!(valid_checkpoint_id(&ok.checkpoint_id));
        assert_eq!(fs::read_to_string(&a_path).unwrap(), "hi world\n");
        assert_eq!(fs::read_to_string(&b_path).unwrap(), "foo baz\n");

        // 3. Modify file externally -> undo without force must fail closed.
        fs::write(&a_path, "external edit\n").unwrap();
        let conflict = store.undo_checkpoint(&roots, &ok.checkpoint_id, false, &cancel);
        assert!(conflict.is_err());

        // 4. Undo with force=true restores original contents.
        let undone = store
            .undo_checkpoint(&roots, &ok.checkpoint_id, true, &cancel)
            .expect("force undo should restore");
        assert_eq!(undone.restored_files.len(), 2);

        // 5. Dry-run validates and returns diff_preview without mutating files or creating checkpoints.
        let dry = store
            .apply_batch_patch_with_options(
                &roots,
                &[BatchEdit {
                    path: a_path.to_string_lossy().into_owned(),
                    old_text: "hello".into(),
                    new_text: "preview".into(),
                    expected_sha256: None,
                    expected_count: 1,
                }],
                MAX_FILE_WRITE,
                true,
                &cancel,
            )
            .expect("dry_run should succeed");
        assert!(dry.dry_run);
        assert_eq!(dry.files_modified, 0);
        assert!(dry.checkpoint_id.is_empty());
        assert!(dry.edits[0].diff_preview.as_deref().unwrap_or("").contains("-hello world"));
        assert_eq!(fs::read_to_string(&a_path).unwrap(), "hello world\n");

        // 6. list_checkpoints returns the saved checkpoint newest-first.
        let history = store.list_checkpoints(10).expect("list checkpoints");
        assert_eq!(history.count, 1);
        assert_eq!(history.checkpoints[0].checkpoint_id, ok.checkpoint_id);
        assert_eq!(history.checkpoints[0].file_count, 2);
        assert_eq!(fs::read_to_string(&a_path).unwrap(), "hello world\n");
        assert_eq!(fs::read_to_string(&b_path).unwrap(), "foo bar\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
