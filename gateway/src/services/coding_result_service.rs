use std::collections::{BTreeMap,HashMap};
use std::sync::{Mutex,OnceLock};
use std::time::{Duration,Instant};

use regex::Regex;
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};

use crate::services::mcp_tool_service::{ToolFailure,WorkspaceResult};

#[derive(Default,Serialize)]
struct CheckSummary {
    tests: Option<u64>,
    passed: Option<u64>,
    failed: Option<u64>,
    skipped: Option<u64>,
    errors: Option<u64>,
    assertions: Option<u64>,
}

pub(crate) fn check_result(result: WorkspaceResult,cwd: &Option<String>,tail_lines: usize) -> Result<Value,ToolFailure> {

    let combined = format!("{}\n{}",result.stdout,result.stderr);
    let summary = parse_summary(&combined)?;
    let failures = failure_lines(&combined)?;
    let status = if result.exit_code==0 {"PASS"} else {"FAIL"};
    let response = json!({"cwd":cwd,"status":status,"exit_code":result.exit_code,
        "duration_ms":result.duration_ms,"summary":summary,"failures":failures,
        "stdout_tail":tail_text(&result.stdout,tail_lines),"stderr_tail":tail_text(&result.stderr,tail_lines),
        "stdout_truncated":result.stdout_truncated,"stderr_truncated":result.stderr_truncated});

    Ok(response)
}

fn tail_text(text: &str,limit: usize) -> String {

    let normalized = text.replace("\r\n","\n");
    let without_final_newline = normalized.strip_suffix('\n').unwrap_or(&normalized);
    let mut lines: Vec<&str> = without_final_newline.rsplit('\n').take(limit).collect();
    lines.reverse();
    lines.join("\n")
}

fn parse_summary(text: &str) -> Result<Option<CheckSummary>,ToolFailure> {

    let mut summary = CheckSummary::default();
    let tap = compile(r"(?m)^# (tests|pass|fail|skipped)\s+(\d+)")?;
    for capture in tap.captures_iter(text) {
        let count = capture[2].parse::<u64>().ok();
        let field = match &capture[1] {
            "tests" => &mut summary.tests,
            "pass" => &mut summary.passed,
            "fail" => &mut summary.failed,
            _ => &mut summary.skipped,
        };
        if field.is_none() {
            *field = count;
        }
    }

    let php = compile(r"(?i)Tests:\s*(\d+)(?:,\s*Assertions:\s*(\d+))?(?:,\s*Failures:\s*(\d+))?(?:,\s*Errors:\s*(\d+))?(?:,\s*Skipped:\s*(\d+))?")?;
    if let Some(capture) = php.captures(text) {
        summary.tests = capture[1].parse().ok();
        for (index,field) in [(2,&mut summary.assertions),(3,&mut summary.failed),(4,&mut summary.errors),(5,&mut summary.skipped)] {
            if let Some(value) = capture.get(index) {
                *field = value.as_str().parse().ok();
            }
        }
        if summary.passed.is_none() {
            summary.passed = summary.tests.map(|tests| tests.saturating_sub(summary.failed.unwrap_or(0))
                .saturating_sub(summary.errors.unwrap_or(0)).saturating_sub(summary.skipped.unwrap_or(0)));
        }
    }

    if summary.tests.is_none() || summary.passed.is_none() || summary.failed.is_none() {
        let counts = compile(r"(?i)(\d+)\s+(passed|failed|skipped|ignored|errors?|xfailed|xpassed)\b")?;
        let mut last = CheckSummary::default();
        let mut singular_error = None;
        for capture in counts.captures_iter(text) {
            let count = capture[1].parse().ok();
            match capture[2].to_ascii_lowercase().as_str() {
                "passed" => last.passed = count,
                "failed" => last.failed = count,
                "skipped" | "ignored" => last.skipped = count,
                "errors" => last.errors = count,
                "error" => singular_error = count,
                _ => {}
            }
        }
        summary.passed = summary.passed.or(last.passed);
        summary.failed = summary.failed.or(last.failed);
        summary.skipped = summary.skipped.or(last.skipped);
        summary.errors = summary.errors.or(last.errors).or(singular_error);
        let counts = [summary.passed,summary.failed,summary.skipped,summary.errors];
        if summary.tests.is_none() && counts.iter().any(Option::is_some) {
            summary.tests = Some(counts.into_iter().flatten().fold(0_u64,u64::saturating_add));
        }
    }

    let populated = [summary.tests,summary.passed,summary.failed,summary.skipped,summary.errors,summary.assertions].iter().any(Option::is_some);
    let result = populated.then_some(summary);

    Ok(result)
}

fn failure_lines(text: &str) -> Result<Vec<String>,ToolFailure> {

    let pattern = compile(r"(?i:^not ok\b)|^FAIL\b|\bAssertionError\b|^FAILED\b|^Error:\s")?;
    let mut failures = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if pattern.is_match(line) {
            failures.push(line.chars().take(1000).collect());
            if failures.len()==20 {
                break;
            }
        }
    }

    Ok(failures)
}

fn compile(pattern: &str) -> Result<Regex,ToolFailure> {

    let regex = Regex::new(pattern).map_err(|_| ToolFailure("CHECK_SUMMARY_UNAVAILABLE"))?;

    Ok(regex)
}

#[derive(Deserialize)]
struct SearchMessage {
    #[serde(rename="type")]
    kind: String,
    data: Option<SearchData>,
}

#[derive(Deserialize)]
struct SearchData {
    path: Option<SearchText>,
    lines: Option<SearchText>,
    line_number: Option<u64>,
    submatches: Option<Vec<SearchSubmatch>>,
}

#[derive(Deserialize)]
struct SearchText {
    text: Option<String>,
}

#[derive(Deserialize)]
struct SearchSubmatch {
    start: Option<u64>,
}

#[derive(Serialize)]
struct SearchMatch {
    file: Option<String>,
    line: Option<u64>,
    column: Option<u64>,
    text: String,
}

#[derive(Serialize)]
struct SearchBlock {
    file: String,
    start_line: u64,
    end_line: u64,
    match_lines: Vec<u64>,
    snippet: String,
}

pub(crate) fn search_result(result: WorkspaceResult,cwd: &str,query: &str,limit:usize,context_lines:usize) -> Result<Value,ToolFailure> {

    if !matches!(result.exit_code,0|1) {
        let stderr = result.stderr.to_ascii_lowercase();
        if result.exit_code==127 || stderr.contains("rg: not found")
            || (stderr.contains("ripgrep") && stderr.contains("not found"))
        {
            return Err(ToolFailure("RIPGREP_NOT_AVAILABLE"));
        }
        return Err(ToolFailure("CODE_SEARCH_FAILED"));
    }

    let mut matches = Vec::new();
    let mut file_lines: BTreeMap<String, BTreeMap<u64, (bool, String)>> = BTreeMap::new();
    let mut file_order: Vec<String> = Vec::new();

    for line in result.stdout.lines() {
        let Ok(message) = serde_json::from_str::<SearchMessage>(line) else {
            continue;
        };
        let is_match = message.kind=="match";
        let is_context = context_lines>0 && message.kind=="context";
        if !is_match && !is_context {
            continue;
        }
        let Some(data) = message.data else {
            continue;
        };
        let file_name = data.path.and_then(|path| path.text).filter(|path| !path.is_empty());
        let line_num = data.line_number.filter(|line| *line!=0);
        let text = data.lines.and_then(|lines| lines.text).unwrap_or_default();
        let text = text.strip_suffix('\n').map(|line| line.strip_suffix('\r').unwrap_or(line)).unwrap_or(&text);

        if context_lines>0 && let (Some(fname),Some(lnum)) = (file_name.as_ref(),line_num) {
            if !file_lines.contains_key(fname) {
                file_order.push(fname.clone());
            }
            let entry = file_lines.entry(fname.clone()).or_default();
            entry.entry(lnum).and_modify(|(m,_)| *m |= is_match).or_insert((is_match,text.to_owned()));
        }

        if is_match {
            let column = data.submatches.as_ref().and_then(|items| items.first())
                .and_then(|item| item.start).and_then(|start| start.checked_add(1));
            matches.push(SearchMatch {
                file:file_name,line:line_num,column,text:text.to_owned(),
            });
            if matches.len()>=limit {
                break;
            }
        }
    }
    let truncated = result.stdout_truncated || matches.len()>=limit;
    if context_lines==0 {
        return Ok(json!({"cwd":cwd,"query":query,"match_count":matches.len(),"truncated":truncated,"matches":matches}));
    }

    let mut blocks: Vec<SearchBlock> = Vec::new();
    for fname in file_order {
        let Some(lines_map) = file_lines.remove(&fname) else { continue; };
        let mut cur_start: Option<u64> = None;
        let mut cur_end: u64 = 0;
        let mut cur_matches: Vec<u64> = Vec::new();
        let mut cur_rows: Vec<String> = Vec::new();
        for (lnum,(is_match,text)) in lines_map {
            if let Some(start) = cur_start && lnum > cur_end + 1 {
                if !cur_matches.is_empty() {
                    blocks.push(SearchBlock {
                        file:fname.clone(),start_line:start,end_line:cur_end,
                        match_lines:std::mem::take(&mut cur_matches),
                        snippet:std::mem::take(&mut cur_rows).join("\n"),
                    });
                } else {
                    cur_rows.clear();
                }
                cur_start = None;
            }
            if cur_start.is_none() {
                cur_start = Some(lnum);
            }
            cur_end = lnum;
            if is_match {
                cur_matches.push(lnum);
            }
            let marker = if is_match { ">" } else { " " };
            cur_rows.push(format!("{lnum}{marker}| {text}"));
        }
        if let Some(start) = cur_start && !cur_matches.is_empty() {
            blocks.push(SearchBlock {
                file:fname,start_line:start,end_line:cur_end,
                match_lines:cur_matches,snippet:cur_rows.join("\n"),
            });
        }
    }

    Ok(json!({"cwd":cwd,"query":query,"context_lines":context_lines,"match_count":matches.len(),
        "truncated":truncated,"blocks":blocks,"matches":matches}))
}


/// snapshot_command
///
/// @description One bounded read-only Git inspection. NUL-delimited metadata
/// and porcelain status avoid ambiguous newline or rename-arrow parsing.
pub(crate) fn snapshot_command(base: Option<&str>) -> String {

    use crate::services::mcp_tool_service::shell_quote;
    let mut command = String::from(r#"git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 41
root=$(git rev-parse --show-toplevel) || exit 43
branch=$(git symbolic-ref --short -q HEAD || true)
head=$(git rev-parse --verify HEAD) || exit 43
upstream=$(git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null || true)
if [ -n "$upstream" ]; then
    counts=$(git rev-list --left-right --count "HEAD...$upstream") || exit 43
else
    counts=$(printf '0\t0')
fi
base_sha=''
merge_base=''
"#);
    if let Some(base) = base {
        let quoted = shell_quote(&format!("{base}^{{commit}}"));
        command.push_str(&format!("base_sha=$(git rev-parse --verify --end-of-options {quoted} 2>/dev/null) || exit 42\n"));
        command.push_str(r#"if merge_base=$(git merge-base "$head" "$base_sha"); then
    :
else
    merge_status=$?
    if [ "$merge_status" -gt 1 ]; then exit 43; fi
fi
"#);
    }
    command.push_str(r#"printf '%s\000' "$root" "$branch" "$head" "$upstream" "$counts" "$base_sha" "$merge_base"
git --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 -z --untracked-files=normal
"#);

    command
}

#[derive(Serialize)]
struct ChangedFile {
    path: String,
    status: String,
}

pub(crate) fn snapshot_result(result: WorkspaceResult,repo: &str,base: &Option<String>) -> Result<Value,ToolFailure> {

    match result.exit_code {
        0 => {}
        41 => return Err(ToolFailure("NOT_A_GIT_REPOSITORY")),
        42 => return Err(ToolFailure("INVALID_GIT_REF")),
        _ => return Err(ToolFailure("GIT_COMMAND_FAILED")),
    }
    if result.stdout_truncated || !result.stdout.ends_with('\0') {
        return Err(ToolFailure("GIT_OUTPUT_TRUNCATED"));
    }

    let mut fields = result.stdout.split_terminator('\0');
    let root = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
    let branch = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
    let head = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
    let upstream = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
    let counts = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
    let base_sha = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
    let merge_base = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;

    if root.is_empty() || !valid_oid(head)
        || (base.is_some() && !valid_oid(base_sha))
        || (base.is_none() && (!base_sha.is_empty() || !merge_base.is_empty()))
        || (!merge_base.is_empty() && !valid_oid(merge_base))
    {
        return Err(ToolFailure("WORKER_INVALID_RESULT"));
    }

    let (ahead,behind) = counts.split_once('\t').ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
    let ahead = ahead.parse::<u64>().map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
    let behind = behind.parse::<u64>().map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;
    let mut changed_files = Vec::new();
    while let Some(record) = fields.next() {
        let bytes = record.as_bytes();
        if bytes.len()<4 || bytes[2]!=b' ' || !bytes[..2].iter().all(|byte| b" MADRCUT?!".contains(byte)) {
            return Err(ToolFailure("WORKER_INVALID_RESULT"));
        }

        let status = &record[..2];
        let path = &record[3..];
        // Porcelain v1 -z puts destination first; consume source separately.
        if status.contains('R') || status.contains('C') {
            let source = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
            if source.is_empty() {
                return Err(ToolFailure("WORKER_INVALID_RESULT"));
            }
        }
        changed_files.push(ChangedFile {path:path.to_owned(),status:status.to_owned()});
    }
    let response = json!({"repo":repo,"root":root,"branch":nonempty(branch),"head":head,
        "upstream":nonempty(upstream),"dirty":!changed_files.is_empty(),"ahead":ahead,"behind":behind,
        "changed_files":changed_files,"base":base,"base_sha":nonempty(base_sha),"merge_base":nonempty(merge_base)});

    Ok(response)
}

fn valid_oid(value: &str) -> bool {

    (matches!(value.len(),40|64) && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn nonempty(value: &str) -> Option<&str> {

    if value.is_empty() {None} else {Some(value)}
}


const DIFF_STATS_MARKER: &str = "\0\0BR_NUMSTAT\0";
const DIFF_TEXT_MARKER: &str = "\0\0BR_DIFF\0";

/// diff_command
///
/// @description Gather metadata and patch in a single Worker job, resolving
/// the base once. This is not a transactional working-tree snapshot.
pub(crate) fn diff_command(base: &str,paths: &[String],context_lines: u64) -> String {

    use crate::services::mcp_tool_service::shell_quote;
    let quoted_ref = shell_quote(&format!("{base}^{{commit}}"));
    let mut suffix = String::from(" \"$base_sha\" --");
    for path in paths {
        suffix.push(' ');
        suffix.push_str(&shell_quote(path));
    }

    let git = "git --no-optional-locks -c core.fsmonitor=false -c color.ui=false diff --no-ext-diff --no-textconv --find-renames";
    let command = format!(
        "git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 41\nbase_sha=$(git rev-parse --verify --end-of-options {quoted_ref} 2>/dev/null) || exit 42\n{git} --name-status -z{suffix} || exit 43\nprintf '\\000\\000BR_NUMSTAT\\000'\n{git} --numstat -z{suffix} || exit 43\nprintf '\\000\\000BR_DIFF\\000'\n{git} --unified={context_lines}{suffix}\n"
    );

    command
}

#[derive(Serialize)]
struct DiffFile {
    path: String,
    status: String,
    additions: Option<u64>,
    deletions: Option<u64>,
}

pub(crate) fn diff_result(result: WorkspaceResult,repo: &str,base: &str,max_diff_bytes: usize) -> Result<Value,ToolFailure> {

    use std::collections::HashMap;

    match result.exit_code {
        0 => {}
        41 => return Err(ToolFailure("NOT_A_GIT_REPOSITORY")),
        42 => return Err(ToolFailure("INVALID_GIT_REF")),
        _ => return Err(ToolFailure("GIT_COMMAND_FAILED")),
    }
    let (names,rest) = result.stdout.split_once(DIFF_STATS_MARKER).ok_or(ToolFailure("GIT_OUTPUT_TRUNCATED"))?;
    let (stats,patch) = rest.split_once(DIFF_TEXT_MARKER).ok_or(ToolFailure("GIT_OUTPUT_TRUNCATED"))?;
    if names.len().saturating_add(stats.len())>512*1024
        || (!names.is_empty() && !names.ends_with('\0'))
        || (!stats.is_empty() && !stats.ends_with('\0'))
    {
        return Err(ToolFailure("GIT_OUTPUT_TRUNCATED"));
    }

    let mut files = Vec::new();
    let mut indices = HashMap::new();
    let mut records = names.split_terminator('\0');
    while let Some(status) = records.next() {
        if status.is_empty() || !b"ACDMRTUXB".contains(&status.as_bytes()[0])
            || !status.as_bytes()[1..].iter().all(u8::is_ascii_digit) {
            return Err(ToolFailure("WORKER_INVALID_RESULT"));
        }
        let mut path = records.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
        if status.starts_with('R') || status.starts_with('C') {
            if path.is_empty() {
                return Err(ToolFailure("WORKER_INVALID_RESULT"));
            }
            path = records.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
        }
        if path.is_empty() || indices.insert(path,files.len()).is_some() {
            return Err(ToolFailure("WORKER_INVALID_RESULT"));
        }
        files.push(DiffFile {path:path.to_owned(),status:status.to_owned(),additions:None,deletions:None});
    }

    let mut seen = std::collections::HashSet::new();
    let mut records = stats.split_terminator('\0');
    while let Some(record) = records.next() {
        let mut fields = record.splitn(3,'\t');
        let added = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
        let deleted = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
        let mut path = fields.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
        if path.is_empty() {
            let source = records.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
            if source.is_empty() {
                return Err(ToolFailure("WORKER_INVALID_RESULT"));
            }
            path = records.next().ok_or(ToolFailure("WORKER_INVALID_RESULT"))?;
        }

        let index = *indices.get(path).ok_or(ToolFailure("GIT_METADATA_CHANGED"))?;
        if !seen.insert(index) {
            return Err(ToolFailure("GIT_METADATA_CHANGED"));
        }
        files[index].additions = parse_numstat(added)?;
        files[index].deletions = parse_numstat(deleted)?;
    }
    if seen.len()!=files.len() {
        return Err(ToolFailure("GIT_METADATA_CHANGED"));
    }

    let mut end = patch.len().min(max_diff_bytes);
    while !patch.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = result.stdout_truncated || end<patch.len();
    let response = json!({"repo":repo,"base":base,"file_count":files.len(),"files":files,
        "diff":&patch[..end],"diff_bytes":end,"diff_truncated":truncated});

    Ok(response)
}

fn parse_numstat(value: &str) -> Result<Option<u64>,ToolFailure> {

    if value=="-" {
        return Ok(None);
    }
    let count = value.parse::<u64>().map_err(|_| ToolFailure("WORKER_INVALID_RESULT"))?;

    Ok(Some(count))
}

const PROFILE_HEAD_MARKER: &str = "\n__MCP_PROFILE_HEAD__\n";
const PROFILE_FILES_MARKER: &str = "\n__MCP_PROFILE_FILES__\n";
const PROFILE_PKG_MARKER: &str = "\n__MCP_PROFILE_PKG__\n";
const PROFILE_VERIFY_MARKER: &str = "\n__MCP_PROFILE_VERIFY__\n";
const PROFILE_AGENTS_MARKER: &str = "\n__MCP_PROFILE_AGENTS__\n";
const PROFILE_CACHE_TTL: Duration = Duration::from_secs(300);
const PROFILE_CACHE_MAX: usize = 64;

#[derive(Clone,Serialize)]
struct SuggestedCheck {
    label: String,
    command: String,
    scope: String,
    reason: String,
}

#[derive(Clone,Serialize)]
struct CachedProfile {
    head: Option<String>,
    stacks: Vec<String>,
    package_manager: Option<String>,
    scripts: BTreeMap<String,String>,
    verify_rules: Value,
    agents_excerpt: Option<String>,
}

fn profile_cache() -> &'static Mutex<HashMap<(String,String),(Instant,CachedProfile)>> {
    static CACHE: OnceLock<Mutex<HashMap<(String,String),(Instant,CachedProfile)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn profile_command() -> String {
    "printf '\n__MCP_PROFILE_HEAD__\n'; git rev-parse HEAD 2>/dev/null || true; \
     printf '\n__MCP_PROFILE_FILES__\n'; ls -1a 2>/dev/null | head -n 60; \
     printf '\n__MCP_PROFILE_PKG__\n'; [ -f package.json ] && head -c 16384 package.json || true; \
     printf '\n__MCP_PROFILE_VERIFY__\n'; [ -f .mcp-verify.json ] && head -c 8192 .mcp-verify.json || true; \
     printf '\n__MCP_PROFILE_AGENTS__\n'; if [ -f AGENTS.md ]; then head -c 4096 AGENTS.md; elif [ -f CLAUDE.md ]; then head -c 4096 CLAUDE.md; fi".to_owned()
}

pub(crate) fn profile_result(
    result: WorkspaceResult,
    worker_id: &str,
    repo: &str,
    changed_paths: &[String],
    refresh: bool,
) -> Result<Value,ToolFailure> {
    let parsed = parse_profile_output(&result.stdout);
    let cache_key = (worker_id.to_owned(),repo.to_owned());
    let mut cached = false;
    let profile = if !refresh {
        if let Ok(mut map) = profile_cache().lock() {
            if let Some((stored_at,prev)) = map.get(&cache_key) {
                if stored_at.elapsed() < PROFILE_CACHE_TTL && prev.head == parsed.head {
                    cached = true;
                    prev.clone()
                } else {
                    map.insert(cache_key.clone(),(Instant::now(),parsed.clone()));
                    parsed
                }
            } else {
                if map.len() >= PROFILE_CACHE_MAX {
                    map.clear();
                }
                map.insert(cache_key.clone(),(Instant::now(),parsed.clone()));
                parsed
            }
        } else {
            parsed
        }
    } else {
        if let Ok(mut map) = profile_cache().lock() {
            map.insert(cache_key,(Instant::now(),parsed.clone()));
        }
        parsed
    };

    let suggested_checks = suggest_checks(&profile,changed_paths);
    Ok(json!({
        "repo": repo,
        "cached": cached,
        "head": profile.head,
        "stacks": profile.stacks,
        "package_manager": profile.package_manager,
        "scripts": profile.scripts,
        "agents_excerpt": profile.agents_excerpt,
        "changed_paths": changed_paths,
        "suggested_checks": suggested_checks,
    }))
}

fn parse_profile_output(stdout: &str) -> CachedProfile {
    let section = |start: &str,end: Option<&str>| -> &str {
        let Some((_,rest)) = stdout.split_once(start) else { return ""; };
        match end {
            Some(marker) => rest.split_once(marker).map_or(rest,|(body,_)| body),
            None => rest,
        }
    };
    let head = section(PROFILE_HEAD_MARKER,Some(PROFILE_FILES_MARKER)).trim();
    let head = (!head.is_empty()).then(|| head.to_owned());
    let files_raw = section(PROFILE_FILES_MARKER,Some(PROFILE_PKG_MARKER));
    let files: Vec<&str> = files_raw.lines().map(str::trim).filter(|l| !l.is_empty()).collect();

    let mut stacks = Vec::new();
    if files.contains(&"package.json") { stacks.push("node".to_owned()); }
    if files.contains(&"tsconfig.json") { stacks.push("typescript".to_owned()); }
    if files.contains(&"Cargo.toml") || (files.contains(&"gateway") && files.contains(&"worker")) { stacks.push("rust".to_owned()); }
    if files.contains(&"go.mod") { stacks.push("go".to_owned()); }
    if files.contains(&"pyproject.toml") || files.contains(&"pytest.ini") { stacks.push("python".to_owned()); }
    if files.contains(&"composer.json") { stacks.push("php".to_owned()); }

    let package_manager = if files.contains(&"pnpm-lock.yaml") {
        Some("pnpm".to_owned())
    } else if files.contains(&"yarn.lock") {
        Some("yarn".to_owned())
    } else if files.contains(&"bun.lockb") || files.contains(&"bun.lock") {
        Some("bun".to_owned())
    } else if files.contains(&"package-lock.json") || files.contains(&"package.json") {
        Some("npm".to_owned())
    } else {
        None
    };

    let pkg_raw = section(PROFILE_PKG_MARKER,Some(PROFILE_VERIFY_MARKER)).trim();
    let mut scripts = BTreeMap::new();
    if let Ok(pkg) = serde_json::from_str::<Value>(pkg_raw) && let Some(obj) = pkg.get("scripts").and_then(Value::as_object) {
        for (k,v) in obj {
            if let Some(cmd) = v.as_str() {
                scripts.insert(k.clone(),cmd.to_owned());
            }
        }
    }

    let verify_raw = section(PROFILE_VERIFY_MARKER,Some(PROFILE_AGENTS_MARKER)).trim();
    let verify_rules = serde_json::from_str::<Value>(verify_raw).unwrap_or(Value::Null);

    let agents_raw = section(PROFILE_AGENTS_MARKER,None).trim();
    let agents_excerpt = (!agents_raw.is_empty()).then(|| agents_raw.to_owned());

    CachedProfile {head,stacks,package_manager,scripts,verify_rules,agents_excerpt}
}

fn suggest_checks(profile: &CachedProfile,changed_paths: &[String]) -> Vec<SuggestedCheck> {
    let mut checks: Vec<SuggestedCheck> = Vec::new();
    let pm = profile.package_manager.as_deref().unwrap_or("npm");
    let run = |script: &str| if pm == "npm" { format!("npm run {script}") } else { format!("{pm} {script}") };

    let ts_files: Vec<&str> = changed_paths.iter().map(String::as_str)
        .filter(|p| p.ends_with(".ts") || p.ends_with(".tsx") || p.ends_with(".js") || p.ends_with(".jsx"))
        .collect();
    let rs_files: Vec<&str> = changed_paths.iter().map(String::as_str)
        .filter(|p| p.ends_with(".rs")).collect();
    let go_files: Vec<&str> = changed_paths.iter().map(String::as_str)
        .filter(|p| p.ends_with(".go")).collect();
    let py_files: Vec<&str> = changed_paths.iter().map(String::as_str)
        .filter(|p| p.ends_with(".py")).collect();

    if !ts_files.is_empty() || (changed_paths.is_empty() && profile.stacks.iter().any(|s| s == "node" || s == "typescript")) {
        if !ts_files.is_empty() && (profile.scripts.contains_key("lint") || profile.stacks.iter().any(|s| s == "typescript")) {
            let quoted: Vec<String> = ts_files.iter().take(10)
                .map(|f| crate::services::mcp_tool_service::shell_quote(f)).collect();
            checks.push(SuggestedCheck {
                label: "Targeted lint".into(),
                command: format!("npx eslint {}",quoted.join(" ")),
                scope: "changed_files".into(),
                reason: "Lint only modified TS/JS files first for fastest feedback".into(),
            });
        }
        for key in ["typecheck","type-check","check-types"] {
            if profile.scripts.contains_key(key) {
                checks.push(SuggestedCheck {
                    label: "Typecheck".into(),
                    command: run(key),
                    scope: "project".into(),
                    reason: format!("Run package.json script '{key}'"),
                });
                break;
            }
        }
        if profile.scripts.contains_key("test") {
            checks.push(SuggestedCheck {
                label: "Test suite".into(),
                command: run("test"),
                scope: "project".into(),
                reason: "Run package.json test script".into(),
            });
        }
    }

    if !rs_files.is_empty() || (changed_paths.is_empty() && profile.stacks.iter().any(|s| s == "rust")) {
        let has_gateway = rs_files.iter().any(|p| p.starts_with("gateway/"));
        let has_worker = rs_files.iter().any(|p| p.starts_with("worker/"));
        if has_worker {
            checks.push(SuggestedCheck {
                label: "Worker unit tests".into(),
                command: "cargo test --manifest-path worker/Cargo.toml --lib".into(),
                scope: "crate:worker".into(),
                reason: "Modified Rust files under worker/".into(),
            });
        }
        if has_gateway {
            checks.push(SuggestedCheck {
                label: "Gateway unit tests".into(),
                command: "cargo test --manifest-path gateway/Cargo.toml --lib".into(),
                scope: "crate:gateway".into(),
                reason: "Modified Rust files under gateway/".into(),
            });
        }
        if !has_worker && !has_gateway {
            checks.push(SuggestedCheck {
                label: "Cargo test".into(),
                command: "cargo test --lib".into(),
                scope: "crate".into(),
                reason: "Run Rust unit tests".into(),
            });
        }
    }

    if !go_files.is_empty() || (changed_paths.is_empty() && profile.stacks.iter().any(|s| s == "go")) {
        checks.push(SuggestedCheck {
            label: "Go test".into(),
            command: "go test ./...".into(),
            scope: "module".into(),
            reason: "Run Go unit tests".into(),
        });
    }

    if !py_files.is_empty() || (changed_paths.is_empty() && profile.stacks.iter().any(|s| s == "python")) {
        checks.push(SuggestedCheck {
            label: "Pytest".into(),
            command: "pytest -q".into(),
            scope: "project".into(),
            reason: "Run Python tests".into(),
        });
    }

    checks
}

pub(crate) fn glob_command(pattern: Option<&str>, max_depth: Option<u64>, hidden: bool) -> String {
    let mut parts = vec!["rg".to_owned(), "--files".to_owned(), "--color=never".to_owned()];
    if hidden {
        parts.push("--hidden".to_owned());
        parts.push("--glob".to_owned());
        parts.push("'!.git'".to_owned());
    }
    if let Some(depth) = max_depth {
        parts.push("--max-depth".to_owned());
        parts.push(depth.to_string());
    }
    if let Some(pat) = pattern.map(str::trim).filter(|p| !p.is_empty()) {
        parts.push("--glob".to_owned());
        parts.push(crate::services::mcp_tool_service::shell_quote(pat));
    }
    parts.join(" ")
}

pub(crate) fn glob_result(
    result: WorkspaceResult,
    cwd: &str,
    pattern: Option<&str>,
    max_results: usize,
) -> Result<Value, ToolFailure> {
    if result.exit_code == 127
        || (result.exit_code != 0 && result.stderr.to_ascii_lowercase().contains("rg: not found"))
        || (result.exit_code != 0 && result.stderr.to_ascii_lowercase().contains("ripgrep not found"))
    {
        return Err(ToolFailure("RIPGREP_NOT_AVAILABLE"));
    }
    if result.exit_code > 1 {
        return Err(ToolFailure("CODE_SEARCH_FAILED"));
    }
    let mut files: Vec<String> = result
        .stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    files.sort();
    let total = files.len();
    let truncated = total > max_results || result.stdout_truncated;
    files.truncate(max_results);
    Ok(json!({
        "cwd": cwd,
        "pattern": pattern,
        "total": total,
        "returned": files.len(),
        "truncated": truncated,
        "files": files,
    }))
}

pub(crate) fn outline_result(
    path: &str,
    real_path: &str,
    sha256: &str,
    text: &str,
    max_symbols: usize,
) -> Value {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let language = match ext.as_str() {
        "ts" | "tsx" | "mts" | "cts" => "typescript",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "rs" => "rust",
        "php" => "php",
        "py" => "python",
        "go" => "go",
        _ => "generic",
    };

    let mut symbols: Vec<Value> = Vec::new();
    let mut total_lines = 0_usize;
    let mut truncated = false;

    for (idx, raw_line) in text.lines().enumerate() {
        total_lines = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
        {
            continue;
        }
        let parsed = match language {
            "typescript" | "javascript" => parse_ts_js_symbol(trimmed),
            "rust" => parse_rust_symbol(trimmed),
            "php" => parse_php_symbol(trimmed),
            "python" => parse_python_symbol(raw_line, trimmed),
            "go" => parse_go_symbol(trimmed),
            _ => parse_generic_symbol(trimmed),
        };
        if let Some((kind, name)) = parsed {
            if symbols.len() >= max_symbols {
                truncated = true;
                continue;
            }
            let signature: String = trimmed.chars().take(160).collect();
            symbols.push(json!({
                "kind": kind,
                "name": name,
                "line": idx + 1,
                "signature": signature,
            }));
        }
    }

    json!({
        "path": path,
        "real_path": real_path,
        "sha256": sha256,
        "language": language,
        "total_lines": total_lines,
        "symbol_count": symbols.len(),
        "truncated": truncated,
        "symbols": symbols,
    })
}

fn first_ident(s: &str) -> Option<String> {
    let s = s.trim_start();
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .unwrap_or(s.len());
    if end == 0 {
        None
    } else {
        Some(s[..end].to_owned())
    }
}

fn parse_ts_js_symbol(trimmed: &str) -> Option<(&'static str, String)> {
    let s = trimmed
        .strip_prefix("export default ")
        .or_else(|| trimmed.strip_prefix("export "))
        .unwrap_or(trimmed);
    let s = s.strip_prefix("declare ").unwrap_or(s);
    let s = s.strip_prefix("abstract ").unwrap_or(s);
    let s = s.strip_prefix("async ").unwrap_or(s);
    if let Some(rest) = s.strip_prefix("function ") {
        return first_ident(rest.trim_start_matches('*')).map(|n| ("function", n));
    }
    if let Some(rest) = s.strip_prefix("class ") {
        return first_ident(rest).map(|n| ("class", n));
    }
    if let Some(rest) = s.strip_prefix("interface ") {
        return first_ident(rest).map(|n| ("interface", n));
    }
    if let Some(rest) = s.strip_prefix("type ") {
        return first_ident(rest).map(|n| ("type", n));
    }
    if let Some(rest) = s.strip_prefix("enum ") {
        return first_ident(rest).map(|n| ("enum", n));
    }
    if let Some(rest) = s.strip_prefix("const ")
        && (trimmed.starts_with("export ") || rest.contains("=>"))
    {
        return first_ident(rest).map(|n| ("const", n));
    }
    // Class methods: public/private/protected [static] [async] name(
    for vis in ["public ", "private ", "protected "] {
        if let Some(mut rest) = trimmed.strip_prefix(vis) {
            rest = rest.strip_prefix("static ").unwrap_or(rest);
            rest = rest.strip_prefix("async ").unwrap_or(rest);
            if rest.contains('(') && !rest.starts_with("constructor") {
                return first_ident(rest).map(|n| ("method", n));
            }
        }
    }
    None
}

fn parse_rust_symbol(trimmed: &str) -> Option<(&'static str, String)> {
    let mut s = trimmed;
    if let Some(rest) = s.strip_prefix("pub(")
        && let Some(idx) = rest.find(") ")
    {
        s = &rest[idx + 2..];
    } else if let Some(rest) = s.strip_prefix("pub ") {
        s = rest;
    }
    s = s.strip_prefix("async ").unwrap_or(s);
    s = s.strip_prefix("unsafe ").unwrap_or(s);
    s = s.strip_prefix("const ").unwrap_or(s);
    if let Some(rest) = s.strip_prefix("fn ") {
        return first_ident(rest).map(|n| ("fn", n));
    }
    if let Some(rest) = s.strip_prefix("struct ") {
        return first_ident(rest).map(|n| ("struct", n));
    }
    if let Some(rest) = s.strip_prefix("enum ") {
        return first_ident(rest).map(|n| ("enum", n));
    }
    if let Some(rest) = s.strip_prefix("trait ") {
        return first_ident(rest).map(|n| ("trait", n));
    }
    if let Some(rest) = s.strip_prefix("mod ") {
        return first_ident(rest).map(|n| ("mod", n));
    }
    if let Some(rest) = s.strip_prefix("type ") {
        return first_ident(rest).map(|n| ("type", n));
    }
    if let Some(rest) = s.strip_prefix("impl")
        && rest.starts_with(|c: char| c.is_whitespace() || c == '<')
    {
        let label = rest.trim_end_matches('{').trim();
        let short: String = label.chars().take(60).collect();
        if !short.is_empty() {
            return Some(("impl", short));
        }
    }
    None
}

fn parse_php_symbol(trimmed: &str) -> Option<(&'static str, String)> {
    let mut s = trimmed;
    for kw in ["final ", "abstract ", "readonly ", "public ", "protected ", "private ", "static "] {
        if let Some(rest) = s.strip_prefix(kw) {
            s = rest;
        }
    }
    if let Some(rest) = s.strip_prefix("class ") {
        return first_ident(rest).map(|n| ("class", n));
    }
    if let Some(rest) = s.strip_prefix("interface ") {
        return first_ident(rest).map(|n| ("interface", n));
    }
    if let Some(rest) = s.strip_prefix("trait ") {
        return first_ident(rest).map(|n| ("trait", n));
    }
    if let Some(rest) = s.strip_prefix("enum ") {
        return first_ident(rest).map(|n| ("enum", n));
    }
    if let Some(rest) = s.strip_prefix("function ") {
        return first_ident(rest.trim_start_matches('&')).map(|n| ("function", n));
    }
    None
}

fn parse_python_symbol(raw_line: &str, trimmed: &str) -> Option<(&'static str, String)> {
    let indent = raw_line.len() - raw_line.trim_start().len();
    let s = trimmed.strip_prefix("async ").unwrap_or(trimmed);
    if let Some(rest) = s.strip_prefix("class ") {
        return first_ident(rest).map(|n| ("class", n));
    }
    if let Some(rest) = s.strip_prefix("def ") {
        let kind = if indent == 0 { "function" } else { "method" };
        return first_ident(rest).map(|n| (kind, n));
    }
    None
}

fn parse_go_symbol(trimmed: &str) -> Option<(&'static str, String)> {
    if let Some(rest) = trimmed.strip_prefix("func ") {
        let after_recv = if let Some(r) = rest.strip_prefix('(') {
            r.find(") ").map(|i| &r[i + 2..]).unwrap_or(rest)
        } else {
            rest
        };
        let kind = if rest.starts_with('(') { "method" } else { "func" };
        return first_ident(after_recv).map(|n| (kind, n));
    }
    if let Some(rest) = trimmed.strip_prefix("type ") {
        return first_ident(rest).map(|n| ("type", n));
    }
    None
}

fn parse_generic_symbol(trimmed: &str) -> Option<(&'static str, String)> {
    for (kw, kind) in [("function ", "function"), ("class ", "class"), ("def ", "function"), ("fn ", "fn")] {
        if let Some(rest) = trimmed.strip_prefix(kw) {
            return first_ident(rest).map(|n| (kind, n));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_summary_preserves_tap_php_and_pytest_counts() {

        let cases = [
            ("# tests 5\n# pass 4\n# fail 1\n# skipped 0",json!({"tests":5,"passed":4,"failed":1,"skipped":0,"errors":null,"assertions":null})),
            ("Tests: 10, Assertions: 23, Failures: 2, Errors: 1, Skipped: 1",json!({"tests":10,"passed":6,"failed":2,"skipped":1,"errors":1,"assertions":23})),
            ("2 passed, 1 failed, 3 skipped, 1 error",json!({"tests":7,"passed":2,"failed":1,"skipped":3,"errors":1,"assertions":null})),
            ("build complete",Value::Null),
        ];
        for (text,expected) in cases {
            let summary = parse_summary(text).expect("summary");
            assert_eq!(serde_json::to_value(summary).expect("serialize"),expected);
        }
    }

    #[test]
    fn check_tail_and_failure_lines_are_bounded() {

        assert_eq!(tail_text("one\r\ntwo\r\nthree\n",2),"two\nthree");
        assert_eq!(tail_text("one\n\n",1),"");
        let line = format!("FAIL {}","x".repeat(2000));
        let output = vec![line;30].join("\n");
        let failures = failure_lines(&output).expect("failure lines");
        assert_eq!(failures.len(),20);
        assert!(failures.iter().all(|line| line.len()==1000));
    }
    #[test]
    fn search_distinguishes_no_matches_and_missing_ripgrep() {

        for (exit_code,stderr,expected) in [
            (1,"",None),
            (127,"sh: rg: not found",Some("RIPGREP_NOT_AVAILABLE")),
            (2,"ripgrep not found",Some("RIPGREP_NOT_AVAILABLE")),
            (2,"invalid regex",Some("CODE_SEARCH_FAILED")),
        ] {
            let result = WorkspaceResult {exit_code,stdout:String::new(),stderr:stderr.to_owned(),
                duration_ms:0,stdout_truncated:false,stderr_truncated:false};
            let response = search_result(result,"/fixture","needle",50,0);
            if let Some(code) = expected {
                assert!(matches!(response,Err(ToolFailure(actual)) if actual==code));
            } else {
                let response = response.expect("empty result");
                assert_eq!(response["matches"],json!([]));
                assert_eq!(response["match_count"],0);
                assert_eq!(response["truncated"],false);
            }
        }
    }

    #[test]
    fn search_with_context_lines_merges_contiguous_blocks() {
        let stdout = [
            r#"{"type":"context","data":{"path":{"text":"a.rs"},"lines":{"text":"line 1\n"},"line_number":1}}"#,
            r#"{"type":"match","data":{"path":{"text":"a.rs"},"lines":{"text":"needle 2\n"},"line_number":2,"submatches":[{"start":0}]}}"#,
            r#"{"type":"context","data":{"path":{"text":"a.rs"},"lines":{"text":"line 3\n"},"line_number":3}}"#,
            r#"{"type":"match","data":{"path":{"text":"a.rs"},"lines":{"text":"needle 4\n"},"line_number":4,"submatches":[{"start":0}]}}"#,
        ].join("\n");
        let result = WorkspaceResult {exit_code:0,stdout,stderr:String::new(),duration_ms:5,stdout_truncated:false,stderr_truncated:false};
        let out = search_result(result,"/repo","needle",50,1).expect("context search");
        assert_eq!(out["match_count"],2);
        assert_eq!(out["blocks"].as_array().unwrap().len(),1);
        assert_eq!(out["blocks"][0]["start_line"],1);
        assert_eq!(out["blocks"][0]["end_line"],4);
        assert_eq!(out["blocks"][0]["match_lines"],json!([2,4]));
    }

    #[test]
    fn repo_profile_parses_scripts_and_suggests_targeted_checks() {
        let stdout = format!(
            "{PROFILE_HEAD_MARKER}abc123{PROFILE_FILES_MARKER}package.json\ntsconfig.json\npnpm-lock.yaml\n{PROFILE_PKG_MARKER}{{\"scripts\":{{\"lint\":\"eslint .\",\"typecheck\":\"tsc --noEmit\",\"test\":\"vitest run\"}}}}{PROFILE_VERIFY_MARKER}{PROFILE_AGENTS_MARKER}# Agent Rules\nAlways run typecheck."
        );
        let result = WorkspaceResult {exit_code:0,stdout,stderr:String::new(),duration_ms:8,stdout_truncated:false,stderr_truncated:false};
        let out = profile_result(result,"w-1","/repo",&["src/dto/user.dto.ts".into()],true).expect("profile");
        assert_eq!(out["package_manager"],"pnpm");
        let checks = out["suggested_checks"].as_array().unwrap();
        assert!(checks.iter().any(|c| c["command"].as_str().unwrap().contains("eslint")));
        assert!(checks.iter().any(|c| c["command"] == "pnpm typecheck"));
    }

    #[test]
    fn glob_and_code_outline_extract_files_and_symbols() {
        let glob_ws = WorkspaceResult {
            exit_code: 0,
            stdout: "src/b.rs\nsrc/a.rs\n".into(),
            stderr: String::new(),
            duration_ms: 4,
            stdout_truncated: false,
            stderr_truncated: false,
        };
        let glob_out = glob_result(glob_ws, "/repo", Some("*.rs"), 10).expect("glob");
        assert_eq!(glob_out["total"], 2);
        assert_eq!(glob_out["files"], json!(["src/a.rs", "src/b.rs"]));

        let ts_src = "export interface User { id: string; }\nexport class UserService {\n  public async getUser(id: string) {}\n}\nexport const helper = () => 1;\n";
        let ts_out = outline_result("user.ts", "/repo/user.ts", "abc", ts_src, 50);
        assert_eq!(ts_out["language"], "typescript");
        assert_eq!(ts_out["symbol_count"], 4);

        let rs_src = "pub struct App;\nimpl App {\n    pub async fn run(&self) {}\n}\n";
        let rs_out = outline_result("app.rs", "/repo/app.rs", "def", rs_src, 50);
        assert_eq!(rs_out["language"], "rust");
        assert_eq!(rs_out["symbol_count"], 3);
    }

    #[test]
    fn cargo_test_summary_parses_ignored_as_skipped() {
        let summary = parse_summary("test result: ok. 42 passed; 0 failed; 3 ignored; 0 measured").expect("summary").expect("some");
        assert_eq!(summary.passed,Some(42));
        assert_eq!(summary.failed,Some(0));
        assert_eq!(summary.skipped,Some(3));
        assert_eq!(summary.tests,Some(45));
    }

    #[test]
    fn git_parser_handles_empty_and_inconsistent_metadata() {

        let empty = format!("{DIFF_STATS_MARKER}{DIFF_TEXT_MARKER}");
        let result = WorkspaceResult {exit_code:0,stdout:empty,stderr:String::new(),duration_ms:0,
            stdout_truncated:false,stderr_truncated:false};
        let response = diff_result(result,"/fixture","HEAD",1024).expect("empty diff");
        assert_eq!(response["file_count"],0);
        assert_eq!(response["diff"],"");

        let inconsistent = format!("M\0file.txt\0{DIFF_STATS_MARKER}1\t1\tother.txt\0{DIFF_TEXT_MARKER}");
        let result = WorkspaceResult {exit_code:0,stdout:inconsistent,stderr:String::new(),duration_ms:0,
            stdout_truncated:false,stderr_truncated:false};
        assert!(matches!(diff_result(result,"/fixture","HEAD",1024),Err(ToolFailure("GIT_METADATA_CHANGED"))));
    }

    #[test]
    #[ignore = "requires read-only development Git database at /fixture-git"]
    fn actual_git_commands_in_explicit_disposable_fixture() {

        // All checkout and staging occur in a disposable directory.

        use std::process::Command;
        let directory = tempfile::tempdir().expect("disposable Git directory");
        let repository = directory.path().join("repo");
        let status = Command::new("git").args(["clone","--shared","--single-branch","--branch","dev/laravel-rust-v4","/fixture-git"])
            .arg(&repository).status().expect("clone read-only development Git fixture");
        assert!(status.success());

        let before = run_git_fixture(&repository,&snapshot_command(Some("HEAD")));
        let before = snapshot_result(before,"fixture",&Some("HEAD".to_owned())).expect("actual clean snapshot");
        assert_eq!(before["dirty"],false);
        assert_eq!(before["head"],before["base_sha"]);

        let original = repository.join("README.md");
        assert!(original.is_file());
        let renamed = repository.join("fixture -> renamed.md");
        std::fs::rename(&original,&renamed).expect("rename disposable file");
        let status = Command::new("git").current_dir(&repository).args(["add","-A","--","README.md","fixture -> renamed.md"]).status().expect("stage disposable rename");
        assert!(status.success());
        let snapshot = run_git_fixture(&repository,&snapshot_command(None));
        let snapshot = snapshot_result(snapshot,"fixture",&None).expect("actual dirty snapshot");
        assert_eq!(snapshot["dirty"],true);
        assert_eq!(snapshot["changed_files"],json!([{"path":"fixture -> renamed.md","status":"R "}]));

        let diff = run_git_fixture(&repository,&diff_command("HEAD",&[],5));
        let diff = diff_result(diff,"fixture","HEAD",512*1024).expect("actual Git diff");
        assert_eq!(diff["files"],json!([{"path":"fixture -> renamed.md","status":"R100","additions":0,"deletions":0}]));
        assert!(diff["diff"].as_str().expect("diff").contains("rename from README.md"));
        assert_eq!(diff["diff_truncated"],false);
        println!("PASS: actual Git snapshot and rename diff in disposable clone");
    }

    fn run_git_fixture(repository: &std::path::Path,command: &str) -> WorkspaceResult {

        let output = std::process::Command::new("sh").arg("-ec").arg(command)
            .current_dir(repository).output().expect("run fixed Git fixture command");
        WorkspaceResult {
            exit_code:i64::from(output.status.code().expect("exit code")),
            stdout:String::from_utf8(output.stdout).expect("fixture stdout"),
            stderr:String::from_utf8(output.stderr).expect("fixture stderr"),
            duration_ms:0,stdout_truncated:false,stderr_truncated:false,
        }
    }

}
