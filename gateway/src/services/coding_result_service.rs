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
        let counts = compile(r"(?i)(\d+)\s+(passed|failed|skipped|errors?|xfailed|xpassed)\b")?;
        let mut last = CheckSummary::default();
        let mut singular_error = None;
        for capture in counts.captures_iter(text) {
            let count = capture[1].parse().ok();
            match capture[2].to_ascii_lowercase().as_str() {
                "passed" => last.passed = count,
                "failed" => last.failed = count,
                "skipped" => last.skipped = count,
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

pub(crate) fn search_result(result: WorkspaceResult,cwd: &str,query: &str,limit:usize) -> Result<Value,ToolFailure> {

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
    for line in result.stdout.lines() {
        let Ok(message) = serde_json::from_str::<SearchMessage>(line) else {
            continue;
        };
        if message.kind!="match" {
            continue;
        }
        let Some(data) = message.data else {
            continue;
        };
        let column = data.submatches.as_ref().and_then(|items| items.first())
            .and_then(|item| item.start).and_then(|start| start.checked_add(1));
        let text = data.lines.and_then(|lines| lines.text).unwrap_or_default();
        let text = text.strip_suffix('\n').map(|line| line.strip_suffix('\r').unwrap_or(line)).unwrap_or(&text);
        matches.push(SearchMatch {
            file:data.path.and_then(|path| path.text).filter(|path| !path.is_empty()),
            line:data.line_number.filter(|line| *line!=0),column,text:text.to_owned(),
        });
        if matches.len()>=limit {
            break;
        }
    }
    let response = json!({"cwd":cwd,"query":query,"match_count":matches.len(),
        "truncated":result.stdout_truncated || matches.len()>=limit,"matches":matches});

    Ok(response)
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
            let response = search_result(result,"/fixture","needle",50);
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
