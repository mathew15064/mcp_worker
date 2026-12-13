//! Pure Go-compatible tmux inspection and target selection.
//! No implicit default socket, server creation or command execution.
use serde::Serialize;
use std::io;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Pane {
    pub id: String,
    pub current_command: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Inspection {
    pub pane_count: usize,
    pub panes: Vec<Pane>,
    pub target_pane: Option<String>,
    pub pane_current_command: Option<String>,
}

pub fn validate_session(value: &str) -> io::Result<&str> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > 80
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return Err(io::Error::other("INVALID_TMUX_SESSION"));
    }
    Ok(value)
}

pub fn inspect_panes(output: &str) -> io::Result<Inspection> {
    if output.len() > 2 * 1024 * 1024 {
        return Err(io::Error::other("TMUX_INSPECTION_FAILED"));
    }
    let mut panes = Vec::new();
    for line in output.trim().lines() {
        if line.is_empty() {
            continue;
        }
        let (id, command) = line.split_once('\t').unwrap_or((line, ""));
        if !id
            .strip_prefix('%')
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(io::Error::other("TMUX_INSPECTION_FAILED"));
        }
        panes.push(Pane {
            id: id.to_owned(),
            current_command: if command.is_empty() {
                None
            } else {
                Some(command.to_owned())
            },
        });
    }
    if panes.is_empty() {
        return Err(io::Error::other("TMUX_TARGET_MISSING"));
    }
    let target_pane = if panes.len() == 1 {
        Some(panes[0].id.clone())
    } else {
        None
    };
    let pane_current_command = if panes.len() == 1 {
        panes[0].current_command.clone()
    } else {
        None
    };
    Ok(Inspection {
        pane_count: panes.len(),
        panes,
        target_pane,
        pane_current_command,
    })
}

impl Inspection {
    pub fn single_pane(&self) -> io::Result<&str> {
        self.target_pane
            .as_deref()
            .ok_or_else(|| io::Error::other("TMUX_MULTIPLE_PANES"))
    }
}

pub fn read_tail(output: &str, lines: usize) -> (String, usize, bool) {
    let text = output.replace("\r\n", "\n");
    let mut rows: Vec<&str> = text.split('\n').collect();
    if rows.last() == Some(&"") {
        rows.pop();
    }
    let count = rows.len();
    let lines = lines.clamp(1, 10000).min(count);
    (rows[count - lines..].join("\n"), lines, count > lines)
}

/// Build arguments for a caller-selected, explicit tmux socket. This module
/// does not run commands; live socket ownership and authorization are later gates.
pub fn inspect_args(session: &str) -> io::Result<Vec<String>> {
    let session = validate_session(session)?;
    Ok(vec![
        "list-panes".into(),
        "-t".into(),
        format!("={session}"),
        "-F".into(),
        "#{pane_id}\t#{pane_current_command}".into(),
    ])
}

impl Inspection {
    pub fn capture_args(&self) -> io::Result<Vec<String>> {
        let pane = self.single_pane()?;
        validate_pane(pane)?;
        Ok(vec![
            "capture-pane".into(),
            "-p".into(),
            "-J".into(),
            "-t".into(),
            pane.into(),
            "-S".into(),
            "-".into(),
        ])
    }

    pub fn interrupt_args(&self) -> io::Result<Vec<String>> {
        let pane = self.single_pane()?;
        validate_pane(pane)?;
        Ok(vec![
            "send-keys".into(),
            "-t".into(),
            pane.into(),
            "C-c".into(),
        ])
    }
}

fn validate_pane(pane: &str) -> io::Result<()> {
    if !pane
        .strip_prefix('%')
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(io::Error::other("TMUX_INSPECTION_FAILED"));
    }
    Ok(())
}
