// SPDX-License-Identifier: GPL-3.0-or-later
//! Fix actions. An Action is pure data: it describes what would change, can be
//! previewed (diff / command), serialized into a plan file, and executed by the
//! engine, which backs everything up first.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Low,
    Medium,
    High,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::Low => "low",
            Risk::Medium => "medium",
            Risk::High => "HIGH",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Validator {
    /// Every referenced PAM module must exist
    Pam,
    /// `visudo -c -f <file>`
    Sudoers,
    /// `findmnt --verify --tab-file <file>`
    Fstab,
    /// `sshd -t`
    Sshd,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Expect {
    Any,
    Absent,
    Hash(u64),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Op {
    /// Replace (or create) a file. Refused if the file changed since the scan.
    WriteFile { path: PathBuf, content: String, expect: Expect, validate: Option<Validator> },
    /// Restore a file's content from the cached package archive.
    RestoreFromPkg { path: PathBuf, archive: PathBuf, expect: Expect },
    /// Move a file/dir/symlink into the backup (reversible "delete").
    Delete { path: PathBuf },
    /// lchown, optionally recursive (does not follow symlinks).
    Chown { path: PathBuf, uid: u32, gid: u32, recursive: bool },
    /// Set permission bits (rwx + setuid/setgid/sticky).
    Chmod { path: PathBuf, mode: u32 },
    /// Run a command. `interactive` hands the terminal to it (pacman prompts, mkinitcpio output).
    Command { argv: Vec<String>, undo: Option<Vec<String>>, interactive: bool },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Action {
    pub label: String,
    pub risk: Risk,
    pub ops: Vec<Op>,
    /// Extra explanation shown in the preview
    pub note: Option<String>,
}

pub fn hash(data: &[u8]) -> u64 {
    // FNV-1a 64 — stable across runs (needed for plan files)
    let mut h: u64 = 0xcbf29ce484222325;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn expect_now(p: &Path) -> Expect {
    match std::fs::read(p) {
        Ok(d) => Expect::Hash(hash(&d)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Expect::Absent,
        Err(_) => Expect::Any,
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

impl Action {
    pub fn new(label: impl Into<String>, risk: Risk) -> Self {
        Action { label: label.into(), risk, ops: vec![], note: None }
    }
    pub fn note(mut self, n: impl Into<String>) -> Self {
        self.note = Some(n.into());
        self
    }
    pub fn op(mut self, op: Op) -> Self {
        self.ops.push(op);
        self
    }
    pub fn cmd(self, argv: &[&str], undo: Option<&[&str]>) -> Self {
        self.op(Op::Command { argv: s(argv), undo: undo.map(s), interactive: false })
    }
    pub fn cmd_owned(self, argv: Vec<String>, undo: Option<Vec<String>>) -> Self {
        self.op(Op::Command { argv, undo, interactive: false })
    }
    pub fn interactive(self, argv: Vec<String>, undo: Option<Vec<String>>) -> Self {
        self.op(Op::Command { argv, undo, interactive: true })
    }
    pub fn write(self, path: impl Into<PathBuf>, content: String, validate: Option<Validator>) -> Self {
        let path = path.into();
        let expect = expect_now(&path);
        self.op(Op::WriteFile { path, content, expect, validate })
    }
    pub fn delete(self, path: impl Into<PathBuf>) -> Self {
        self.op(Op::Delete { path: path.into() })
    }
    pub fn chown(self, path: impl Into<PathBuf>, uid: u32, gid: u32, recursive: bool) -> Self {
        self.op(Op::Chown { path: path.into(), uid, gid, recursive })
    }
    pub fn chmod(self, path: impl Into<PathBuf>, mode: u32) -> Self {
        self.op(Op::Chmod { path: path.into(), mode })
    }

    /// systemctl enable --now <unit>, undo = disable --now
    pub fn enable_unit(label: impl Into<String>, unit: &str) -> Self {
        Action::new(label, Risk::Low).cmd(&["systemctl", "enable", "--now", unit], Some(&["systemctl", "disable", "--now", unit]))
    }

    pub fn has_interactive(&self) -> bool {
        self.ops.iter().any(|o| matches!(o, Op::Command { interactive: true, .. }))
    }

    /// Human-readable preview: diffs for file writes, commands, paths.
    pub fn preview(&self) -> String {
        let mut out = String::new();
        if let Some(n) = &self.note {
            out.push_str(n);
            out.push_str("\n\n");
        }
        for op in &self.ops {
            match op {
                Op::WriteFile { path, content, validate, .. } => {
                    let old = std::fs::read_to_string(path).unwrap_or_default();
                    out.push_str(&diff(path, &old, content));
                    if let Some(v) = validate {
                        out.push_str(&format!("(validated with {v:?} check after writing; auto-restored if invalid)\n"));
                    }
                }
                Op::RestoreFromPkg { path, archive, .. } => {
                    let old = std::fs::read_to_string(path).unwrap_or_default();
                    match crate::engine::extract_from_pkg(archive, path) {
                        Some(new) => out.push_str(&diff(path, &old, &new)),
                        None => out.push_str(&format!("could not read {} from {}\n", path.display(), archive.display())),
                    }
                }
                Op::Delete { path } => {
                    let size = dir_size(path);
                    out.push_str(&format!("move to backup: {}  ({})\n", path.display(), crate::ctx::human(size)));
                }
                Op::Chown { path, uid, gid, recursive } => {
                    out.push_str(&format!("chown{} {uid}:{gid} {}\n", if *recursive { " -R" } else { "" }, path.display()));
                }
                Op::Chmod { path, mode } => out.push_str(&format!("chmod {mode:o} {}\n", path.display())),
                Op::Command { argv, undo, interactive } => {
                    out.push_str(&format!("$ {}{}\n", argv.join(" "), if *interactive { "   (runs in your terminal)" } else { "" }));
                    match undo {
                        Some(u) => out.push_str(&format!("  undo: {}\n", u.join(" "))),
                        None => out.push_str("  undo: not reversible\n"),
                    }
                }
            }
        }
        out
    }
}

pub fn diff(path: &Path, old: &str, new: &str) -> String {
    let p = path.display().to_string();
    let d = similar::TextDiff::from_lines(old, new);
    let mut u = d.unified_diff();
    let body = u.context_radius(3).header(&p, &p).to_string();
    if body.trim().is_empty() { format!("{p}: no textual change\n") } else { body }
}

pub fn dir_size(p: &Path) -> u64 {
    let Ok(md) = std::fs::symlink_metadata(p) else { return 0 };
    if !md.is_dir() {
        return md.len();
    }
    let mut total = 0;
    crate::ctx::walk(p, 64, &mut |_, m| {
        if m.is_file() {
            total += m.len();
        }
        true
    });
    total
}
