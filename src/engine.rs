// SPDX-License-Identifier: GPL-3.0-or-later
//! Applies actions transactionally with backups, and undoes past runs.
//!
//! Layout: /var/lib/<app>/backups/<id>/manifest.json + files/<original absolute path>

use crate::action::{hash, Action, Expect, Op, Validator};
use crate::ctx::{run_cmd, walk, Ctx};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub trait ApplyIo {
    fn log(&mut self, line: String);
    /// Run a command with the terminal handed over; returns success.
    fn interactive(&mut self, argv: &[String]) -> bool;
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Step {
    Wrote { path: PathBuf, backup: Option<PathBuf>, mode: u32, uid: u32, gid: u32 },
    Moved { path: PathBuf, backup: PathBuf },
    Owners { entries: Vec<(PathBuf, u32, u32)> },
    Mode { path: PathBuf, old: u32 },
    Ran { argv: Vec<String>, undo: Option<Vec<String>> },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TxnAction {
    pub label: String,
    pub ok: bool,
    pub error: Option<String>,
    pub steps: Vec<Step>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Txn {
    pub id: String,
    pub created: String,
    pub undone: bool,
    pub snapshot: Option<String>,
    pub actions: Vec<TxnAction>,
}

impl Txn {
    pub fn dir(&self) -> PathBuf {
        PathBuf::from(crate::app::backups_dir()).join(&self.id)
    }
    fn save(&self) {
        let _ = fs::create_dir_all(self.dir());
        // backups contain copies of private files: root-only
        for d in [crate::app::state_dir(), crate::app::backups_dir()] {
            let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
        }
        if let Ok(j) = serde_json::to_string_pretty(self) {
            let _ = fs::write(self.dir().join("manifest.json"), j);
        }
    }
}

pub fn timestamp(fmt_id: bool) -> String {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        if fmt_id {
            format!("{:04}{:02}{:02}-{:02}{:02}{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
        } else {
            format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
        }
    }
}

// ---------- safety ----------

const NEVER_TOUCH: &[&str] = &["/proc", "/sys", "/dev", "/run"];
const NEVER_DELETE: &[&str] = &[
    "/", "/bin", "/boot", "/efi", "/etc", "/home", "/lib", "/lib64", "/opt", "/root", "/sbin", "/srv", "/tmp", "/usr", "/var",
    "/usr/bin", "/usr/lib", "/usr/share", "/var/lib", "/etc/pam.d", "/etc/systemd",
];

fn check_path(p: &Path) -> Result<(), String> {
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("refusing non-absolute or '..' path {}", p.display()));
    }
    if NEVER_TOUCH.iter().any(|x| p.starts_with(x)) {
        return Err(format!("refusing to modify virtual filesystem path {}", p.display()));
    }
    if p.starts_with(crate::app::state_dir()) {
        return Err("refusing to modify the tool's own backup directory".into());
    }
    Ok(())
}

fn check_delete(ctx: &Ctx, p: &Path) -> Result<(), String> {
    check_path(p)?;
    let s = p.to_string_lossy();
    let s = s.trim_end_matches('/');
    if NEVER_DELETE.contains(&s) {
        return Err(format!("refusing to delete protected path {s}"));
    }
    // Home directories themselves are protected
    if p.parent() == Some(Path::new("/home")) {
        return Err(format!("refusing to delete home directory {s}"));
    }
    if ctx.pkg_owns(p) {
        return Err(format!("{s} is owned by a package — remove it through the package manager"));
    }
    if fs::symlink_metadata(p).map(|m| m.is_dir()).unwrap_or(false) && !p.starts_with("/home") && !p.starts_with("/root") {
        let mut owned = None;
        walk(p, 32, &mut |c, _| {
            if owned.is_none() && ctx.pkg_owns(c) {
                owned = Some(c.to_path_buf());
            }
            owned.is_none()
        });
        if let Some(o) = owned {
            return Err(format!("{s} contains package-owned file {}", o.display()));
        }
    }
    Ok(())
}

fn check_expect(p: &Path, e: &Expect) -> Result<(), String> {
    let ok = match e {
        Expect::Any => true,
        Expect::Absent => !p.exists(),
        Expect::Hash(h) => fs::read(p).map(|d| hash(&d) == *h).unwrap_or(false),
    };
    if ok { Ok(()) } else { Err(format!("{} changed since the scan — rescan first", p.display())) }
}

fn validate(v: Validator, p: &Path) -> Result<(), String> {
    let ps = p.to_string_lossy().to_string();
    match v {
        Validator::Pam => {
            let probs = crate::modules::etc_config::pam_problems(p);
            if probs.iter().any(|(fatal, _)| *fatal) {
                return Err(probs.into_iter().map(|x| x.1).collect::<Vec<_>>().join("; "));
            }
            Ok(())
        }
        Validator::Sudoers => match run_cmd("visudo", &["-c", "-f", &ps], 30) {
            Some(o) if o.ok() => Ok(()),
            Some(o) => Err(format!("visudo: {}{}", o.stdout.trim(), o.stderr.trim())),
            None => Err("visudo not found — cannot validate sudoers".into()),
        },
        Validator::Fstab => match run_cmd("findmnt", &["--verify", "--tab-file", &ps], 30) {
            Some(o) if !o.stdout.contains("[E]") && !o.stderr.contains("[E]") => Ok(()),
            Some(o) => Err(format!("findmnt: {}", o.stdout.trim())),
            None => Err("findmnt not found".into()),
        },
        Validator::Sshd => match run_cmd("sshd", &["-t"], 30) {
            Some(o) if o.ok() => Ok(()),
            Some(o) => Err(format!("sshd -t: {}", o.stderr.trim())),
            None => Err("sshd not found".into()),
        },
    }
}

// ---------- file helpers ----------

fn backup_path(txn_dir: &Path, p: &Path) -> PathBuf {
    let rel = p.strip_prefix("/").unwrap_or(p);
    let mut b = txn_dir.join("files").join(rel);
    let mut n = 1;
    while b.symlink_metadata().is_ok() {
        b = txn_dir.join("files").join(format!("{}.{n}", rel.display()));
        n += 1;
    }
    b
}

fn lchown(p: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    std::os::unix::fs::lchown(p, Some(uid), Some(gid))
}

fn copy_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    let md = fs::symlink_metadata(src)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if md.file_type().is_symlink() {
        std::os::unix::fs::symlink(fs::read_link(src)?, dst)?;
    } else if md.is_dir() {
        fs::create_dir_all(dst)?;
        for e in fs::read_dir(src)? {
            let e = e?;
            copy_recursive(&e.path(), &dst.join(e.file_name()))?;
        }
        fs::set_permissions(dst, fs::Permissions::from_mode(md.mode() & 0o7777))?;
    } else {
        fs::copy(src, dst)?;
        fs::set_permissions(dst, fs::Permissions::from_mode(md.mode() & 0o7777))?;
    }
    let _ = lchown(dst, md.uid(), md.gid());
    Ok(())
}

fn remove_any(p: &Path) -> std::io::Result<()> {
    let md = fs::symlink_metadata(p)?;
    if md.is_dir() { fs::remove_dir_all(p) } else { fs::remove_file(p) }
}

/// rename, falling back to copy+remove across filesystems
fn move_any(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            copy_recursive(src, dst)?;
            remove_any(src)
        }
        Err(e) => Err(e),
    }
}

fn write_atomic(p: &Path, content: &[u8], mode: u32, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let tmp = p.with_file_name(format!(".{name}.{}-tmp", crate::app::APP));
    // The temp file may live in a user-writable directory (e.g. ~/.config). Never
    // follow or reuse whatever is already there: a planted symlink would otherwise
    // make root write/chmod/chown an arbitrary file. Remove it (unlinks the link,
    // not its target), then create exclusively with O_NOFOLLOW and a private mode.
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let result = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.write_all(content)?;
        // fchown before fchmod: chown clears setuid/setgid bits
        std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        fs::rename(&tmp, p)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Write through symlinks instead of replacing them with regular files.
fn resolve_link(p: &Path) -> Result<PathBuf, String> {
    match fs::symlink_metadata(p) {
        Ok(md) if md.file_type().is_symlink() => {
            let t = fs::canonicalize(p).map_err(|e| format!("{} is a dangling symlink: {e}", p.display()))?;
            check_path(&t)?;
            Ok(t)
        }
        _ => Ok(p.to_path_buf()),
    }
}

pub fn extract_from_pkg(archive: &Path, path: &Path) -> Option<String> {
    let inner = path.to_string_lossy().trim_start_matches('/').to_string();
    let a = archive.to_string_lossy().to_string();
    let o = run_cmd("bsdtar", &["-xOf", &a, &inner], 60)?;
    o.ok().then_some(o.stdout)
}

// ---------- apply ----------

fn do_write(txn_dir: &Path, path: &Path, content: &[u8], validate_with: Option<Validator>, steps: &mut Vec<Step>) -> Result<(), String> {
    let existing = fs::metadata(path).ok();
    let (mode, uid, gid, backup) = match &existing {
        Some(md) => {
            let b = backup_path(txn_dir, path);
            copy_recursive(path, &b).map_err(|e| format!("backup of {} failed: {e}", path.display()))?;
            (md.mode() & 0o7777, md.uid(), md.gid(), Some(b))
        }
        None => {
            let parent = path.parent().and_then(|p| fs::metadata(p).ok());
            let (u, g) = parent.map(|m| (m.uid(), m.gid())).unwrap_or((0, 0));
            (0o644, u, g, None)
        }
    };
    write_atomic(path, content, mode, uid, gid).map_err(|e| format!("write {} failed: {e}", path.display()))?;
    steps.push(Step::Wrote { path: path.to_path_buf(), backup: backup.clone(), mode, uid, gid });
    if let Some(v) = validate_with
        && let Err(e) = validate(v, path) {
            return Err(format!("validation failed, restoring {}: {e}", path.display()));
        }
    Ok(())
}

fn run_op(ctx: &Ctx, txn_dir: &Path, op: &Op, steps: &mut Vec<Step>, io: &mut dyn ApplyIo) -> Result<(), String> {
    match op {
        Op::WriteFile { path, content, expect, validate } => {
            check_path(path)?;
            check_expect(path, expect)?;
            let target = resolve_link(path)?;
            do_write(txn_dir, &target, content.as_bytes(), *validate, steps)
        }
        Op::RestoreFromPkg { path, archive, expect } => {
            check_path(path)?;
            check_expect(path, expect)?;
            let c = extract_from_pkg(archive, path).ok_or_else(|| format!("cannot extract {} from {}", path.display(), archive.display()))?;
            let target = resolve_link(path)?;
            do_write(txn_dir, &target, c.as_bytes(), crate::modules::pacman::validator_for(path), steps)
        }
        Op::Delete { path } => {
            check_delete(ctx, path)?;
            if fs::symlink_metadata(path).is_err() {
                return Err(format!("{} no longer exists", path.display()));
            }
            let b = backup_path(txn_dir, path);
            move_any(path, &b).map_err(|e| format!("move {} to backup failed: {e}", path.display()))?;
            steps.push(Step::Moved { path: path.clone(), backup: b });
            Ok(())
        }
        Op::Chown { path, uid, gid, recursive } => {
            check_path(path)?;
            let mut entries = Vec::new();
            let mut targets = vec![path.clone()];
            if *recursive {
                walk(path, 64, &mut |p, _| {
                    targets.push(p.to_path_buf());
                    true
                });
            }
            for t in targets {
                let Ok(md) = fs::symlink_metadata(&t) else { continue };
                if md.uid() == *uid && md.gid() == *gid {
                    continue;
                }
                entries.push((t.clone(), md.uid(), md.gid()));
                lchown(&t, *uid, *gid).map_err(|e| format!("chown {} failed: {e}", t.display()))?;
            }
            steps.push(Step::Owners { entries });
            Ok(())
        }
        Op::Chmod { path, mode } => {
            check_path(path)?;
            let md = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
            if md.file_type().is_symlink() {
                return Err("refusing to chmod a symlink".into());
            }
            let old = md.mode() & 0o7777;
            fs::set_permissions(path, fs::Permissions::from_mode(*mode)).map_err(|e| e.to_string())?;
            steps.push(Step::Mode { path: path.clone(), old });
            Ok(())
        }
        Op::Command { argv, undo, interactive } => {
            // plan files are hand-editable: never index into an empty argv
            if argv.is_empty() || argv[0].is_empty() {
                return Err("empty command".into());
            }
            if undo.as_ref().is_some_and(|u| u.is_empty() || u[0].is_empty()) {
                return Err(format!("empty undo command for: {}", argv.join(" ")));
            }
            let ok = if *interactive {
                io.interactive(argv)
            } else {
                let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
                match run_cmd(&argv[0], &args, 1800) {
                    None => return Err(format!("{} not found", argv[0])),
                    Some(o) => {
                        let lines: Vec<&str> = o.stdout.lines().chain(o.stderr.lines()).filter(|l| !l.trim().is_empty()).collect();
                        for l in &lines[lines.len().saturating_sub(4)..] {
                            io.log(format!("    {l}"));
                        }
                        o.ok()
                    }
                }
            };
            if ok {
                steps.push(Step::Ran { argv: argv.clone(), undo: undo.clone() });
                Ok(())
            } else {
                Err(format!("command failed: {}", argv.join(" ")))
            }
        }
    }
}

fn snapshot(ctx: &Ctx, id: &str, io: &mut dyn ApplyIo) -> Option<String> {
    if !ctx.cfg.safety.snapshot || !ctx.have("snapper") {
        return None;
    }
    let cfgs = run_cmd("snapper", &["list-configs"], 30)?;
    if !cfgs.stdout.lines().any(|l| l.split('|').next().map(str::trim) == Some("root")) {
        return None;
    }
    let desc = format!("{} {id}", crate::app::APP);
    let o = run_cmd("snapper", &["-c", "root", "create", "--type", "single", "--cleanup-algorithm", "number", "--print-number", "--description", &desc], 300)?;
    if o.ok() {
        let n = o.stdout.trim().to_string();
        io.log(format!("snapper snapshot #{n} created"));
        Some(n)
    } else {
        io.log(format!("snapper snapshot failed: {}", o.stderr.trim()));
        None
    }
}

/// Run id from the current time; suffixed if a run already used this second,
/// so a second apply never overwrites an earlier run's manifest and undo log.
fn unique_id() -> String {
    let base = timestamp(true);
    let root = PathBuf::from(crate::app::backups_dir());
    let mut id = base.clone();
    let mut n = 2;
    while root.join(&id).exists() {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

pub fn apply(ctx: &Ctx, actions: &[Action], io: &mut dyn ApplyIo) -> Txn {
    let id = unique_id();
    let mut txn = Txn { id: id.clone(), created: timestamp(false), undone: false, snapshot: None, actions: vec![] };
    txn.snapshot = snapshot(ctx, &id, io);
    txn.save();
    let dir = txn.dir();
    io.log(format!("backup + undo log: {}", dir.display()));
    for a in actions {
        io.log(format!("▶ {}", a.label));
        let mut steps = Vec::new();
        let mut err = None;
        for op in &a.ops {
            if let Err(e) = run_op(ctx, &dir, op, &mut steps, io) {
                err = Some(e);
                break;
            }
        }
        if let Some(e) = &err {
            io.log(format!("  ✗ {e}"));
            // roll back this action's completed steps
            for s in steps.iter().rev() {
                if let Err(re) = undo_step(s, io) {
                    io.log(format!("  ! rollback: {re}"));
                }
            }
            io.log("  ↺ rolled back".into());
        } else {
            io.log("  ✓ done".into());
        }
        txn.actions.push(TxnAction { label: a.label.clone(), ok: err.is_none(), error: err, steps });
        txn.save();
    }
    prune(ctx.cfg.safety.keep_backups);
    txn
}

// ---------- undo ----------

fn undo_step(s: &Step, io: &mut dyn ApplyIo) -> Result<(), String> {
    match s {
        Step::Wrote { path, backup, mode, uid, gid } => match backup {
            Some(b) => {
                let data = fs::read(b).map_err(|e| format!("read backup {}: {e}", b.display()))?;
                write_atomic(path, &data, *mode, *uid, *gid).map_err(|e| format!("restore {}: {e}", path.display()))
            }
            None => remove_any(path).map_err(|e| format!("remove created {}: {e}", path.display())),
        },
        Step::Moved { path, backup } => {
            if fs::symlink_metadata(path).is_ok() {
                return Err(format!("{} exists again; backup left at {}", path.display(), backup.display()));
            }
            move_any(backup, path).map_err(|e| format!("restore {}: {e}", path.display()))
        }
        Step::Owners { entries } => {
            for (p, u, g) in entries.iter().rev() {
                lchown(p, *u, *g).map_err(|e| format!("chown back {}: {e}", p.display()))?;
            }
            Ok(())
        }
        Step::Mode { path, old } => fs::set_permissions(path, fs::Permissions::from_mode(*old)).map_err(|e| e.to_string()),
        Step::Ran { argv, undo } => match undo {
            None => {
                io.log(format!("    (not reversible: {})", argv.join(" ")));
                Ok(())
            }
            Some(u) if u.is_empty() || u[0].is_empty() => Err(format!("empty undo command for: {}", argv.join(" "))),
            Some(u) => {
                // package (re)installs may need prompts; hand them the terminal
                let interactive = u.first().is_some_and(|c| c == "pacman");
                let ok = if interactive {
                    io.interactive(u)
                } else {
                    let args: Vec<&str> = u[1..].iter().map(String::as_str).collect();
                    run_cmd(&u[0], &args, 1800).map(|o| o.ok()).unwrap_or(false)
                };
                if ok { Ok(()) } else { Err(format!("undo command failed: {}", u.join(" "))) }
            }
        },
    }
}

pub fn undo(txn: &mut Txn, io: &mut dyn ApplyIo) -> bool {
    let mut all_ok = true;
    for a in txn.actions.iter().rev().filter(|a| a.ok) {
        io.log(format!("↺ {}", a.label));
        for s in a.steps.iter().rev() {
            if let Err(e) = undo_step(s, io) {
                all_ok = false;
                io.log(format!("  ! {e}"));
            }
        }
    }
    if let Some(n) = &txn.snapshot {
        io.log(format!("a snapper snapshot #{n} also exists if you need a full rollback"));
    }
    txn.undone = true;
    txn.save();
    all_ok
}

pub fn history() -> Vec<Txn> {
    let mut v: Vec<Txn> = fs::read_dir(crate::app::backups_dir())
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| fs::read_to_string(e.path().join("manifest.json")).ok())
                .filter_map(|t| serde_json::from_str(&t).ok())
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| b.id.cmp(&a.id));
    v
}

fn prune(keep: usize) {
    let h = history();
    for t in h.iter().skip(keep.max(1)) {
        let d = t.dir();
        if d.starts_with(crate::app::backups_dir()) {
            let _ = fs::remove_dir_all(d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("{}-engine-{name}-{}", crate::app::APP, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn write_atomic_does_not_follow_planted_tmp_symlink() {
        let d = tmpdir("symlink");
        let victim = d.join("victim");
        fs::write(&victim, b"original").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
        let target = d.join("config");
        // attacker pre-creates the predictable temp name as a symlink to the victim
        let tmp = d.join(format!(".config.{}-tmp", crate::app::APP));
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();

        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        write_atomic(&target, b"new content", 0o644, uid, gid).unwrap();

        assert_eq!(fs::read(&victim).unwrap(), b"original");
        assert_eq!(fs::metadata(&victim).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&target).unwrap(), b"new content");
        assert!(!fs::symlink_metadata(&target).unwrap().file_type().is_symlink());
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o644);
        assert!(fs::symlink_metadata(&tmp).is_err(), "temp file must not be left behind");
        let _ = fs::remove_dir_all(&d);
    }
}
