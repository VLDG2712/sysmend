// SPDX-License-Identifier: GPL-3.0-or-later
//! Desktop-independent user session hygiene (works for any DE/WM).

use crate::action::{Action, Risk};
use crate::ctx::{cap, read, walk, which, Ctx};
use crate::report::Section;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub fn scan(ctx: &Ctx, s: &mut Section) {
    ownership(ctx, s);
    autostart(ctx, s);
    launchers(ctx, s);
    broken_links(ctx, s);
    environment(ctx, s);
}

fn ownership(ctx: &Ctx, s: &mut Section) {
    let mut foreign: Vec<(PathBuf, u32)> = Vec::new();
    // home top level
    if let Ok(rd) = fs::read_dir(&ctx.home) {
        for e in rd.flatten() {
            if let Ok(md) = fs::symlink_metadata(e.path())
                && md.uid() != ctx.uid {
                    foreign.push((e.path(), md.uid()));
                }
        }
    }
    for sub in [".config", ".local", ".cache"] {
        let root = ctx.home.join(sub);
        walk(&root, 24, &mut |p, md| {
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            // rootless containers legitimately use sub-uids
            if md.is_dir() && (name == "containers" || name == "docker" || name == "lxc") {
                return false;
            }
            if md.uid() != ctx.uid {
                if !intentionally_privileged(p, md) {
                    foreign.push((p.to_path_buf(), md.uid()));
                }
                return false; // report the top-most foreign path only
            }
            true
        });
    }
    if foreign.is_empty() {
        s.ok(format!("All files in ~/.config, ~/.local, ~/.cache belong to {}", ctx.user)).id("ownership");
        return;
    }
    let f = s.warn(format!("{} paths in your home are owned by another user (usually root)", foreign.len()));
    f.id("ownership").detail("typically from running a GUI app with sudo; the app then can't save settings as you");
    for (p, uid) in &foreign {
        f.detail(format!("uid {uid}: {}", p.display()));
        f.action(Action::new(format!("Give {} back to {}", p.strip_prefix(&ctx.home).unwrap_or(p).display(), ctx.user), Risk::Low).chown(p, ctx.uid, ctx.gid, true));
    }
}


/// Root-owned helpers with setuid/setgid or file capabilities (e.g. gpu-screen-recorder's
/// kms-server-proxy) are root-owned by design; chowning them breaks the app.
fn intentionally_privileged(p: &Path, md: &fs::Metadata) -> bool {
    if md.is_file() && md.mode() & 0o6000 != 0 {
        return true;
    }
    if !md.is_file() {
        return false;
    }
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return false };
    let name = c"security.capability";
    let n = unsafe { libc::lgetxattr(c.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    n > 0
}

struct Desktop {
    exec: Option<String>,
    try_exec: Option<String>,
    hidden: bool,
    only_show_in: Option<String>,
}

fn parse_desktop(p: &Path) -> Option<Desktop> {
    let t = read(p)?;
    let mut in_main = false;
    let mut d = Desktop { exec: None, try_exec: None, hidden: false, only_show_in: None };
    for l in t.lines() {
        let l = l.trim();
        if l.starts_with('[') {
            in_main = l == "[Desktop Entry]";
            continue;
        }
        if !in_main {
            continue;
        }
        if let Some(v) = l.strip_prefix("Exec=") {
            d.exec = Some(v.to_string());
        } else if let Some(v) = l.strip_prefix("TryExec=") {
            d.try_exec = Some(v.to_string());
        } else if l == "Hidden=true" {
            d.hidden = true;
        } else if let Some(v) = l.strip_prefix("OnlyShowIn=") {
            d.only_show_in = Some(v.to_string());
        }
    }
    Some(d)
}

/// Split an Exec= value per the Desktop Entry spec (double quotes, backslash escapes).
fn exec_tokens(exec: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut in_q, mut esc, mut any) = (false, false, false);
    for c in exec.chars() {
        if esc {
            cur.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '"' {
            in_q = !in_q;
            any = true;
        } else if c.is_whitespace() && !in_q {
            if any || !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
                any = false;
            }
        } else {
            cur.push(c);
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// first real program of an Exec= line (skips `env VAR=x`)
fn exec_program(exec: &str) -> Option<String> {
    let toks = exec_tokens(exec);
    let mut it = toks.into_iter();
    let first = it.next()?;
    if first == "env" || first.ends_with("/env") {
        return it.find(|t| !t.contains('=') && !t.starts_with('-'));
    }
    Some(first)
}

fn program_exists(prog: &str) -> bool {
    if prog.starts_with('/') { Path::new(prog).exists() } else { which(prog).is_some() }
}

fn dead_entry(p: &Path) -> Option<String> {
    let d = parse_desktop(p)?;
    if d.hidden {
        return None;
    }
    if let Some(t) = &d.try_exec
        && !program_exists(t) {
            return Some(t.clone());
        }
    let prog = exec_program(d.exec.as_deref()?)?;
    (!program_exists(&prog)).then_some(prog)
}

fn autostart(ctx: &Ctx, s: &mut Section) {
    let dir = ctx.home.join(".config/autostart");
    let Ok(rd) = fs::read_dir(&dir) else { return };
    let mut dead = Vec::new();
    let mut active = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "desktop") {
            continue;
        }
        match dead_entry(&p) {
            Some(prog) => dead.push((p, prog)),
            None => {
                if let Some(d) = parse_desktop(&p)
                    && !d.hidden {
                        let shown = d.only_show_in.map(|o| format!(" (only in {o})")).unwrap_or_default();
                        active.push(format!("{}{shown}", p.file_name().unwrap_or_default().to_string_lossy()));
                    }
            }
        }
    }
    if !active.is_empty() {
        s.info(format!("{} user autostart entries", active.len())).id("autostart").details(active);
    }
    if !dead.is_empty() {
        let f = s.warn(format!("{} autostart entries launch programs that no longer exist", dead.len()));
        f.id("autostart-dead");
        for (p, prog) in dead {
            f.detail(format!("{} → {prog}", p.display()));
            f.action(Action::new(format!("Remove autostart {}", p.file_name().unwrap_or_default().to_string_lossy()), Risk::Low).delete(&p));
        }
    }
}

fn launchers(ctx: &Ctx, s: &mut Section) {
    let dir = ctx.home.join(".local/share/applications");
    let Ok(rd) = fs::read_dir(&dir) else { return };
    let mut dead = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "desktop")
            && let Some(prog) = dead_entry(&p) {
                dead.push((p, prog));
            }
    }
    if dead.is_empty() {
        return;
    }
    let f = s.info(format!("{} app launchers in your menu point to missing programs", dead.len()));
    f.id("launchers-dead");
    let mut all = Action::new(format!("Remove all {} dead launchers", dead.len()), Risk::Low);
    for (p, _) in &dead {
        all = all.delete(p);
    }
    f.action(all);
    for (p, prog) in dead {
        f.detail(format!("{} → {prog}", p.file_name().unwrap_or_default().to_string_lossy()));
        f.action(Action::new(format!("Remove launcher {}", p.file_name().unwrap_or_default().to_string_lossy()), Risk::Low).delete(&p));
    }
}

fn broken_links(ctx: &Ctx, s: &mut Section) {
    let mut broken = Vec::new();
    for (sub, depth) in [(".config", 8), (".local/bin", 2), (".local/share/applications", 2)] {
        walk(&ctx.home.join(sub), depth, &mut |p, md| {
            if md.file_type().is_symlink() && fs::metadata(p).is_err() {
                broken.push(p.to_path_buf());
            }
            let n = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            // browser profiles keep lock symlinks pointing at "host-pid" by design
            !(md.is_dir() && (n == "google-chrome" || n == "chromium" || n == "BraveSoftware" || n == "mozilla" || n == "Code" || n == "discord"))
        });
    }
    broken.retain(|p| {
        let n = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        n != "SingletonLock" && n != "SingletonCookie" && n != "SingletonSocket" && n != "lock"
    });
    if broken.is_empty() {
        return;
    }
    let f = s.info(format!("{} broken symlinks in your config/bin folders", broken.len()));
    f.id("broken-links").details(cap(broken.iter().map(|p| p.display().to_string()).collect(), 12, ctx.verbose));
    for p in broken {
        f.action(Action::new(format!("Remove dead link {}", p.strip_prefix(&ctx.home).unwrap_or(&p).display()), Risk::Low).delete(&p));
    }
}

fn environment(ctx: &Ctx, s: &mut Section) {
    let mut files: Vec<PathBuf> = vec!["/etc/environment".into()];
    for dir in [ctx.home.join(".config/environment.d"), PathBuf::from("/etc/environment.d")] {
        if let Ok(rd) = fs::read_dir(dir) {
            files.extend(rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "conf")));
        }
    }
    let (mut vars, mut bad) = (Vec::new(), Vec::new());
    for f in files {
        for (i, l) in read(&f).unwrap_or_default().lines().enumerate() {
            let t = l.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            match t.split_once('=') {
                Some((k, _)) if !k.trim().is_empty() && !k.contains(' ') => vars.push(format!("{}: {t}", f.display())),
                _ => bad.push(format!("{}:{}: {t}", f.display(), i + 1)),
            }
        }
    }
    if !vars.is_empty() {
        s.info(format!("{} session environment variables set globally", vars.len()))
            .id("env-vars")
            .detail("forced toolkit/GPU variables here are a common cause of odd behaviour after switching desktops")
            .details(cap(vars, 12, ctx.verbose));
    }
    if !bad.is_empty() {
        s.warn("Malformed lines in environment files (expected KEY=value)").id("env-bad").details(bad);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exec_parsing() {
        assert_eq!(exec_program("env WINEPREFIX=/x wine game.exe").as_deref(), Some("wine"));
        assert_eq!(exec_program("\"/opt/My App/run\" %U").as_deref(), Some("/opt/My App/run"));
        assert_eq!(exec_program("sh -c \"echo hi\"").as_deref(), Some("sh"));
        assert_eq!(exec_program("firefox %u").as_deref(), Some("firefox"));
    }
}

#[cfg(test)]
mod priv_tests {
    use super::*;
    #[test]
    fn capability_and_setuid_files_are_intentional() {
        let d = std::env::temp_dir().join("sysmend-priv");
        let _ = fs::create_dir_all(&d);
        let cap = d.join("capfile");
        let suid = d.join("suidfile");
        let plain = d.join("plain");
        for f in [&cap, &suid, &plain] {
            fs::write(f, b"x").unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&suid, fs::Permissions::from_mode(0o4755)).unwrap();
        let ok = std::process::Command::new("setcap").args(["cap_sys_admin+ep", cap.to_str().unwrap()]).status().map(|s| s.success()).unwrap_or(false);
        let md = |p: &Path| fs::symlink_metadata(p).unwrap();
        assert!(intentionally_privileged(&suid, &md(&suid)));
        assert!(!intentionally_privileged(&plain, &md(&plain)));
        if ok {
            assert!(intentionally_privileged(&cap, &md(&cap)));
        }
    }
}
