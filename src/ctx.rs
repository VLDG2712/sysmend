// SPDX-License-Identifier: GPL-3.0-or-later
//! Execution context: who we are auditing, command runner, cached system data.
//!
//! Scanning only runs read-only commands, through `Ctx::run*`. Commands that
//! change the system run only from the engine (`engine::apply` / `undo`), after
//! the user ticked and confirmed the action.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

pub struct Out {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl Out {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
    pub fn lines(&self) -> impl Iterator<Item = &str> {
        self.stdout.lines().map(str::trim_end).filter(|l| !l.is_empty())
    }
    pub fn denied(&self) -> bool {
        let e = self.stderr.to_lowercase();
        e.contains("permission denied")
            || e.contains("insufficient permissions")
            || e.contains("operation not permitted")
            || e.contains("must be root")
            || e.contains("you need to be root")
    }
}

pub struct Ctx {
    pub root: bool,
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub verbose: bool,
    pub quick: bool,
    pub cfg: crate::config::Config,
    pub sys: crate::detect::SystemInfo,
    pkgs: OnceLock<HashSet<String>>,
    pkg_files: OnceLock<HashSet<String>>,
    klog: OnceLock<Option<String>>,
    unit_state: OnceLock<HashMap<String, String>>,
}

impl Ctx {
    pub fn new(verbose: bool, cfg: crate::config::Config, sys: crate::detect::SystemInfo) -> Ctx {
        let quick = cfg.scan.quick;
        let euid = unsafe { libc::geteuid() };
        let root = euid == 0;
        // When run through sudo, audit the invoking user's desktop/home.
        let name = if root {
            std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty() && u != "root").or_else(graphical_user)
        } else {
            None
        };
        let entry = match &name {
            Some(n) => passwd_by_name(n),
            None => passwd_by_uid(euid),
        };
        let (user, uid, gid, home) = entry.unwrap_or_else(|| {
            (
                std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
                euid,
                unsafe { libc::getegid() },
                PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/".into())),
            )
        });
        Ctx {
            root,
            user,
            uid,
            gid,
            home,
            verbose,
            quick,
            cfg,
            sys,
            pkgs: OnceLock::new(),
            pkg_files: OnceLock::new(),
            klog: OnceLock::new(),
            unit_state: OnceLock::new(),
        }
    }

    #[cfg(test)]
    pub fn for_test(home: PathBuf) -> Ctx {
        let mut c = Ctx::new(false, crate::config::Config::default(), crate::detect::SystemInfo::default());
        c.home = home;
        c
    }

    pub fn have(&self, cmd: &str) -> bool {
        which(cmd).is_some()
    }

    pub fn run(&self, cmd: &str, args: &[&str]) -> Option<Out> {
        self.run_t(cmd, args, 60)
    }

    /// Run a command with a timeout (seconds). Returns None if the binary is missing.
    pub fn run_t(&self, cmd: &str, args: &[&str], secs: u64) -> Option<Out> {
        run_cmd(cmd, args, secs)
    }

    /// `systemctl --user` targeting the audited user, even when running as root.
    pub fn systemctl_user(&self, args: &[&str]) -> Option<Out> {
        let mut argv = vec!["systemctl".to_string(), "--user".to_string()];
        argv.extend(args.iter().map(|s| s.to_string()));
        let full = self.as_user(argv);
        let rest: Vec<&str> = full[1..].iter().map(String::as_str).collect();
        self.run(&full[0], &rest)
    }

    /// Wrap a command so it runs as the audited user against their own user manager.
    /// Uses setpriv (no PAM session), unlike `--machine=user@`, which opens a PAM
    /// session and makes pam_gnome_keyring log "couldn't unlock the login keyring".
    pub fn as_user(&self, argv: Vec<String>) -> Vec<String> {
        if !self.root || self.uid == 0 {
            return argv;
        }
        let u = self.uid;
        let mut v = vec![
            "setpriv".to_string(),
            format!("--reuid={u}"),
            format!("--regid={}", self.gid),
            "--init-groups".to_string(),
            "env".to_string(),
            format!("XDG_RUNTIME_DIR=/run/user/{u}"),
            format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{u}/bus"),
        ];
        v.extend(argv);
        v
    }

    pub fn installed(&self, pkg: &str) -> bool {
        self.pkgs().contains(pkg)
    }

    pub fn pacman(&self) -> bool {
        self.sys.pkg_manager == Some("pacman")
    }

    /// Is this path owned by an installed package? (pacman only for now)
    pub fn pkg_owns(&self, p: &Path) -> bool {
        self.pacman() && self.pkg_files().contains(p.to_string_lossy().as_ref())
    }

    pub fn pkgs(&self) -> &HashSet<String> {
        self.pkgs.get_or_init(|| {
            if !self.pacman() {
                return HashSet::new();
            }
            self.run("pacman", &["-Qq"])
                .map(|o| o.lines().map(String::from).collect())
                .unwrap_or_default()
        })
    }

    pub fn pkg_version(&self, pkg: &str) -> Option<String> {
        let o = self.run("pacman", &["-Q", pkg])?;
        if !o.ok() {
            return None;
        }
        o.stdout.split_whitespace().nth(1).map(String::from)
    }

    /// Every path owned by an installed package (directories end in '/').
    pub fn pkg_files(&self) -> &HashSet<String> {
        self.pkg_files.get_or_init(|| {
            if !self.pacman() {
                return HashSet::new();
            }
            self.run_t("pacman", &["-Qlq"], 120)
                .map(|o| o.lines().map(String::from).collect())
                .unwrap_or_default()
        })
    }

    /// Kernel log of the current boot (None if unreadable).
    pub fn kernel_log(&self) -> Option<&str> {
        self.klog
            .get_or_init(|| {
                let o = self.run_t("journalctl", &["-k", "-b", "-o", "cat", "--no-pager", "-q"], 60)?;
                if o.stdout.trim().is_empty() && (o.denied() || !o.ok()) {
                    return None;
                }
                Some(o.stdout)
            })
            .as_deref()
    }

    /// unit name -> UnitFileState (enabled/disabled/static/masked/...)
    fn unit_files(&self) -> &HashMap<String, String> {
        self.unit_state.get_or_init(|| {
            let mut m = HashMap::new();
            if let Some(o) = self.run("systemctl", &["list-unit-files", "--no-legend", "--plain", "--no-pager"]) {
                for l in o.lines() {
                    let mut it = l.split_whitespace();
                    if let (Some(u), Some(s)) = (it.next(), it.next()) {
                        m.insert(u.to_string(), s.to_string());
                    }
                }
            }
            m
        })
    }

    pub fn unit_enabled(&self, unit: &str) -> bool {
        matches!(
            self.unit_files().get(unit).map(String::as_str),
            Some("enabled") | Some("enabled-runtime") | Some("alias")
        ) || self
            .run("systemctl", &["is-enabled", "--quiet", unit])
            .map(|o| o.ok())
            .unwrap_or(false)
    }

    pub fn unit_exists(&self, unit: &str) -> bool {
        self.unit_files().contains_key(unit)
    }

    pub fn unit_active(&self, unit: &str) -> bool {
        self.run("systemctl", &["is-active", "--quiet", unit]).map(|o| o.ok()).unwrap_or(false)
    }

}

pub fn which(cmd: &str) -> Option<PathBuf> {
    if cmd.contains('/') {
        let p = PathBuf::from(cmd);
        return p.is_file().then_some(p);
    }
    let path = std::env::var("PATH").unwrap_or_default();
    let extra = ["/usr/local/sbin", "/usr/local/bin", "/usr/bin", "/usr/sbin", "/bin", "/sbin"];
    path.split(':')
        .chain(extra)
        .filter(|d| !d.is_empty())
        .map(|d| Path::new(d).join(cmd))
        .find(|p| p.is_file())
}

type PwEntry = (String, u32, u32, PathBuf);

fn passwd_entries() -> Vec<PwEntry> {
    fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some((f[0].to_string(), f[2].parse().ok()?, f[3].parse().ok()?, PathBuf::from(f[5])))
        })
        .collect()
}

fn passwd_by_name(n: &str) -> Option<PwEntry> {
    passwd_entries().into_iter().find(|e| e.0 == n)
}

fn passwd_by_uid(uid: u32) -> Option<PwEntry> {
    passwd_entries().into_iter().find(|e| e.1 == uid)
}

/// Depth-limited walk that never follows symlinks. Calls `f(path, metadata)` for
/// every entry below `root`. Returns the number of unreadable directories.
pub fn walk(root: &Path, max_depth: usize, f: &mut dyn FnMut(&Path, &fs::Metadata) -> bool) -> usize {
    let mut denied = 0;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                denied += 1;
                continue;
            }
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            // f returns false to prune descent into a directory
            let descend = f(&p, &md);
            if descend && md.is_dir() && depth + 1 < max_depth {
                stack.push((p, depth + 1));
            }
        }
    }
    denied
}

pub fn read(p: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(p).ok()
}

pub fn human(bytes: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{bytes} B") } else { format!("{v:.1} {}", units[i]) }
}

/// (total, available) bytes for the filesystem containing `p`.
pub fn statvfs(p: &Path) -> Option<(u64, u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let fr = s.f_frsize as u64;
    let total = s.f_blocks as u64 * fr;
    let free = s.f_bfree as u64 * fr;
    let avail = s.f_bavail as u64 * fr;
    Some((total, total.saturating_sub(free), avail))
}

/// Parse a simple shell-style KEY=value file (os-release, locale.conf, presets).
pub fn kv_file(text: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for l in text.lines() {
        let l = l.trim();
        if l.starts_with('#') || l.is_empty() {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let k = k.trim().trim_start_matches("export ").trim();
            let v = v.split(" #").next().unwrap_or("").trim().trim_matches('"').trim_matches('\'');
            m.insert(k.to_string(), v.to_string());
        }
    }
    m
}

/// Truncate a list for display.
pub fn cap(items: Vec<String>, n: usize, verbose: bool) -> Vec<String> {
    if verbose || items.len() <= n {
        return items;
    }
    let extra = items.len() - n;
    let mut v: Vec<String> = items.into_iter().take(n).collect();
    v.push(format!("… and {extra} more (use -v to list all)"));
    v
}

/// Run a command with a timeout (seconds). Returns None if the binary is missing.
pub fn run_cmd(cmd: &str, args: &[&str], secs: u64) -> Option<Out> {
    let path = which(cmd)?;
    let mut child = Command::new(path)
        .args(args)
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut so = child.stdout.take()?;
    let mut se = child.stderr.take()?;
    let to = thread::spawn(move || {
        let mut b = Vec::new();
        let _ = so.read_to_end(&mut b);
        b
    });
    let te = thread::spawn(move || {
        let mut b = Vec::new();
        let _ = se.read_to_end(&mut b);
        b
    });
    let start = Instant::now();
    let mut timed_out = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) => {
                if start.elapsed() > Duration::from_secs(secs) {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break None;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };
    let stdout = String::from_utf8_lossy(&to.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&te.join().unwrap_or_default()).into_owned();
    Some(Out { code, stdout, stderr, timed_out })
}


/// Owner of the active seat0 session (for root shells started without sudo).
fn graphical_user() -> Option<String> {
    let o = run_cmd("loginctl", &["list-sessions", "--no-legend"], 10)?;
    o.stdout.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let uid: u32 = f.get(1)?.parse().ok()?;
        (uid >= 1000 && f.contains(&"seat0")).then(|| f.get(2).map(|s| s.to_string()))?
    })
}
