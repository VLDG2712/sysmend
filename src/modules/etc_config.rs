// SPDX-License-Identifier: GPL-3.0-or-later
//! /etc integrity: PAM, broken symlinks, systemd overrides, locally added files.

use crate::action::{Action, Risk};
use crate::ctx::{cap, read, walk, Ctx};
use crate::report::Section;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub fn scan(ctx: &Ctx, s: &mut Section) {
    pam_all(s);
    udev_rules(ctx, s);
    broken_symlinks(ctx, s);
    systemd_delta(ctx, s);
    unowned(ctx, s);
}

// ---------- PAM ----------

const PAM_DIRS: &[&str] = &["/usr/lib/security", "/lib/security", "/usr/lib64/security", "/lib64/security", "/usr/lib/x86_64-linux-gnu/security", "/lib/x86_64-linux-gnu/security"];

struct PamLine {
    silent: bool,
    ty: String,
    control: String,
    module: String,
}

fn parse_pam(text: &str) -> Vec<PamLine> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let l = raw.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        let toks: Vec<&str> = l.split_whitespace().collect();
        if toks[0] == "@include" && toks.len() > 1 {
            out.push(PamLine { silent: false, ty: "@include".into(), control: "include".into(), module: toks[1].into() });
            continue;
        }
        if toks.len() < 3 {
            continue;
        }
        let silent = toks[0].starts_with('-');
        let ty = toks[0].trim_start_matches('-').to_string();
        let (control, idx) = if toks[1].starts_with('[') {
            let mut j = 1;
            while j < toks.len() && !toks[j].ends_with(']') {
                j += 1;
            }
            (toks[1..=j.min(toks.len() - 1)].join(" "), j + 1)
        } else {
            (toks[1].to_string(), 2)
        };
        if let Some(m) = toks.get(idx) {
            out.push(PamLine { silent, ty, control, module: m.to_string() });
        }
    }
    out
}

fn resolve_include(base: &Path, name: &str) -> PathBuf {
    if name.starts_with('/') {
        PathBuf::from(name)
    } else {
        base.parent().unwrap_or(Path::new("/etc/pam.d")).join(name)
    }
}

fn module_exists(m: &str) -> bool {
    if m.starts_with('/') {
        return Path::new(m).exists();
    }
    PAM_DIRS.iter().any(|d| Path::new(d).join(m).exists())
}

/// (fatal, message) for every problem in a PAM file (not following includes).
pub fn pam_problems(path: &Path) -> Vec<(bool, String)> {
    let Some(t) = read(path) else { return vec![(true, format!("{} unreadable", path.display()))] };
    let mut v = Vec::new();
    for l in parse_pam(&t) {
        if l.control == "include" || l.control == "substack" {
            let inc = resolve_include(path, &l.module);
            if !inc.exists() {
                v.push((true, format!("{}: includes missing file {}", path.display(), inc.display())));
            }
            continue;
        }
        if !module_exists(&l.module) {
            let fatal = !l.silent && l.control != "optional";
            v.push((fatal, format!("{}: {} {} {} — module not found{}", path.display(), l.ty, l.control, l.module, if fatal { "" } else { " (non-fatal)" })));
        }
    }
    v
}

/// Does `path` (following includes) contain a line of type `ty` using `module`?
pub fn pam_has(path: &Path, ty: &str, module: &str) -> bool {
    fn rec(path: &Path, ty: &str, module: &str, depth: u8) -> bool {
        if depth > 5 {
            return false;
        }
        let Some(t) = read(path) else { return false };
        parse_pam(&t).iter().any(|l| {
            if l.control == "include" || l.control == "substack" {
                (l.ty == ty || l.ty == "@include") && rec(&resolve_include(path, &l.module), ty, module, depth + 1)
            } else {
                l.ty == ty && Path::new(&l.module).file_name().is_some_and(|f| f == module)
            }
        })
    }
    rec(path, ty, module, 0)
}

fn pam_all(s: &mut Section) {
    let Ok(rd) = fs::read_dir("/etc/pam.d") else { return };
    let mut fatal = Vec::new();
    let mut soft = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() || p.to_string_lossy().contains(".pac") {
            continue;
        }
        for (f, m) in pam_problems(&p) {
            if f { fatal.push(m) } else { soft.push(m) }
        }
    }
    if !fatal.is_empty() {
        s.fail(format!("{} PAM entries reference missing modules/files — affected logins/sudo can fail", fatal.len()))
            .id("pam-fatal")
            .details(fatal)
            .detail("not auto-fixed: editing PAM wrongly can lock you out. Reinstall the package that provides the module, or remove the line")
            .fix("find the provider: pacman -F pam_<name>.so");
    } else {
        s.ok("All PAM configs reference existing modules").id("pam-fatal");
    }
    if !soft.is_empty() {
        s.info(format!("{} optional PAM entries point to missing modules (harmless, just noise)", soft.len())).id("pam-soft").details(soft);
    }
}

// ---------- udev ----------

fn udev_rules(ctx: &Ctx, s: &mut Section) {
    let Ok(rd) = fs::read_dir("/etc/udev/rules.d") else { return };
    let files: Vec<String> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "rules")).map(|p| p.display().to_string()).collect();
    if files.is_empty() {
        return;
    }
    let mut args = vec!["verify", "--resolve-names=never"];
    args.extend(files.iter().map(String::as_str));
    let Some(o) = ctx.run("udevadm", &args) else { return };
    if o.stderr.contains("Unknown command") || o.stderr.contains("unrecognized") {
        return; // systemd < 254
    }
    let mut problems = Vec::new();
    for l in o.stdout.lines().chain(o.stderr.lines()) {
        // "/etc/udev/rules.d/x.rules:2 Invalid key/value pair, ignoring."
        let Some((loc, msg)) = l.split_once(' ') else { continue };
        let Some((file, line)) = loc.rsplit_once(':') else { continue };
        if !file.ends_with(".rules") {
            continue;
        }
        let src = line.parse::<usize>().ok().and_then(|n| read(file).and_then(|t| t.lines().nth(n.saturating_sub(1)).map(|x| x.trim().to_string()))).unwrap_or_default();
        problems.push(format!("{loc}: {msg}"));
        if !src.is_empty() {
            problems.push(format!("    {src}"));
        }
    }
    if problems.is_empty() {
        s.ok(format!("{} custom udev rule files verify cleanly", files.len())).id("udev");
    } else {
        s.warn("Custom udev rules have errors (those lines are ignored by udev)")
            .id("udev")
            .details(problems)
            .detail("not auto-fixed: the intended rule can't be guessed. Common causes: a stray character, missing comma, or `=` vs `==`")
            .fix("after editing: sudo udevadm verify /etc/udev/rules.d/<file> && sudo udevadm control --reload");
    }
}

// ---------- symlinks ----------

fn broken_symlinks(ctx: &Ctx, s: &mut Section) {
    let mut broken: Vec<(PathBuf, String)> = Vec::new();
    walk(Path::new("/etc"), 12, &mut |p, md| {
        if md.file_type().is_symlink() && fs::metadata(p).is_err() {
            let target = fs::read_link(p).map(|t| t.display().to_string()).unwrap_or_default();
            broken.push((p.to_path_buf(), target));
        }
        true
    });
    broken.sort();
    if broken.is_empty() {
        s.ok("No broken symlinks in /etc").id("broken-links");
        return;
    }
    let f = s.warn(format!("{} broken symlinks in /etc", broken.len()));
    f.id("broken-links").details(cap(broken.iter().map(|(p, t)| format!("{} → {t}", p.display())).collect(), 15, ctx.verbose));
    for (p, t) in &broken {
        let ps = p.to_string_lossy();
        if ps == "/etc/resolv.conf" {
            f.detail("/etc/resolv.conf is broken → DNS fails. Start the service it points to (e.g. systemd-resolved) instead of deleting it");
            continue;
        }
        let risk = if ps.starts_with("/etc/systemd/") { Risk::Low } else { Risk::Medium };
        let note = if ps.starts_with("/etc/systemd/") {
            format!("points to missing {t}\nThe unit's package was removed or renamed. If you still use that service, reinstall its package instead — removing this link only cleans up.")
        } else {
            format!("points to missing {t}")
        };
        f.action(Action::new(format!("Remove dead link {}", p.display()), risk).delete(p).note(note));
    }
}

fn systemd_delta(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("systemd-delta", &["--no-pager", "--type=overridden,extended,redirected,masked"]) else { return };
    let lines: Vec<String> = o.lines().filter(|l| l.starts_with('[')).map(String::from).collect();
    if !lines.is_empty() {
        s.info(format!("{} systemd units overridden/extended/masked locally", lines.len()))
            .id("systemd-delta")
            .detail("your customizations of vendor units; review when a service behaves oddly")
            .details(cap(lines, 15, ctx.verbose));
    }
}

// ---------- unowned files ----------

const GENERATED: &[&str] = &[
    "/etc/machine-id", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/subuid", "/etc/subgid", "/etc/.pwd.lock",
    "/etc/hostname", "/etc/localtime", "/etc/ld.so.cache", "/etc/adjtime", "/etc/mtab", "/etc/resolv.conf", "/etc/.updated",
    "/etc/ssl/certs/", "/etc/ca-certificates/extracted/", "/etc/pacman.d/gnupg/", "/etc/ssh/ssh_host_", "/etc/udev/hwdb.bin",
    "/etc/xml/catalog", "/etc/printcap", "/etc/cups/", "/etc/lvm/archive/", "/etc/lvm/backup/", "/etc/fonts/conf.d/",
    "/etc/pam.d/.", "/etc/NetworkManager/system-connections/", "/etc/brlapi.key", "/etc/.", "/etc/os-release",
];

fn unowned(ctx: &Ctx, s: &mut Section) {
    if !ctx.pacman() {
        return;
    }
    let owned = ctx.pkg_files();
    if owned.is_empty() {
        return;
    }
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    walk(Path::new("/etc"), 12, &mut |p, md| {
        if md.is_dir() {
            return true;
        }
        let ps = p.to_string_lossy().to_string();
        let in_units = ps.starts_with("/etc/systemd/system/") || ps.starts_with("/etc/systemd/user/");
        if (in_units && md.file_type().is_symlink()) || ps.contains(".pacnew") || ps.contains(".pacsave") || ps.ends_with('-') {
            return true;
        }
        if GENERATED.iter().any(|g| ps.starts_with(g)) || owned.contains(&ps) {
            return true;
        }
        let rel = ps.trim_start_matches("/etc/");
        let group = rel.split('/').next().unwrap_or(rel).to_string();
        groups.entry(group).or_default().push(ps);
        true
    });
    let total: usize = groups.values().map(Vec::len).sum();
    if total == 0 {
        return;
    }
    let mut details = Vec::new();
    for (g, files) in &groups {
        if ctx.verbose {
            details.extend(files.iter().cloned());
        } else {
            details.push(format!("{g}{}: {}", if files.len() > 1 { "/" } else { "" }, if files.len() == 1 { files[0].clone() } else { format!("{} files", files.len()) }));
        }
    }
    s.info(format!("{total} files in /etc not owned by any package (your own configs, drop-ins, leftovers)"))
        .id("unowned")
        .detail("inventory of everything custom in /etc; nothing is deleted automatically (use -v in scan mode for the full list)")
        .details(details);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp(name: &str, body: &str) -> PathBuf {
        let d = std::env::temp_dir().join("sysmend-pam-test");
        fs::create_dir_all(&d).unwrap();
        let p = d.join(name);
        fs::File::create(&p).unwrap().write_all(body.as_bytes()).unwrap();
        p
    }

    #[test]
    fn parses_brackets_and_silent() {
        let l = parse_pam("-auth [success=1 default=ignore] pam_x.so arg\nsession optional pam_y.so # c\n");
        assert_eq!(l.len(), 2);
        assert!(l[0].silent);
        assert_eq!(l[0].control, "[success=1 default=ignore]");
        assert_eq!(l[0].module, "pam_x.so");
        assert_eq!(l[1].module, "pam_y.so");
    }

    #[test]
    fn has_follows_includes() {
        tmp("inc-base", "auth optional pam_gnome_keyring.so\n");
        let top = tmp("inc-top", "auth include inc-base\nsession optional pam_gnome_keyring.so auto_start\n");
        assert!(pam_has(&top, "auth", "pam_gnome_keyring.so"));
        assert!(pam_has(&top, "session", "pam_gnome_keyring.so"));
        assert!(!pam_has(&top, "password", "pam_gnome_keyring.so"));
    }

    #[test]
    fn missing_required_module_is_fatal_optional_is_not() {
        let p = tmp("bad", "auth required pam_nope_xyz.so\nsession optional pam_nope_abc.so\n-auth required pam_nope_q.so\n");
        let pr = pam_problems(&p);
        assert_eq!(pr.len(), 3);
        assert!(pr[0].0);
        assert!(!pr[1].0);
        assert!(!pr[2].0);
    }
}
