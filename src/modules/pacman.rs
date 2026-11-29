// SPDX-License-Identifier: GPL-3.0-or-later
//! Arch Linux / pacman module.

use crate::action::{Action, Op, Risk, Validator};
use crate::ctx::{cap, human, walk, Ctx};
use crate::report::Section;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub fn scan(ctx: &Ctx, s: &mut Section) {
    db_lock(s);
    reboot_needed(s);
    updates(ctx, s);
    arch_audit(ctx, s);
    orphans(ctx, s);
    foreign(ctx, s);
    pacnew(ctx, s);
    pacman_conf(ctx, s);
    modified_backups(ctx, s);
    integrity(ctx, s);
    cache(ctx, s);
    mirrorlist(ctx, s);
}

fn sv(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

pub fn upgrade_action() -> Action {
    Action::new("Full system upgrade (pacman -Syu)", Risk::Medium)
        .interactive(sv(&["pacman", "-Syu"]), None)
        .note("Runs in your terminal so you can answer pacman's prompts. Not reversible by undo (Arch has no downgrade path in pacman itself).")
}

/// Validator that matches well-known critical files.
pub fn validator_for(p: &Path) -> Option<Validator> {
    let s = p.to_string_lossy();
    if s.starts_with("/etc/pam.d/") {
        Some(Validator::Pam)
    } else if s == "/etc/sudoers" || s.starts_with("/etc/sudoers.d/") {
        Some(Validator::Sudoers)
    } else if s == "/etc/fstab" {
        Some(Validator::Fstab)
    } else if s == "/etc/ssh/sshd_config" || s.starts_with("/etc/ssh/sshd_config.d/") {
        Some(Validator::Sshd)
    } else {
        None
    }
}

fn critical(p: &Path) -> bool {
    let s = p.to_string_lossy();
    validator_for(p).is_some()
        || s.starts_with("/etc/mkinitcpio")
        || s.starts_with("/etc/kernel/")
        || s == "/etc/pacman.conf"
        || s.starts_with("/etc/systemd/")
        || s == "/etc/passwd"
        || s == "/etc/shadow"
        || s == "/etc/group"
        || s.starts_with("/etc/security/")
}

/// Files that hold live system state (accounts, mounts, printers…). Resetting them to the
/// package default or replacing them with a .pacnew would delete users/groups, mounts or
/// sudo access — never offered.
const NEVER_REPLACE: &[&str] = &[
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/subuid", "/etc/subgid",
    "/etc/fstab", "/etc/crypttab", "/etc/hosts", "/etc/hostname", "/etc/sudoers", "/etc/shells",
    "/etc/cups/printers.conf", "/etc/cups/subscriptions.conf", "/etc/cups/classes.conf",
];
/// .pacnew versions that ship fully commented out: replacing the live file breaks things
/// (mirrorlist → no mirrors, locale.gen → locales vanish at the next glibc update).
const PACNEW_ALL_COMMENTED: &[&str] = &["/etc/pacman.d/mirrorlist", "/etc/locale.gen"];

/// Package files that are *meant* to change after install (alternatives, caches rebuilt by hooks).
const RUNTIME_MANAGED: &[&str] = &[
    "/usr/lib/jvm/default", "/usr/lib/jvm/default-runtime", // archlinux-java
    "/usr/lib/vlc/plugins/plugins.dat",                     // vlc-cache-gen hook
    "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
    "/usr/lib/gio/modules/giomodule.cache",
    "/usr/share/glib-2.0/schemas/gschemas.compiled",
    "/usr/share/info/dir",
    "/usr/lib/locale/locale-archive",
];

fn never_replace(p: &Path) -> bool {
    NEVER_REPLACE.iter().any(|x| Path::new(x) == p)
}

fn pacman_running() -> bool {
    fs::read_dir("/proc")
        .map(|rd| {
            rd.flatten().any(|e| {
                fs::read_to_string(e.path().join("comm")).map(|c| matches!(c.trim(), "pacman" | "paru" | "yay" | "pamac")).unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

fn db_lock(s: &mut Section) {
    let lock = "/var/lib/pacman/db.lck";
    if Path::new(lock).exists() {
        if pacman_running() {
            s.info("pacman database is locked (a package manager is running right now)");
        } else {
            s.warn("Stale pacman lock (no package manager running)")
                .detail("left behind by an interrupted pacman; blocks all package operations")
                .action(Action::new("Remove stale lock file", Risk::Low).delete(lock).note("Only do this if no pacman/paru/yay window is open."));
        }
    }
}

fn reboot_needed(s: &mut Section) {
    let rel = crate::ctx::read("/proc/sys/kernel/osrelease").unwrap_or_default();
    let rel = rel.trim();
    if !Path::new("/usr/lib/modules").join(rel).exists() {
        s.warn(format!("Running kernel {rel} is no longer installed — reboot pending"))
            .id("reboot")
            .detail("new modules (USB, filesystems, NVIDIA) can fail to load until you reboot")
            .fix("reboot");
    } else {
        s.ok(format!("Running kernel {rel} matches installed modules")).id("kernel");
    }
}

fn updates(ctx: &Ctx, s: &mut Section) {
    if ctx.quick {
        s.skip("Pending updates: skipped (quick mode)").id("updates");
        return;
    }
    let Some(o) = ctx.run_t("checkupdates", &[], 90) else {
        s.missing_tool("Pending updates", "checkupdates", "pacman-contrib").id("updates");
        return;
    };
    match o.code {
        Some(2) => {
            s.ok("System is up to date").id("updates");
        }
        Some(0) => {
            let ups: Vec<String> = o.lines().map(String::from).collect();
            let important: Vec<&str> = ups
                .iter()
                .map(|l| l.split_whitespace().next().unwrap_or(""))
                .filter(|p| *p == "linux" || p.starts_with("linux-") || p.starts_with("nvidia") || *p == "systemd" || *p == "glibc" || p.starts_with("cosmic"))
                .collect();
            let f = s.info(format!("{} package updates available", ups.len()));
            f.id("updates");
            if !important.is_empty() {
                f.detail(format!("includes: {}", important.join(", ")));
            }
            f.details(cap(ups, 8, ctx.verbose)).action(upgrade_action());
        }
        _ => {
            s.info("Could not check for updates (offline or mirror error)").id("updates").detail(o.stderr.lines().next().unwrap_or("").to_string());
        }
    }
}

fn arch_audit(ctx: &Ctx, s: &mut Section) {
    if ctx.quick {
        return;
    }
    if !ctx.have("arch-audit") {
        s.info("Security advisories: `arch-audit` not installed (lists packages with known CVEs)")
            .id("arch-audit")
            .action(Action::new("Install arch-audit", Risk::Low).interactive(sv(&["pacman", "-S", "--needed", "arch-audit"]), Some(sv(&["pacman", "-Rns", "arch-audit"]))));
        return;
    }
    let Some(o) = ctx.run_t("arch-audit", &["-u"], 60) else { return };
    if !o.ok() && o.stdout.trim().is_empty() {
        s.info("arch-audit failed (offline?)").id("arch-audit");
        return;
    }
    let fixable: Vec<String> = o.lines().map(String::from).collect();
    if fixable.is_empty() {
        s.ok("No installed packages with pending security fixes (arch-audit -u)").id("arch-audit");
    } else {
        s.warn(format!("{} packages have security fixes available", fixable.len()))
            .id("arch-audit")
            .details(cap(fixable, 10, ctx.verbose))
            .action(upgrade_action());
    }
}

fn orphans(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("pacman", &["-Qdtq"]) else { return };
    let list: Vec<String> = o.lines().map(String::from).collect();
    if list.is_empty() {
        s.ok("No orphaned packages").id("orphans");
        return;
    }
    let f = s.info(format!("{} orphaned packages (dependencies nothing needs anymore)", list.len()));
    f.id("orphans").details(cap(list.clone(), 15, ctx.verbose));
    let mut all = sv(&["pacman", "-Rns", "--noconfirm"]);
    all.extend(list.iter().cloned());
    let mut undo = sv(&["pacman", "-S", "--asdeps", "--needed"]);
    undo.extend(list.iter().cloned());
    f.action(
        Action::new(format!("Remove all {} orphans", list.len()), Risk::Medium)
            .cmd_owned(all, Some(undo))
            .note("Undo reinstalls the same packages from the repos (current versions)."),
    );
    for p in &list {
        f.action(Action::new(format!("Remove orphan {p}"), Risk::Low).cmd_owned(
            sv(&["pacman", "-Rns", "--noconfirm", p]),
            Some(sv(&["pacman", "-S", "--asdeps", "--needed", p])),
        ));
    }
}

fn foreign(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("pacman", &["-Qmq"]) else { return };
    let list: Vec<String> = o.lines().map(String::from).collect();
    if !list.is_empty() {
        s.info(format!("{} foreign packages (AUR/local — not updated by pacman -Syu)", list.len()))
            .id("foreign")
            .details(cap(list, 12, ctx.verbose))
            .fix("update with your AUR helper (e.g. paru -Sua)");
    }
}

fn pacnew(ctx: &Ctx, s: &mut Section) {
    let mut found: Vec<PathBuf> = Vec::new();
    walk(Path::new("/etc"), 12, &mut |p, _| {
        let n = p.to_string_lossy();
        if n.ends_with(".pacnew") || n.ends_with(".pacsave") || n.ends_with(".pacorig") {
            found.push(p.to_path_buf());
        }
        true
    });
    found.sort();
    if found.is_empty() {
        s.ok("No unmerged .pacnew/.pacsave files in /etc").id("pacnew");
        return;
    }
    let f = s.warn(format!("{} unmerged .pacnew/.pacsave files", found.len()));
    f.id("pacnew")
        .detail("updates shipped new defaults that were NOT applied because you had edited the file")
        .details(cap(found.iter().map(|p| p.display().to_string()).collect(), 15, ctx.verbose))
        .fix("to merge by hand instead: sudo DIFFPROG='nvim -d' pacdiff");
    for p in found {
        let ps = p.to_string_lossy().to_string();
        if let Some(target) = ps.strip_suffix(".pacnew") {
            let target = PathBuf::from(target);
            if never_replace(&target) || PACNEW_ALL_COMMENTED.iter().any(|x| Path::new(x) == target) {
                f.detail(format!("{}: merge by hand — replacing it wholesale would break your system", target.display()));
            } else if let Ok(newc) = fs::read_to_string(&p) {
                let risk = if critical(&target) { Risk::High } else { Risk::Medium };
                f.action(
                    Action::new(format!("Use new default for {}", target.display()), risk)
                        .write(&target, newc, validator_for(&target))
                        .delete(&p)
                        .note("Replaces your edited file with the package's new version. Your version is backed up; re-apply your own changes afterwards."),
                );
            }
            f.action(Action::new(format!("Keep my {} — discard .pacnew", target.display()), Risk::Low).delete(&p));
        } else {
            f.action(Action::new(format!("Delete leftover {}", p.display()), Risk::Low).delete(&p));
        }
    }
}

fn pacman_conf(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("pacman-conf", &["--repo-list"]) else { return };
    let repos: Vec<String> = o.lines().map(String::from).collect();
    let global = ctx.run("pacman-conf", &["SigLevel"]).map(|o| o.stdout).unwrap_or_default();
    let mut bad = Vec::new();
    if global.contains("Never") {
        bad.push("global SigLevel = Never".to_string());
    }
    for r in &repos {
        if ctx.run("pacman-conf", &["-r", r, "SigLevel"]).is_some_and(|o| o.stdout.contains("Never")) {
            bad.push(format!("[{r}] SigLevel = Never"));
        }
    }
    if bad.is_empty() {
        s.ok(format!("Package signatures verified for all repos ({})", repos.join(", "))).id("siglevel");
    } else {
        s.fail("Package signature verification disabled").id("siglevel").details(bad).fix("remove `SigLevel = Never` from /etc/pacman.conf");
    }
    let testing: Vec<&str> = repos.iter().map(String::as_str).filter(|r| r.contains("testing") || r.contains("staging")).collect();
    if !testing.is_empty() {
        s.info(format!("Testing repos enabled: {}", testing.join(", "))).id("testing");
    }
}

fn cached_archive(name: &str, version: &str) -> Option<PathBuf> {
    let prefix = format!("{name}-{version}-");
    fs::read_dir("/var/cache/pacman/pkg").ok()?.flatten().map(|e| e.path()).find(|p| {
        let f = p.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
        f.starts_with(&prefix) && f.contains(".pkg.tar") && !f.ends_with(".sig")
            // arch suffix is the only thing after the prefix
            && !f[prefix.len()..].contains('-')
    })
}

fn modified_backups(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run_t("pacman", &["-Qii"], 120) else { return };
    let (mut pkg, mut ver) = (String::new(), String::new());
    let mut in_backup = false;
    let mut modified: Vec<(PathBuf, String, String)> = Vec::new();
    let (mut missing, mut unreadable) = (Vec::new(), 0usize);
    let val = |l: &str| l.split_once(':').map(|x| x.1.trim().to_string()).unwrap_or_default();
    for l in o.stdout.lines() {
        if l.starts_with("Name ") {
            pkg = val(l);
            in_backup = false;
            continue;
        }
        if l.starts_with("Version ") {
            ver = val(l);
            continue;
        }
        let entry = if l.starts_with("Backup Files") {
            in_backup = true;
            val(l)
        } else if in_backup && l.starts_with(' ') {
            l.trim().to_string()
        } else {
            in_backup = false;
            continue;
        };
        if let Some(p) = entry.strip_suffix("[modified]") {
            modified.push((PathBuf::from(p.trim()), pkg.clone(), ver.clone()));
        } else if let Some(p) = entry.strip_suffix("[MISSING]") {
            missing.push(format!("{} ({pkg})", p.trim()));
        } else if entry.ends_with("[UNREADABLE]") {
            unreadable += 1;
        }
    }
    modified.sort();
    if !modified.is_empty() {
        let f = s.info(format!("{} package config files changed from their defaults", modified.len()));
        f.id("modified-configs")
            .detail("your edits survive updates; new defaults arrive as .pacnew. Reset any of them below (diff shown in preview)")
            .details(cap(modified.iter().map(|(p, k, _)| format!("{} ({k})", p.display())).collect(), 20, ctx.verbose));
        if unreadable > 0 {
            f.detail(format!("+{unreadable} root-only files not checked (not running as root)"));
        }
        for (p, k, v) in &modified {
            if never_replace(p) {
                continue; // live state: users, groups, mounts, printers
            }
            if let Some(arch) = cached_archive(k, v) {
                let risk = if critical(p) { Risk::High } else { Risk::Medium };
                let expect = crate::action::expect_now(p);
                f.action(Action::new(format!("Reset {} to {k} default", p.display()), risk).op(Op::RestoreFromPkg {
                    path: p.clone(),
                    archive: arch,
                    expect,
                }));
            }
        }
    }
    if !missing.is_empty() {
        s.info(format!("{} package config files are missing (deleted?)", missing.len()))
            .id("missing-configs")
            .details(cap(missing, 10, ctx.verbose))
            .fix("restore with: sudo pacman -S <pkg> — only if you didn't delete them on purpose");
    }
}

fn integrity(ctx: &Ctx, s: &mut Section) {
    if ctx.quick {
        s.skip("Package file integrity (pacman -Qkk): skipped (quick mode)").id("integrity");
        return;
    }
    if !ctx.root {
        s.needs_root("Package file integrity (pacman -Qkk)").id("integrity");
        return;
    }
    let Some(o) = ctx.run_t("pacman", &["-Qkk"], 900) else { return };
    if o.timed_out {
        s.info("pacman -Qkk timed out after 15 min").id("integrity");
        return;
    }
    let text = format!("{}\n{}", o.stdout, o.stderr);
    let mut groups: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut broken_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut mtime = 0usize;
    let mut perm_pkgs: BTreeMap<String, usize> = BTreeMap::new();
    for l in text.lines() {
        let Some(rest) = l.strip_prefix("warning: ") else { continue };
        let Some(open) = rest.rfind(" (") else { continue };
        let reason = rest[open + 2..].trim_end_matches(')');
        let what = &rest[..open];
        let (pkg, path) = what.split_once(": ").unwrap_or(("?", what));
        if RUNTIME_MANAGED.contains(&path) {
            continue;
        }
        let usr = path.starts_with("/usr");
        let cat = if reason.contains("No such file") {
            if usr { "missing-usr" } else { "missing-other" }
        } else if reason.contains("Modification time") {
            mtime += 1;
            continue;
        } else if reason.contains("checksum") || reason.contains("Size mismatch") || reason.contains("Symlink path") || reason.contains("File type") {
            if usr { "content-usr" } else { "content-other" }
        } else if reason.contains("Permissions") || reason.contains("UID") || reason.contains("GID") {
            "perms"
        } else if reason.contains("Permission denied") {
            continue;
        } else {
            "other"
        };
        if cat.ends_with("-usr") {
            broken_pkgs.insert(pkg.to_string());
        }
        if cat == "perms" {
            *perm_pkgs.entry(pkg.to_string()).or_default() += 1;
        }
        groups.entry(cat).or_default().push(format!("{what} ({reason})"));
    }
    let table: &[(&str, bool, &str)] = &[
        ("content-usr", true, "package files under /usr differ from what pacman installed (overwritten or corrupted)"),
        ("missing-usr", true, "package files under /usr are missing"),
        ("perms", false, "package files with changed owner/permissions"),
        ("content-other", false, "non-/usr package files differ (often generated at runtime — usually fine)"),
        ("missing-other", false, "non-/usr package files missing (often logs/caches — usually fine)"),
        ("other", false, "other pacman -Qkk findings"),
    ];
    let mut clean = true;
    for (key, warn, title) in table {
        let Some(v) = groups.get(key) else { continue };
        clean = false;
        let f = if *warn { s.warn(format!("{} {title}", v.len())) } else { s.info(format!("{} {title}", v.len())) };
        f.id(format!("integrity-{key}"));
        if *key == "perms" && !ctx.verbose {
            let mut by: Vec<(String, usize)> = perm_pkgs.iter().map(|(k, n)| (k.clone(), *n)).collect();
            by.sort_by_key(|x| std::cmp::Reverse(x.1));
            f.detail("per package (AUR packages and tools that chown their own dirs cause most of these):");
            f.details(cap(by.into_iter().map(|(k, n)| format!("{n:>6}× {k}")).collect(), 10, false));
        } else {
            f.details(cap(v.clone(), 12, ctx.verbose));
        }
        if key.ends_with("-usr") {
            for p in &broken_pkgs {
                f.action(Action::new(format!("Reinstall {p}"), Risk::Medium).cmd_owned(sv(&["pacman", "-S", "--noconfirm", p]), None));
            }
        }
    }
    if clean {
        s.ok("All package files verified (pacman -Qkk)")
            .id("integrity")
            .detail(if mtime > 0 { format!("{mtime} modification-time-only differences ignored") } else { String::new() });
    }
}

fn cache(ctx: &Ctx, s: &mut Section) {
    let mut total = 0u64;
    let mut n = 0usize;
    walk(Path::new("/var/cache/pacman/pkg"), 1, &mut |_, md| {
        if md.is_file() {
            total += md.len();
            n += 1;
        }
        true
    });
    let timer = ctx.unit_enabled("paccache.timer");
    if total > ctx.cfg.thresholds.pkg_cache_gib * 1024 * 1024 * 1024 && !timer {
        let f = s.info(format!("Package cache uses {} ({n} files)", human(total)));
        f.id("cache");
        if ctx.have("paccache") {
            f.action(Action::new("Clean cache now (keep 2 newest versions per package)", Risk::Low).cmd(&["paccache", "-rk2"], None))
                .action(Action::enable_unit("Clean automatically every week (paccache.timer)", "paccache.timer"));
        } else {
            f.action(Action::new("Install pacman-contrib (paccache, checkupdates, pacdiff)", Risk::Low).interactive(
                sv(&["pacman", "-S", "--needed", "pacman-contrib"]),
                Some(sv(&["pacman", "-Rns", "pacman-contrib"])),
            ));
        }
    } else {
        s.ok(format!("Package cache {}{}", human(total), if timer { " — paccache.timer enabled" } else { "" })).id("cache");
    }
}

fn mirrorlist(ctx: &Ctx, s: &mut Section) {
    let Ok(md) = fs::metadata("/etc/pacman.d/mirrorlist") else { return };
    let age = md.modified().ok().and_then(|m| SystemTime::now().duration_since(m).ok()).unwrap_or(Duration::ZERO);
    let days = age.as_secs() / 86400;
    if days > 180 && !ctx.unit_enabled("reflector.timer") {
        s.info(format!("Mirrorlist last changed {days} days ago"))
            .id("mirrorlist")
            .fix("refresh it, e.g.: reflector --country Germany --protocol https --sort rate --save /etc/pacman.d/mirrorlist");
    }
}
