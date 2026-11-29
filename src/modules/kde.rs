// SPDX-License-Identifier: GPL-3.0-or-later
//! KDE Plasma leftovers when Plasma is not the running desktop.

use crate::action::{Action, Risk};
use crate::ctx::{cap, Ctx};
use crate::report::Section;
use std::fs;
use std::path::PathBuf;

const CONFIG_PREFIXES: &[&str] = &[
    "kde", "plasma", "kwin", "ksmserver", "kscreen", "kglobal", "kded", "kactivity", "baloo", "krunner", "khotkeys", "kxkb", "kcm",
    "ktimezoned", "kconf_update", "powerdevil", "powermanagementprofiles", "systemsettings", "breeze", "dolphin", "konsole", "kate",
    "spectacle", "klipper", "kmix", "Trolltech", "kiorc", "kservicemenu", "kuriikwsfilter", "kfontinst", "kaccess", "kgamma",
    "kmenuedit", "ksplash", "kwinrules", "kcminput", "kdeconnect", "discover", "kinfocenter", "plasmanotify", "kwalletrc",
];
const SHARE_NAMES: &[&str] = &[
    "plasma", "kactivitymanagerd", "baloo", "kscreen", "konsole", "dolphin", "kxmlgui5", "klipper", "kded5", "kded6", "plasmashell",
    "kate", "knewstuff3", "kservices5", "kservices6", "kfontinst", "plasma-systemmonitor", "systemsettings", "kcookiejar", "kio_desktop",
    "kpeople", "kwin", "krunnerstaterc", "plasma_notes", "kdeconnect.kcm", "RecentDocuments", "user-places.xbel.bak",
];
const CACHE_PREFIXES: &[&str] = &["ksycoca", "plasma", "kwin", "krunner", "kioexec", "kcrash", "kscreen", "kded", "baloo", "icon-cache.kcache"];

pub fn scan(ctx: &Ctx, s: &mut Section) {
    let pkgs = plasma_packages(ctx);
    if !pkgs.is_empty() {
        let mut argv: Vec<String> = vec!["pacman".into(), "-Rns".into()];
        argv.extend(pkgs.iter().cloned());
        let mut undo: Vec<String> = vec!["pacman".into(), "-S".into(), "--needed".into()];
        undo.extend(pkgs.iter().cloned());
        s.info(format!("{} KDE Plasma / KDE app packages installed but Plasma isn't running", pkgs.len()))
            .id("packages")
            .details(cap(pkgs, 12, ctx.verbose))
            .action(
                Action::new("Uninstall Plasma + KDE apps (pacman -Rns, you review the list)", Risk::High)
                    .interactive(argv, Some(undo))
                    .note("Runs in your terminal: pacman shows everything it will remove and asks before doing it. Answer N if anything you use (Dolphin, Konsole, Kate…) is listed. Export KWallet secrets first if you need them."),
            );
        s.info("KDE user config cleanup is offered once Plasma is uninstalled").id("leftovers-later");
        return;
    }
    leftovers(ctx, s);
}

fn plasma_packages(ctx: &Ctx) -> Vec<String> {
    if !ctx.pacman() {
        return vec![];
    }
    let mut v: Vec<String> = Vec::new();
    for g in ["plasma", "kde-applications"] {
        if let Some(o) = ctx.run("pacman", &["-Qgq", g]) {
            for l in o.lines() {
                if !v.iter().any(|x| x == l) {
                    v.push(l.to_string());
                }
            }
        }
    }
    for extra in ["plasma-meta", "kde-applications-meta", "plasma-desktop", "plasma-workspace", "kwin"] {
        if ctx.installed(extra) && !v.iter().any(|x| x == extra) {
            v.push(extra.into());
        }
    }
    v.sort();
    v
}

fn leftovers(ctx: &Ctx, s: &mut Section) {
    let mut found: Vec<PathBuf> = Vec::new();
    let scan_dir = |dir: PathBuf, pred: &dyn Fn(&str) -> bool, out: &mut Vec<PathBuf>| {
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if pred(&n) {
                    out.push(e.path());
                }
            }
        }
    };
    // Standalone KDE apps you may still use outside Plasma: keep their config if installed.
    let in_use = |n: &str| {
        [("dolphin", "dolphin"), ("konsole", "konsole"), ("kate", "kate"), ("spectacle", "spectacle"), ("kdeconnect", "kdeconnect-app"), ("discover", "plasma-discover"), ("klipper", "klipper")]
            .iter()
            .any(|(prefix, bin)| n.starts_with(prefix) && crate::ctx::which(bin).is_some())
    };
    scan_dir(ctx.home.join(".config"), &|n| CONFIG_PREFIXES.iter().any(|p| n.starts_with(p)) && !in_use(n), &mut found);
    scan_dir(ctx.home.join(".local/share"), &|n| SHARE_NAMES.contains(&n) && !in_use(n), &mut found);
    scan_dir(ctx.home.join(".cache"), &|n| CACHE_PREFIXES.iter().any(|p| n.starts_with(p)), &mut found);
    found.sort();
    if found.is_empty() {
        return;
    }
    let f = s.info(format!("{} KDE/Plasma leftover config/cache entries in your home", found.len()));
    f.id("leftovers").detail("safe to remove once you don't plan to go back to Plasma (each is backed up). KWallet data is never offered.");
    let mut all = Action::new(format!("Remove all {} KDE leftovers", found.len()), Risk::Low);
    for p in &found {
        all = all.delete(p);
    }
    f.action(all);
    for p in &found {
        f.action(Action::new(format!("Remove {}", p.strip_prefix(&ctx.home).unwrap_or(p).display()), Risk::Low).delete(p));
    }
}
