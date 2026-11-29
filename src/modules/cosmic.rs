// SPDX-License-Identifier: GPL-3.0-or-later
//! COSMIC desktop: config integrity (~/.config/cosmic RON keys), portals.

use crate::action::{Action, Risk};
use crate::ctx::{cap, Ctx};
use crate::report::Section;
use std::fs;
use std::path::{Path, PathBuf};

pub fn scan(ctx: &Ctx, s: &mut Section) {
    if ctx.sys.running("COSMIC") {
        s.info("COSMIC session is running").id("running");
    }
    portal(ctx, s);
    configs(ctx, s);
}

fn portal(ctx: &Ctx, s: &mut Section) {
    let conf = Path::new("/usr/share/xdg-desktop-portal/cosmic-portals.conf");
    if conf.exists() {
        s.ok("xdg-desktop-portal-cosmic installed (screen sharing, file pickers)").id("portal");
    } else {
        let f = s.warn("xdg-desktop-portal-cosmic is missing — screen sharing and file dialogs may not work");
        f.id("portal");
        if ctx.pacman() {
            f.action(Action::new("Install xdg-desktop-portal-cosmic", Risk::Low).interactive(
                vec!["pacman".into(), "-S".into(), "--needed".into(), "xdg-desktop-portal-cosmic".into()],
                Some(vec!["pacman".into(), "-Rns".into(), "xdg-desktop-portal-cosmic".into()]),
            ));
        }
    }
    let user_override = ctx.home.join(".config/xdg-desktop-portal");
    if user_override.exists() {
        s.info(format!("User portal overrides present in {}", user_override.display())).id("portal-override");
    }
}

fn app_known(comp: &str, home: &Path) -> bool {
    let name = format!("{comp}.desktop");
    [
        PathBuf::from("/usr/share/applications").join(&name),
        home.join(".local/share/applications").join(&name),
        PathBuf::from("/var/lib/flatpak/exports/share/applications").join(&name),
        home.join(".local/share/flatpak/exports/share/applications").join(&name),
        PathBuf::from("/usr/share/cosmic").join(comp),
    ]
    .iter()
    .any(|p| p.exists())
}

fn configs(ctx: &Ctx, s: &mut Section) {
    let root = ctx.home.join(".config/cosmic");
    let Ok(comps) = fs::read_dir(&root) else {
        s.info("No COSMIC user config yet (~/.config/cosmic)").id("config");
        return;
    };
    let (mut keys, mut corrupt, mut redundant, mut orphan) = (0usize, Vec::new(), Vec::new(), Vec::new());
    for c in comps.flatten() {
        let comp = c.file_name().to_string_lossy().to_string();
        let cpath = c.path();
        if !cpath.is_dir() {
            continue;
        }
        if !comp.starts_with("com.system76.") && !app_known(&comp, &ctx.home) {
            orphan.push(cpath.clone());
        }
        let Ok(vers) = fs::read_dir(&cpath) else { continue };
        for v in vers.flatten() {
            let vname = v.file_name().to_string_lossy().to_string();
            let Ok(ks) = fs::read_dir(v.path()) else { continue };
            for k in ks.flatten() {
                let kp = k.path();
                if !kp.is_file() {
                    continue;
                }
                keys += 1;
                let Ok(text) = fs::read_to_string(&kp) else {
                    corrupt.push((kp, "not valid UTF-8".to_string()));
                    continue;
                };
                if let Err(e) = ron::from_str::<ron::Value>(&text) {
                    corrupt.push((kp.clone(), e.to_string()));
                    continue;
                }
                let default = PathBuf::from("/usr/share/cosmic").join(&comp).join(&vname).join(k.file_name());
                if fs::read_to_string(&default).is_ok_and(|d| d.trim() == text.trim()) {
                    redundant.push(kp);
                }
            }
        }
    }
    if corrupt.is_empty() {
        s.ok(format!("All {keys} COSMIC config keys parse correctly")).id("config");
    } else {
        let f = s.warn(format!("{} corrupt COSMIC config keys (COSMIC silently uses defaults for these)", corrupt.len()));
        f.id("config-corrupt");
        for (p, e) in &corrupt {
            f.detail(format!("{}: {e}", p.strip_prefix(&root).unwrap_or(p).display()));
            f.action(Action::new(format!("Reset {} to default", p.strip_prefix(&root).unwrap_or(p).display()), Risk::Low).delete(p));
        }
    }
    if !redundant.is_empty() {
        let mut a = Action::new(format!("Remove {} overrides identical to the system defaults", redundant.len()), Risk::Low)
            .note("No visible change — COSMIC reads the same values from /usr/share/cosmic. Future default changes will then apply to you.");
        for p in &redundant {
            a = a.delete(p);
        }
        s.info(format!("{} COSMIC settings are identical to the defaults (redundant user copies)", redundant.len()))
            .id("config-redundant")
            .details(cap(redundant.iter().map(|p| p.strip_prefix(&root).unwrap_or(p).display().to_string()).collect(), 8, ctx.verbose))
            .action(a);
    }
    if !orphan.is_empty() {
        let f = s.info(format!("{} COSMIC config folders for apps that don't seem installed", orphan.len()));
        f.id("config-orphans");
        for p in &orphan {
            f.detail(p.display().to_string());
            f.action(Action::new(format!("Remove leftover {}", p.file_name().unwrap_or_default().to_string_lossy()), Risk::Low).delete(p));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Category, Status};

    #[test]
    fn detects_corrupt_and_orphan_keys() {
        let home = std::env::temp_dir().join("sysmend-cosmic-home");
        let _ = fs::remove_dir_all(&home);
        let comp = home.join(".config/cosmic/com.system76.CosmicPanel/v1");
        fs::create_dir_all(&comp).unwrap();
        fs::write(comp.join("good"), "(size: M, anchor: Bottom, opacity: 0.9)").unwrap();
        fs::write(comp.join("bad"), "(size: M, anchor: ").unwrap();
        let orphan = home.join(".config/cosmic/dev.example.NotInstalled/v1");
        fs::create_dir_all(&orphan).unwrap();
        fs::write(orphan.join("k"), "true").unwrap();
        let ctx = Ctx::for_test(home);
        let mut s = Section::new("cosmic", Category::Desktop, "COSMIC");
        configs(&ctx, &mut s);
        let corrupt = s.findings.iter().find(|f| f.id == "cosmic:config-corrupt").expect("corrupt finding");
        assert_eq!(corrupt.status, Status::Warn);
        assert_eq!(corrupt.actions.len(), 1);
        assert!(corrupt.details[0].contains("bad"));
        let orph = s.findings.iter().find(|f| f.id == "cosmic:config-orphans").expect("orphan finding");
        assert_eq!(orph.actions.len(), 1);
    }
}
