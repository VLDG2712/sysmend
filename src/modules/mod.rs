// SPDX-License-Identifier: GPL-3.0-or-later
//! Module registry. A module = id + category + "does it apply here?" + scan fn.
//! To support a new distro/DE/WM/greeter, add a file and one entry in MODULES.

pub mod cosmic;
pub mod disk;
pub mod display_manager;
pub mod etc_config;
pub mod helpers;
pub mod kde;
pub mod keyring;
pub mod mkinitcpio;
pub mod nvidia;
pub mod pacman;
pub mod security;
pub mod systemd;
pub mod xdg;

use crate::ctx::Ctx;
use crate::detect::SystemInfo;
use crate::report::{Category, Section};

pub struct Module {
    pub id: &'static str,
    pub name: &'static str,
    pub category: Category,
    pub applies: fn(&SystemInfo) -> bool,
    pub scan: fn(&Ctx, &mut Section),
}

fn always(_: &SystemInfo) -> bool {
    true
}

pub const MODULES: &[Module] = &[
    Module { id: "disk", name: "Disks & filesystems", category: Category::Disk, applies: always, scan: disk::scan },
    Module { id: "pacman", name: "pacman (Arch)", category: Category::Packages, applies: |s| s.pkg_manager == Some("pacman"), scan: pacman::scan },
    Module { id: "systemd", name: "systemd", category: Category::System, applies: |s| s.init == "systemd", scan: systemd::scan },
    Module { id: "nvidia", name: "NVIDIA driver", category: Category::System, applies: |_| std::path::Path::new("/sys/module/nvidia").exists(), scan: nvidia::scan },
    Module { id: "mkinitcpio", name: "mkinitcpio / UKI", category: Category::Boot, applies: |_| crate::ctx::which("mkinitcpio").is_some(), scan: mkinitcpio::scan },
    Module { id: "security", name: "Security basics", category: Category::Security, applies: always, scan: security::scan },
    Module { id: "dm", name: "Display manager / greeter", category: Category::Desktop, applies: |s| s.display_manager.is_some(), scan: display_manager::scan },
    Module { id: "keyring", name: "Secret storage (keyring)", category: Category::Desktop, applies: always, scan: keyring::scan },
    Module { id: "cosmic", name: "COSMIC desktop", category: Category::Desktop, applies: |s| s.has_desktop("COSMIC"), scan: cosmic::scan },
    Module { id: "kde", name: "KDE Plasma leftovers", category: Category::Desktop, applies: |s| !s.running("KDE"), scan: kde::scan },
    Module { id: "xdg", name: "User session files (XDG)", category: Category::Desktop, applies: always, scan: xdg::scan },
    Module { id: "etc", name: "System config files", category: Category::Config, applies: always, scan: etc_config::scan },
];

/// Components we can detect but have no dedicated module for yet.
fn coverage_gaps(sys: &SystemInfo) -> Vec<String> {
    let mut gaps = Vec::new();
    if let Some(pm) = sys.pkg_manager {
        if pm != "pacman" {
            gaps.push(format!("package manager '{pm}': no module yet — package checks and fixes unavailable"));
        }
    } else {
        gaps.push("no known package manager detected".into());
    }
    if sys.init != "systemd" {
        gaps.push(format!("init system '{}': no module yet — service checks unavailable", sys.init));
    }
    for d in sys.desktops_installed.iter().chain(&sys.desktops_running) {
        let covered = matches!(d.as_str(), "COSMIC") || (d == "KDE" && !sys.running("KDE"));
        let msg = format!("desktop/WM '{d}': no dedicated module yet (generic XDG checks still apply)");
        if !covered && !gaps.contains(&msg) {
            gaps.push(msg);
        }
    }
    if let Some(dm) = &sys.display_manager
        && !matches!(dm.as_str(), "greetd" | "cosmic-greeter" | "sddm" | "gdm" | "lightdm") {
            gaps.push(format!("display manager '{dm}': only generic checks"));
        }
    gaps
}

pub fn scan_all(ctx: &Ctx, progress: &mut dyn FnMut(&str)) -> Vec<Section> {
    let sys = &ctx.sys;
    let mut out = Vec::new();

    let mut env = Section::new("env", Category::Environment, "Environment");
    env.info(format!("Distro: {}", sys.distro_name)).id("distro");
    env.info(format!(
        "Package manager: {}  ·  init: {}  ·  firmware: {}",
        sys.pkg_manager.unwrap_or("unknown"),
        sys.init,
        if sys.efi { "UEFI" } else { "BIOS/legacy" }
    ))
    .id("base");
    env.info(format!(
        "Desktops installed: {}  ·  running now: {}",
        if sys.desktops_installed.is_empty() { "none".into() } else { sys.desktops_installed.join(", ") },
        if sys.desktops_running.is_empty() { "none".into() } else { sys.desktops_running.join(", ") }
    ))
    .id("desktops");
    env.info(format!(
        "Display manager: {}  ·  greeter: {}",
        sys.display_manager.as_deref().unwrap_or("none (TTY login?)"),
        sys.greeter.as_deref().unwrap_or("-")
    ))
    .id("dm");
    let active: Vec<&Module> = MODULES
        .iter()
        .filter(|m| (m.applies)(sys) && !ctx.cfg.scan.disabled_modules.iter().any(|d| d == m.id))
        .collect();
    env.ok(format!("{} modules active: {}", active.len(), active.iter().map(|m| m.id).collect::<Vec<_>>().join(", ")))
        .id("modules")
        .detail(format!("disable any with scan.disabled_modules in {}", crate::app::config_path()));
    let gaps = coverage_gaps(sys);
    if !gaps.is_empty() {
        env.info("Detected components without a dedicated module").id("gaps").details(gaps);
    }
    if !ctx.root {
        env.warn("Not running as root — results are incomplete").id("root");
    }
    out.push(env);

    for m in active {
        progress(m.name);
        let mut s = Section::new(m.id, m.category, m.name);
        (m.scan)(ctx, &mut s);
        s.findings.retain(|f| !ctx.cfg.ignored(&f.id));
        out.push(s);
    }
    out
}
