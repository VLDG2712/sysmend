// SPDX-License-Identifier: GPL-3.0-or-later
//! NVIDIA proprietary/open driver checks.

use crate::action::{Action, Risk};
use crate::ctx::{read, Ctx};
use crate::report::Section;
use std::path::Path;

pub fn scan(ctx: &Ctx, s: &mut Section) {
    // driver/userspace version match
    let kver = read("/proc/driver/nvidia/version")
        .and_then(|t| t.lines().next().map(String::from))
        .and_then(|l| l.split_whitespace().find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.contains('.')).map(String::from));
    let uver = ctx.pkg_version("nvidia-utils").map(|v| v.split('-').next().unwrap_or("").to_string());
    match (&kver, &uver) {
        (Some(k), Some(u)) if k != u => {
            s.warn(format!("NVIDIA kernel module {k} ≠ userspace {u} — reboot needed")).id("version").detail("GPU apps (CUDA, games, compositor) can fail until reboot").fix("reboot");
        }
        (Some(k), _) => {
            s.ok(format!("NVIDIA driver {k} loaded{}", if uver.is_some() { ", matches nvidia-utils" } else { "" })).id("version");
        }
        _ => {}
    }
    if Path::new("/sys/module/nouveau").exists() {
        s.warn("nouveau is loaded alongside nvidia").id("nouveau").fix("blacklist nouveau (nvidia-utils normally does this) and rebuild the initramfs");
    }
    let modeset = read("/sys/module/nvidia_drm/parameters/modeset").map(|v| v.trim().to_string());
    match modeset.as_deref() {
        Some("Y") => {
            s.ok("nvidia_drm modeset enabled (required for Wayland)").id("modeset");
        }
        Some(_) => {
            let f = s.fail("nvidia_drm modeset is OFF — Wayland compositors need it");
            f.id("modeset");
            if let Some(cmd) = read("/etc/kernel/cmdline") {
                let new = format!("{} nvidia_drm.modeset=1\n", cmd.trim_end());
                f.action(
                    Action::new("Add nvidia_drm.modeset=1 to /etc/kernel/cmdline and rebuild UKIs", Risk::High)
                        .write("/etc/kernel/cmdline", new, None)
                        .interactive(vec!["mkinitcpio".into(), "-P".into()], None)
                        .note("Takes effect after reboot. Undo restores the old cmdline; run mkinitcpio -P again after undoing."),
                );
            } else {
                f.fix("add nvidia_drm.modeset=1 to your kernel command line");
            }
        }
        None => {}
    }
    if let Some(fb) = read("/sys/module/nvidia_drm/parameters/fbdev") {
        s.info(format!("nvidia_drm fbdev = {}", fb.trim())).id("fbdev");
    }
    // suspend/resume
    let preserve = read("/proc/driver/nvidia/params").map(|t| t.contains("PreserveVideoMemoryAllocations: 1")).unwrap_or(false);
    let svcs = ["nvidia-suspend.service", "nvidia-resume.service", "nvidia-hibernate.service"];
    let missing: Vec<&str> = svcs.iter().copied().filter(|u| ctx.unit_exists(u) && !ctx.unit_enabled(u)).collect();
    if preserve && !missing.is_empty() {
        let f = s.warn("NVIDIA PreserveVideoMemoryAllocations=1 but suspend helper services are disabled");
        f.id("suspend").detail("suspend/resume can leave a black or corrupted screen");
        let mut a = Action::new("Enable nvidia-suspend/resume/hibernate services", Risk::Low);
        for u in &missing {
            a = a.cmd(&["systemctl", "enable", u], Some(&["systemctl", "disable", u]));
        }
        f.action(a);
    } else {
        s.info(format!("Suspend: PreserveVideoMemoryAllocations={}", if preserve { 1 } else { 0 })).id("suspend");
    }
}
