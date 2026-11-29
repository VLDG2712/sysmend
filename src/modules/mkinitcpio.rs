// SPDX-License-Identifier: GPL-3.0-or-later
//! Boot chain for mkinitcpio systems: kernel cmdline, UKIs, microcode, EFI.

use super::helpers::mkinitcpio_array;
use crate::action::{Action, Risk};
use crate::ctx::{kv_file, read, Ctx};
use crate::report::Section;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

fn rebuild() -> Action {
    Action::new("Rebuild all initramfs/UKIs (mkinitcpio -P)", Risk::High)
        .interactive(vec!["mkinitcpio".into(), "-P".into()], None)
        .note("Runs in your terminal. Read its output for errors before rebooting.")
}

pub fn scan(ctx: &Ctx, s: &mut Section) {
    cmdline(s);
    module_params(s);
    ukis(ctx, s);
    microcode(ctx, s);
    nvidia_kms_hook(s);
    efi(ctx, s);
}

fn tokens(t: &str) -> Vec<String> {
    t.lines().filter(|l| !l.trim_start().starts_with('#')).flat_map(|l| l.split_whitespace()).map(String::from).collect()
}

fn cmdline(s: &mut Section) {
    let Some(want) = read("/etc/kernel/cmdline") else {
        s.info("/etc/kernel/cmdline not used (no UKI cmdline file)").id("cmdline");
        return;
    };
    let running = tokens(&read("/proc/cmdline").unwrap_or_default());
    let missing: Vec<String> = tokens(&want).into_iter().filter(|t| !running.contains(t)).collect();
    if missing.is_empty() {
        s.ok("Running kernel cmdline matches /etc/kernel/cmdline").id("cmdline");
    } else {
        s.warn("/etc/kernel/cmdline changed but the running kernel didn't get it")
            .id("cmdline")
            .detail(format!("not active: {}", missing.join(" ")))
            .detail("either the UKI wasn't rebuilt after editing, or you haven't rebooted since")
            .action(rebuild());
    }
}

fn module_params(s: &mut Section) {
    let skip = ["rd", "systemd", "udev", "init", "root", "resume", "mitigations", "console", "vt", "rootflags", "modprobe"];
    let mut bad = Vec::new();
    for t in tokens(&read("/proc/cmdline").unwrap_or_default()) {
        let key = t.split('=').next().unwrap_or("");
        let Some((m, _)) = key.split_once('.') else { continue };
        if skip.contains(&m) || !m.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            continue;
        }
        let m = m.replace('-', "_");
        if !Path::new("/sys/module").join(&m).exists() {
            bad.push(format!("{t}  (module '{m}' is not loaded)"));
        }
    }
    if !bad.is_empty() {
        s.warn("Kernel parameters for modules that aren't loaded (ignored — typo or missing module?)").id("module-params").details(bad);
    }
}

fn mtime(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).ok()?.modified().ok()
}

/// kernel version dir in /usr/lib/modules whose pkgbase matches the preset name
fn modules_dir_for(preset: &str) -> Option<PathBuf> {
    fs::read_dir("/usr/lib/modules").ok()?.flatten().map(|e| e.path()).find(|p| read(p.join("pkgbase")).map(|b| b.trim() == preset).unwrap_or(false))
}

fn ukis(ctx: &Ctx, s: &mut Section) {
    let Ok(rd) = fs::read_dir("/etc/mkinitcpio.d") else { return };
    let mut cfg_inputs: Vec<PathBuf> = vec!["/etc/kernel/cmdline".into(), "/etc/mkinitcpio.conf".into()];
    if let Ok(d) = fs::read_dir("/etc/mkinitcpio.conf.d") {
        cfg_inputs.extend(d.flatten().map(|e| e.path()));
    }
    let mut any_stale = false;
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "preset") {
            continue;
        }
        let name = p.file_stem().unwrap_or_default().to_string_lossy().to_string();
        let text = read(&p).unwrap_or_default();
        let kv = kv_file(&text);
        let mods = modules_dir_for(&name);
        // only presets listed in PRESETS=(…) are built; others (e.g. a disabled fallback) don't matter
        let active = super::helpers::bash_array(&text, "PRESETS").unwrap_or_else(|| vec!["default".into(), "fallback".into()]);
        for preset in &active {
            let Some(v) = kv.get(&format!("{preset}_uki")).filter(|v| !v.is_empty()) else { continue };
            let uki = PathBuf::from(v);
            match fs::metadata(&uki) {
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    s.needs_root(&format!("UKI {}", uki.display()));
                }
                Err(_) => {
                    s.warn(format!("UKI {} ({name}) does not exist", uki.display()))
                        .id(format!("uki-missing:{}", uki.display()))
                        .detail("is the ESP mounted at the path the preset expects?")
                        .action(rebuild());
                }
                Ok(md) => {
                    let built = md.modified().ok();
                    let mut newer: Vec<String> = Vec::new();
                    let mut inputs = cfg_inputs.clone();
                    if let Some(m) = &mods {
                        inputs.push(m.join("vmlinuz"));
                        inputs.push(m.join("modules.dep")); // rewritten when DKMS/NVIDIA modules change
                    }
                    for i in &inputs {
                        if let (Some(a), Some(b)) = (mtime(i), built)
                            && a > b {
                                newer.push(i.display().to_string());
                            }
                    }
                    let size = crate::ctx::human(md.len());
                    if newer.is_empty() {
                        s.ok(format!("UKI {} ({name}, {size}) is up to date", uki.display())).id(format!("uki:{}", uki.display()));
                    } else {
                        any_stale = true;
                        s.warn(format!("UKI {} ({name}) is older than its inputs", uki.display()))
                            .id(format!("uki:{}", uki.display()))
                            .detail("changed since last build:")
                            .details(newer);
                    }
                }
            }
        }
    }
    if any_stale
        && let Some(f) = s.findings.iter_mut().rev().find(|f| f.id.contains(":uki:") && f.status == crate::report::Status::Warn) {
            f.action(rebuild());
        }
    let _ = ctx;
}

fn microcode(ctx: &Ctx, s: &mut Section) {
    let cpu = read("/proc/cpuinfo").unwrap_or_default();
    let pkg = if cpu.contains("GenuineIntel") {
        "intel-ucode"
    } else if cpu.contains("AuthenticAMD") {
        "amd-ucode"
    } else {
        return;
    };
    if !ctx.installed(pkg) {
        s.warn(format!("CPU microcode package {pkg} not installed"))
            .id("ucode")
            .detail("microcode updates fix CPU bugs and security issues")
            .action(Action::new(format!("Install {pkg} and rebuild"), Risk::Medium).interactive(vec!["pacman".into(), "-S".into(), "--needed".into(), pkg.into()], None));
        return;
    }
    let hooks = mkinitcpio_array("HOOKS").unwrap_or_default();
    if hooks.iter().any(|h| h == "microcode") {
        s.ok(format!("{pkg} installed and embedded via the microcode hook")).id("ucode");
    } else {
        let f = s.warn(format!("{pkg} installed but the `microcode` hook is not in HOOKS"));
        f.id("ucode").detail("with UKIs the microcode must be embedded by the hook, otherwise it isn't loaded early");
        // Only offer an edit when HOOKS is defined in the main file
        if let Some(conf) = read("/etc/mkinitcpio.conf")
            && super::helpers::bash_array(&conf, "HOOKS").is_some() && hooks.contains(&"autodetect".to_string()) {
                let mut out = String::new();
                for l in conf.lines() {
                    if l.trim_start().starts_with("HOOKS=(") && l.contains("autodetect") && l.contains(')') {
                        out.push_str(&l.replacen("autodetect", "autodetect microcode", 1));
                    } else {
                        out.push_str(l);
                    }
                    out.push('\n');
                }
                if out != conf && out.lines().count() == conf.lines().count() {
                    f.action(
                        Action::new("Add `microcode` after `autodetect` in HOOKS and rebuild", Risk::High)
                            .write("/etc/mkinitcpio.conf", out, None)
                            .interactive(vec!["mkinitcpio".into(), "-P".into()], None),
                    );
                }
            }
    }
}

fn nvidia_kms_hook(s: &mut Section) {
    if !Path::new("/sys/module/nvidia").exists() {
        return;
    }
    let hooks = mkinitcpio_array("HOOKS").unwrap_or_default();
    if hooks.iter().any(|h| h == "kms") {
        s.info("`kms` hook present with NVIDIA")
            .id("kms-hook")
            .detail("Arch wiki (NVIDIA): removing `kms` keeps nouveau out of the initramfs; usually harmless if nouveau is blacklisted");
    }
}

fn efi(ctx: &Ctx, s: &mut Section) {
    if !ctx.sys.efi {
        return;
    }
    let sb = fs::read("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").ok().and_then(|b| b.get(4).copied());
    s.info(format!("Secure Boot: {}", match sb {
        Some(1) => "enabled",
        Some(0) => "disabled",
        _ => "unknown",
    }))
    .id("secureboot");
    let Some(o) = ctx.run("efibootmgr", &[]) else {
        s.missing_tool("EFI boot entries", "efibootmgr", "efibootmgr").id("efi-entries");
        return;
    };
    let cur = o.lines().find_map(|l| l.strip_prefix("BootCurrent:").map(|v| v.trim().to_string())).unwrap_or_default();
    let order = o.lines().find_map(|l| l.strip_prefix("BootOrder:").map(|v| v.trim().to_string())).unwrap_or_default();
    let entries: Vec<String> = o
        .lines()
        .filter(|l| l.starts_with("Boot") && l.len() > 8 && l[4..8].chars().all(|c| c.is_ascii_hexdigit()))
        .map(|l| {
            let num = &l[4..8];
            let name = l[8..].trim_start_matches('*').trim().split('\t').next().unwrap_or("").to_string();
            format!("{num}{} {name}{}", if l.as_bytes().get(8) == Some(&b'*') { "*" } else { " " }, if num == cur { "   ← booted now" } else { "" })
        })
        .collect();
    s.info(format!("{} EFI boot entries (order {order})", entries.len()))
        .id("efi-entries")
        .details(entries)
        .detail("remove a dead entry yourself with: sudo efibootmgr -b XXXX -B   (not automated: wrong entry = unbootable)");
}
