// SPDX-License-Identifier: GPL-3.0-or-later
use super::helpers::{mounts, Mount};
use crate::action::Action;
use crate::ctx::{cap, human, statvfs, Ctx};
use crate::report::Section;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

const ESP_GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";

pub fn scan(ctx: &Ctx, s: &mut Section) {
    let ms = mounts();
    usage(ctx, s, &ms);
    readonly(s, &ms);
    fstab(ctx, s);
    fs_errors(ctx, s, &ms);
    let disks = block_disks(ctx);
    smart(ctx, s, &disks);
    trim(ctx, s, &disks, &ms);
    esp(ctx, s);
    kernel_storage_log(ctx, s);
}

fn dedup_by_dev(ms: &[Mount]) -> Vec<&Mount> {
    let mut seen = HashSet::new();
    ms.iter().filter(|m| seen.insert(m.dev.clone())).collect()
}

fn usage(ctx: &Ctx, s: &mut Section, ms: &[Mount]) {
    let th = &ctx.cfg.thresholds;
    let mut ok = Vec::new();
    for m in dedup_by_dev(ms) {
        let Some((total, used, avail)) = statvfs(&m.target) else { continue };
        if total == 0 {
            continue;
        }
        let pct = (used as f64 / (used + avail).max(1) as f64 * 100.0).round() as u64;
        let line = format!("{} ({}, {}): {}% used, {} free of {}", m.target.display(), m.fstype, m.dev, pct, human(avail), human(total));
        let f = if pct >= th.disk_fail_pct {
            s.fail(format!("Filesystem almost full: {line}")).id(format!("full:{}", m.target.display()))
        } else if pct >= th.disk_warn_pct {
            s.warn(format!("Filesystem filling up: {line}")).id(format!("full:{}", m.target.display()))
        } else {
            ok.push(line);
            continue;
        };
        f.fix(format!("find big dirs: sudo du -xh --max-depth=2 {} | sort -h | tail -20", m.target.display()));
        if m.fstype == "btrfs" {
            f.detail("btrfs: df numbers are approximate; check `sudo btrfs filesystem usage <mount>`");
        }
    }
    if !ok.is_empty() {
        s.ok("Free space").id("space").details(ok);
    }
}

fn readonly(s: &mut Section, ms: &[Mount]) {
    for m in ms {
        if !m.opts.iter().any(|o| o == "ro") {
            continue;
        }
        let t = m.target.to_string_lossy();
        let system = ["/", "/home", "/var", "/boot", "/efi", "/boot/efi"].contains(&t.as_ref());
        if system {
            s.fail(format!("{t} is mounted read-only"))
                .detail("ext4/btrfs remount read-only after detecting errors; check the kernel log below")
                .fix("journalctl -k -b -p warning | grep -iE 'ext4|btrfs|i/o'");
        } else {
            s.info(format!("{t} ({}) is mounted read-only", m.fstype));
        }
    }
}

fn fstab(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("findmnt", &["--verify", "--verbose"]) else {
        s.missing_tool("fstab verification", "findmnt", "util-linux");
        return;
    };
    let text = format!("{}{}", o.stdout, o.stderr);
    let mut cur = String::new();
    let (mut errs, mut warns) = (Vec::new(), Vec::new());
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with('/') || t.starts_with("UUID=") || t.starts_with("LABEL=") || t == "none" || t.starts_with("PARTUUID=") {
            cur = t.to_string();
        } else if let Some(r) = t.strip_prefix("[E]") {
            errs.push(format!("{cur}: {}", r.trim()));
        } else if let Some(r) = t.strip_prefix("[W]") {
            let r = r.trim();
            // FUSE filesystems (ntfs-3g, sshfs…) aren't in /proc/filesystems and their type
            // name differs from libblkid's on-disk name — findmnt warns, but it's expected.
            let fuse_noise = r.contains("seems unsupported by the current kernel") || (r.contains("does not match with on-disk") && (r.contains("ntfs-3g") || r.contains("fuse")));
            if !fuse_noise {
                warns.push(format!("{cur}: {r}"));
            }
        }
    }
    if !errs.is_empty() {
        s.fail("/etc/fstab has errors (can break boot)").details(errs).details(warns).fix("sudo findmnt --verify --verbose");
    } else if !warns.is_empty() {
        s.warn("/etc/fstab has warnings").details(warns).fix("sudo findmnt --verify --verbose");
    } else {
        s.ok("/etc/fstab verifies cleanly (findmnt --verify)");
    }
}

fn fs_errors(ctx: &Ctx, s: &mut Section, ms: &[Mount]) {
    let devs = dedup_by_dev(ms);
    if !ctx.root {
        if devs.iter().any(|m| ["ext4", "ext3", "btrfs", "vfat"].contains(&m.fstype.as_str())) {
            s.needs_root("Filesystem error counters (ext4/btrfs/vfat)");
        }
        return;
    }
    for m in devs {
        let t = m.target.display().to_string();
        match m.fstype.as_str() {
            "ext4" | "ext3" | "ext2" => {
                let Some(o) = ctx.run("tune2fs", &["-l", &m.dev]) else {
                    s.missing_tool("ext4 error counters", "tune2fs", "e2fsprogs");
                    continue;
                };
                let get = |k: &str| o.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()));
                let state = get("Filesystem state:").unwrap_or_default();
                let errors: u64 = get("FS Error count:").and_then(|v| v.parse().ok()).unwrap_or(0);
                if errors > 0 || state.contains("error") || state.contains("not clean") {
                    let f = s.fail(format!("{t} ({}): ext4 recorded {errors} error(s), state '{state}'", m.dev));
                    if let Some(v) = get("First error time:") {
                        f.detail(format!("first error: {v}"));
                    }
                    if let Some(v) = get("Last error time:") {
                        f.detail(format!("last error: {v}"));
                    }
                    f.fix(format!("boot a live USB and run: fsck.ext4 -f {} (filesystem must be unmounted)", m.dev));
                } else {
                    s.ok(format!("{t} ({}): ext4 clean, no recorded errors", m.dev));
                }
            }
            "btrfs" => {
                let Some(o) = ctx.run("btrfs", &["device", "stats", &t]) else {
                    s.missing_tool("btrfs error counters", "btrfs", "btrfs-progs");
                    continue;
                };
                let bad: Vec<String> = o
                    .lines()
                    .filter(|l| l.split_whitespace().last().is_some_and(|v| v != "0"))
                    .map(String::from)
                    .collect();
                if bad.is_empty() {
                    s.ok(format!("{t} ({}): btrfs device error counters all zero", m.dev));
                } else {
                    s.fail(format!("{t}: btrfs device errors recorded"))
                        .details(bad)
                        .fix(format!("sudo btrfs scrub start -B {t}   # then review: sudo btrfs device stats {t}"));
                }
                if let Some(o) = ctx.run("btrfs", &["scrub", "status", &t]) {
                    let started = o.lines().find_map(|l| l.trim().strip_prefix("Scrub started:").map(|v| v.trim().to_string()));
                    match started {
                        Some(d) => s.info(format!("{t}: last btrfs scrub started {d}")).id(format!("scrub:{t}")),
                        None => {
                            let esc = ctx.run("systemd-escape", &["-p", &t]).map(|o| o.stdout.trim().to_string()).unwrap_or_default();
                            let unit = format!("btrfs-scrub@{esc}.timer");
                            let f = s.info(format!("{t}: btrfs has never been scrubbed")).id(format!("scrub:{t}"));
                            f.detail("a scrub reads everything and verifies checksums — finds silent corruption early");
                            if !esc.is_empty() {
                                if ctx.unit_enabled(&unit) {
                                    f.detail(format!("{unit} is enabled — the first scrub runs at its next scheduled time"));
                                } else {
                                    f.action(Action::enable_unit(format!("Enable monthly scrub ({unit})"), &unit));
                                }
                            }
                            f
                        }
                    };
                }
            }
            "vfat" => {
                let Some(o) = ctx.run("fsck.fat", &["-n", &m.dev]) else {
                    s.missing_tool("FAT/ESP check", "fsck.fat", "dosfstools");
                    continue;
                };
                let text = format!("{}{}", o.stdout, o.stderr);
                let relevant: Vec<String> = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with("fsck.fat") && !l.contains("files,") && !l.contains("Leaving filesystem unchanged"))
                    .map(String::from)
                    .collect();
                // While mounted, Linux sets the dirty flag (boot-sector byte 65 / 0x41), so fsck.fat
                // also reports the backup boot sector differing at exactly that offset. Both are expected.
                let only_dirty = relevant.iter().all(|l| {
                    l.contains("Dirty bit") || l.contains("not properly unmounted") || l.contains("Some data may be corrupt")
                        || l.starts_with("1)") || l.starts_with("2)") || l.contains("Remove dirty bit") || l.contains("No action")
                        || l.contains("removing dirty bit") || l.contains("differences between boot sector and its backup")
                        || l.contains("mostly harmless") || l.contains("Differences: (offset:original/backup)")
                        || l.trim() == "65:01/00" || l.contains("Not automatically fixing")
                });
                if o.ok() && relevant.is_empty() {
                    s.ok(format!("{t} ({}): FAT filesystem clean", m.dev));
                } else if only_dirty {
                    s.ok(format!("{t} ({}): FAT filesystem consistent (dirty flag is expected while mounted)", m.dev));
                } else {
                    s.warn(format!("{t} ({}): fsck.fat -n reports problems", m.dev))
                        .details(cap(relevant, 10, ctx.verbose))
                        .fix(format!("unmount it, then: sudo fsck.fat -a {}  (ideally after a backup of the ESP)", m.dev));
                }
            }
            "ntfs" | "ntfs3" | "fuseblk" => {
                s.info(format!("{t} ({}): NTFS — check it from Windows (chkdsk), Linux has no reliable read-only checker", m.fstype));
            }
            _ => {}
        }
    }
}

pub struct Disk {
    pub name: String,
    pub model: String,
    pub size: String,
    pub rota: bool,
    pub tran: String,
}

pub fn block_disks(ctx: &Ctx) -> Vec<Disk> {
    let Some(o) = ctx.run("lsblk", &["-J", "-d", "-o", "NAME,TYPE,TRAN,MODEL,SIZE,ROTA"]) else { return vec![] };
    let Ok(v) = serde_json::from_str::<Value>(&o.stdout) else { return vec![] };
    let as_str = |x: &Value| x.as_str().map(|s| s.trim().to_string()).unwrap_or_default();
    v["blockdevices"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter(|d| d["type"] == "disk")
        .filter(|d| {
            let n = d["name"].as_str().unwrap_or("");
            !(n.starts_with("zram") || n.starts_with("loop") || n.starts_with("ram"))
        })
        .map(|d| Disk {
            name: as_str(&d["name"]),
            model: as_str(&d["model"]),
            size: as_str(&d["size"]),
            rota: match &d["rota"] {
                Value::Bool(b) => *b,
                Value::String(s) => s == "1",
                Value::Number(n) => n.as_u64() == Some(1),
                _ => false,
            },
            tran: as_str(&d["tran"]),
        })
        .collect()
}

fn smart(ctx: &Ctx, s: &mut Section, disks: &[Disk]) {
    if disks.is_empty() {
        return;
    }
    if !ctx.have("smartctl") {
        s.missing_tool("Drive health (SMART/NVMe)", "smartctl", "smartmontools");
        return;
    }
    if !ctx.root {
        s.needs_root("Drive health (SMART/NVMe)");
        return;
    }
    for d in disks {
        let dev = format!("/dev/{}", d.name);
        let label = format!("{} {} {}", d.name, d.model, d.size);
        let Some(o) = ctx.run_t("smartctl", &["-H", "-A", "-i", "-j", &dev], 30) else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&o.stdout) else {
            s.info(format!("{label}: SMART output unreadable"));
            continue;
        };
        if v.get("smart_status").is_none() {
            let msg = v["smartctl"]["messages"][0]["string"].as_str().unwrap_or("no SMART data");
            s.info(format!("{label}: SMART unavailable ({msg})"))
                .detail(if d.tran == "usb" { "USB bridges often hide SMART; try `sudo smartctl -d sat -a` manually" } else { "" });
            continue;
        }
        let passed = v["smart_status"]["passed"].as_bool().unwrap_or(true);
        let temp = v["temperature"]["current"].as_u64();
        let hours = v["power_on_time"]["hours"].as_u64();
        let mut probs: Vec<String> = Vec::new();
        let mut fail = !passed;
        let mut summary: Vec<String> = Vec::new();
        if let Some(n) = v.get("nvme_smart_health_information_log") {
            let g = |k: &str| n[k].as_u64().unwrap_or(0);
            let (cw, spare, thr, used, media, errlog) =
                (g("critical_warning"), g("available_spare"), g("available_spare_threshold"), g("percentage_used"), g("media_errors"), g("num_err_log_entries"));
            summary.push(format!("{used}% endurance used"));
            if cw != 0 {
                fail = true;
                probs.push(format!("critical_warning = 0x{cw:x}"));
            }
            if spare < thr {
                fail = true;
                probs.push(format!("available spare {spare}% below threshold {thr}%"));
            }
            if used >= 100 {
                fail = true;
                probs.push(format!("rated endurance exhausted ({used}%)"));
            } else if used >= ctx.cfg.thresholds.nvme_wear_warn_pct {
                probs.push(format!("{used}% of rated endurance used — plan replacement"));
            }
            if media > 0 {
                probs.push(format!("{media} media/data-integrity errors"));
            }
            if errlog > 0 {
                summary.push(format!("{errlog} error-log entries (often harmless driver/command noise)"));
            }
            summary.push(format!("{} unsafe shutdowns", g("unsafe_shutdowns")));
        } else if let Some(t) = v["ata_smart_attributes"]["table"].as_array() {
            for a in t {
                let id = a["id"].as_u64().unwrap_or(0);
                let raw = a["raw"]["value"].as_u64().unwrap_or(0);
                let name = a["name"].as_str().unwrap_or("?");
                if [5, 187, 188, 197, 198].contains(&id) && raw > 0 {
                    probs.push(format!("{name} (id {id}) = {raw}"));
                }
            }
        }
        if let Some(t) = temp {
            summary.push(format!("{t}°C"));
        }
        if let Some(h) = hours {
            summary.push(format!("{h} power-on hours"));
        }
        let title = format!("{label}: {}", summary.join(", "));
        let f = if fail {
            s.fail(format!("{title} — FAILING"))
        } else if !probs.is_empty() {
            s.warn(title)
        } else {
            s.ok(format!("{title} — healthy"))
        };
        f.id(format!("smart:{}", d.name));
        f.details(probs);
        if fail {
            f.fix("back up this drive now; full report: sudo smartctl -x ".to_string() + &dev);
        }
    }
}

fn trim(ctx: &Ctx, s: &mut Section, disks: &[Disk], ms: &[Mount]) {
    if !disks.iter().any(|d| !d.rota) {
        return;
    }
    if ctx.unit_enabled("fstrim.timer") {
        s.ok("SSD TRIM: fstrim.timer enabled");
    } else if ms.iter().any(|m| m.opts.iter().any(|o| o.starts_with("discard"))) {
        s.ok("SSD TRIM: continuous discard enabled via mount options (fstrim.timer optional)");
    } else {
        s.warn("SSD TRIM: neither fstrim.timer nor discard mount option is active")
            .action(Action::enable_unit("Enable weekly TRIM (fstrim.timer)", "fstrim.timer"));
    }
}

fn esp(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("lsblk", &["-J", "-p", "-o", "NAME,PARTTYPE,FSTYPE,SIZE,MOUNTPOINTS,PARTLABEL"]) else { return };
    let Ok(v) = serde_json::from_str::<Value>(&o.stdout) else { return };
    let mut esps = Vec::new();
    fn collect(v: &Value, out: &mut Vec<Value>) {
        if let Some(a) = v.as_array() {
            for d in a {
                if d["parttype"].as_str().is_some_and(|p| p.eq_ignore_ascii_case(ESP_GUID)) {
                    out.push(d.clone());
                }
                collect(&d["children"], out);
            }
        }
    }
    collect(&v["blockdevices"], &mut esps);
    if esps.is_empty() {
        return;
    }
    for e in &esps {
        let name = e["name"].as_str().unwrap_or("?");
        let mps: Vec<String> = e["mountpoints"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let size = e["size"].as_str().unwrap_or("?");
        match mps.first() {
            Some(mp) => {
                if let Some((_, _, avail)) = statvfs(Path::new(mp)) {
                    let msg = format!("EFI partition {name} at {mp}: {} free of {size}", human(avail));
                    if avail < ctx.cfg.thresholds.esp_min_free_mib * 1024 * 1024 {
                        s.warn(msg)
                            .detail("UKIs with NVIDIA modules can exceed 100 MiB; a rebuild can fail on a full ESP")
                            .fix(format!("see what's using it: sudo du -ah {mp} | sort -h | tail -15"));
                    } else {
                        s.ok(msg);
                    }
                    let seed = Path::new(mp).join("loader/random-seed");
                    if let Ok(md) = std::fs::metadata(&seed) {
                        use std::os::unix::fs::PermissionsExt;
                        if md.permissions().mode() & 0o077 != 0 {
                            s.info(format!("{mp} is mounted world-readable (bootctl warns: random-seed exposed)"))
                                .id("esp-perms")
                                .detail("FAT has no real permissions; they come from the mount options")
                                .fix(format!("add fmask=0077,dmask=0077 to the {mp} line in /etc/fstab, then: sudo systemctl daemon-reload && sudo umount {mp} && sudo mount {mp}"));
                        }
                    }
                }
            }
            None => {
                s.info(format!("EFI partition {name} ({size}) is not mounted"))
                    .detail(if esps.len() > 1 { "multiple ESPs found (e.g. Windows / OpenCore disks)" } else { "" });
            }
        }
    }
}

fn kernel_storage_log(ctx: &Ctx, s: &mut Section) {
    let Some(log) = ctx.kernel_log() else {
        s.skip("Kernel storage errors: kernel log not readable (run with sudo or join the 'wheel'/'systemd-journal' group)");
        return;
    };
    let pats: &[&dyn Fn(&str) -> bool] = &[
        &|l| l.contains("i/o error"),
        &|l| l.contains("ext4-fs error") || l.contains("ext4-fs warning"),
        &|l| l.contains("btrfs error") || l.contains("btrfs critical") || l.contains("csum failed"),
        &|l| l.contains("fat-fs") && !l.contains("utf8"),
        &|l| l.contains("blk_update_request") || l.contains("critical medium error") || l.contains("medium error"),
        &|l| l.starts_with("nvme") && (l.contains("timeout") || l.contains("resetting") || l.contains("abort") || l.contains("controller is down")),
        &|l| l.starts_with("ata") && (l.contains("failed command") || l.contains("exception emask") || l.contains("hard resetting")),
        &|l| l.contains("xfs") && l.contains("corruption"),
    ];
    let mut seen = HashSet::new();
    let mut hits = Vec::new();
    for l in log.lines() {
        let low = l.to_lowercase();
        if pats.iter().any(|p| p(&low)) && seen.insert(l.to_string()) {
            hits.push(l.to_string());
        }
    }
    if hits.is_empty() {
        s.ok("No storage errors in the kernel log this boot");
    } else {
        let fat_only = hits.iter().all(|h| h.to_lowercase().contains("fat-fs"));
        let f = if fat_only {
            s.info(format!("{} FAT/ESP messages in kernel log this boot", hits.len()))
        } else {
            s.warn(format!("{} storage-related kernel messages this boot", hits.len()))
        };
        f.details(cap(hits, 10, ctx.verbose)).fix("journalctl -k -b -p warning");
        if fat_only {
            f.detail("\"Volume was not properly unmounted\" usually means Windows Fast Startup or a hard power-off");
        }
    }
}
