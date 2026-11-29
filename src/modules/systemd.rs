// SPDX-License-Identifier: GPL-3.0-or-later
//! systemd-based system health: units, journal, time, kernel state, locale.

use crate::action::{Action, Risk};
use crate::ctx::{cap, kv_file, read, Ctx};
use crate::report::Section;
use serde_json::Value;
use std::collections::BTreeMap;

pub fn scan(ctx: &Ctx, s: &mut Section) {
    state(ctx, s);
    failed_units(ctx, s, false);
    failed_units(ctx, s, true);
    journal(ctx, s);
    coredumps(ctx, s);
    timesync(ctx, s);
    taint(s);
    kernel_events(ctx, s);
    locale(ctx, s);
    boot_time(ctx, s);
}

fn sv(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn state(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("systemctl", &["is-system-running"]) else { return };
    let st = o.stdout.trim().to_string();
    match st.as_str() {
        "running" => {
            s.ok("systemd state: running").id("state");
        }
        "degraded" => {
            s.warn("systemd state: degraded (at least one unit failed — see below)").id("state");
        }
        other => {
            s.info(format!("systemd state: {other}")).id("state");
        }
    }
}

fn failed_units(ctx: &Ctx, s: &mut Section, user: bool) {
    let args = ["list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"];
    let o = if user { ctx.systemctl_user(&args) } else { ctx.run("systemctl", &args) };
    let Some(o) = o else { return };
    if user && !o.ok() {
        s.skip(format!("User units of {}: could not connect to the user manager", ctx.user)).id("user-units");
        return;
    }
    let units: Vec<String> = o
        .lines()
        .filter_map(|l| l.trim_start_matches(['●', '*', ' ']).split_whitespace().next().map(String::from))
        .collect();
    let scope = if user { format!("user units ({})", ctx.user) } else { "system units".into() };
    if units.is_empty() {
        s.ok(format!("No failed {scope}")).id(if user { "failed-user" } else { "failed" });
        return;
    }
    let f = s.fail(format!("{} failed {scope}", units.len()));
    f.id(if user { "failed-user" } else { "failed" });
    let base: Vec<String> = if user { ctx.as_user(sv(&["systemctl", "--user"])) } else { sv(&["systemctl"]) };
    for u in &units {
        let (uf, idf) = (format!("_SYSTEMD_USER_UNIT={u}"), format!("_UID={}", ctx.uid));
        let jargs: Vec<&str> = if user { vec![uf.as_str(), idf.as_str(), "-b", "-n", "8", "-o", "cat", "--no-pager"] } else { vec!["-u", u, "-b", "-n", "8", "-o", "cat", "--no-pager"] };
        let log = ctx.run("journalctl", &jargs).map(|o| o.stdout).unwrap_or_default();
        f.detail(u.to_string());
        let with = |extra: &[&str]| {
            let mut v = base.clone();
            v.extend(extra.iter().map(|x| x.to_string()));
            v
        };
        let note = format!("Last log lines for {u}:\n{}", if log.trim().is_empty() { "(none readable)".into() } else { log });
        // Transient units (systemd-run, `--machine=user@` bridges, scopes) have no unit file:
        // restarting/disabling is meaningless, only the failed marker needs clearing.
        let show = if user { None } else { ctx.run("systemctl", &["show", "-p", "Transient", "--value", u]) };
        let transient = show.is_some_and(|o| o.stdout.trim() == "yes") || u.starts_with("run-");
        if transient {
            f.detail(format!("  {u} is a temporary unit (e.g. from systemd-run or an interrupted command) — clearing the marker is all that's needed"));
            f.action(Action::new(format!("Clear failed state of {u}"), Risk::Low).cmd_owned(with(&["reset-failed", u]), None).note(note.clone()));
            continue;
        }
        f.action(Action::new(format!("Restart {u}"), Risk::Low).cmd_owned(with(&["restart", u]), None).note(note.clone()));
        f.action(Action::new(format!("Clear failed state of {u}"), Risk::Low).cmd_owned(with(&["reset-failed", u]), None).note(note.clone()));
        if !u.ends_with(".mount") && !u.ends_with(".device") {
            f.action(
                Action::new(format!("Disable {u} (stop it starting)"), Risk::Medium)
                    .cmd_owned(with(&["disable", "--now", u]), Some(with(&["enable", u])))
                    .cmd_owned(with(&["reset-failed", u]), None)
                    .note(note),
            );
        }
    }
}

fn journal(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run_t("journalctl", &["-b", "-p", "3", "-o", "json", "--no-pager", "-q"], 60) else { return };
    if o.stdout.trim().is_empty() && o.denied() {
        s.needs_root("Journal errors").id("journal");
        return;
    }
    let mut crit: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut err: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for l in o.stdout.lines() {
        let Ok(v) = serde_json::from_str::<Value>(l) else { continue };
        let pri: u8 = v["PRIORITY"].as_str().and_then(|p| p.parse().ok()).unwrap_or(3);
        let id = v["SYSLOG_IDENTIFIER"].as_str().or(v["_COMM"].as_str()).unwrap_or("?").to_string();
        let msg = match v["MESSAGE"].as_str() {
            Some(m) if !m.trim().is_empty() => m.chars().take(140).collect::<String>(),
            Some(_) => "(empty message)".into(),
            None => "(binary message)".into(),
        };
        // pam_unix logs this at "crit" when a sudo password prompt is cancelled (Ctrl+C / empty)
        let benign = msg.contains("auth could not identify password");
        let e = if pri <= 2 && !benign { crit.entry(id).or_default() } else { err.entry(id).or_default() };
        e.0 += 1;
        e.1 = msg;
    }
    let fmt = |m: BTreeMap<String, (usize, String)>| {
        let mut v: Vec<(String, (usize, String))> = m.into_iter().collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1 .0));
        v.into_iter().map(|(id, (n, msg))| format!("{n:>4}× {id}: {msg}")).collect::<Vec<_>>()
    };
    if !crit.is_empty() {
        s.warn(format!("{} critical journal messages this boot", crit.values().map(|x| x.0).sum::<usize>()))
            .id("journal-crit")
            .details(cap(fmt(crit), 10, ctx.verbose))
            .fix("journalctl -b -p 2");
    }
    if err.is_empty() {
        s.ok("No error-level journal messages this boot").id("journal");
    } else {
        s.info(format!("{} error-level journal messages this boot (many are harmless — review the top sources)", err.values().map(|x| x.0).sum::<usize>()))
            .id("journal")
            .details(cap(fmt(err), 10, ctx.verbose))
            .fix("journalctl -b -p 3");
    }
}

fn coredumps(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("coredumpctl", &["list", "--since=-7d", "--json=short", "--no-pager", "-q"]) else { return };
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&o.stdout) {
        for it in items {
            let exe = it["exe"].as_str().unwrap_or("?").to_string();
            *by.entry(exe).or_default() += 1;
        }
    }
    if !by.is_empty() {
        let mut v: Vec<(String, usize)> = by.into_iter().collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        s.info(format!("{} crashes (core dumps) in the last 7 days", v.iter().map(|x| x.1).sum::<usize>()))
            .id("coredumps")
            .details(cap(v.into_iter().map(|(e, n)| format!("{n:>3}× {e}")).collect(), 10, ctx.verbose))
            .fix("inspect: coredumpctl info <PID>");
    }
}

fn timesync(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("timedatectl", &["show"]) else { return };
    let kv = kv_file(&o.stdout);
    let synced = kv.get("NTPSynchronized").map(|v| v == "yes").unwrap_or(false);
    let ntp = kv.get("NTP").map(|v| v == "yes").unwrap_or(false);
    if synced {
        s.ok("Clock is NTP-synchronized").id("time");
    } else {
        let other = ["chronyd.service", "ntpd.service", "openntpd.service"].iter().any(|u| ctx.unit_active(u));
        let f = s.warn("Clock is not NTP-synchronized");
        f.id("time");
        if !ntp && !other {
            f.detail("wrong time breaks TLS, package signatures and 2FA codes")
                .action(Action::enable_unit("Enable systemd-timesyncd", "systemd-timesyncd.service"));
        } else {
            f.detail("a time service is enabled but not synced yet (offline, or firewall blocks UDP 123)");
        }
    }
}

fn taint(s: &mut Section) {
    let v: u64 = read("/proc/sys/kernel/tainted").and_then(|t| t.trim().parse().ok()).unwrap_or(0);
    if v == 0 {
        s.ok("Kernel not tainted").id("taint");
        return;
    }
    let bits: &[(u32, &str, bool)] = &[
        (0, "P: proprietary module loaded (e.g. NVIDIA)", false),
        (1, "F: module force-loaded", true),
        (4, "M: machine check exception (hardware error!)", true),
        (5, "B: bad page referenced (memory problem)", true),
        (7, "D: kernel oops/BUG occurred", true),
        (9, "W: kernel warning issued", true),
        (10, "C: staging driver loaded", false),
        (12, "O: out-of-tree module loaded", false),
        (13, "E: unsigned module loaded", false),
        (14, "L: soft lockup occurred", true),
    ];
    let mut serious = false;
    let mut lines = Vec::new();
    for (b, d, bad) in bits {
        if v & (1 << b) != 0 {
            serious |= bad;
            lines.push(d.to_string());
        }
    }
    let f = if serious { s.warn(format!("Kernel tainted ({v}) — something went wrong this boot")) } else { s.info(format!("Kernel tainted ({v}) by expected third-party modules")) };
    f.id("taint").details(lines);
    if serious {
        f.fix("journalctl -k -b | grep -iE -A5 'cut here|BUG|WARNING|Oops|lockup|mce'");
    }
}

fn kernel_events(ctx: &Ctx, s: &mut Section) {
    let Some(log) = ctx.kernel_log() else { return };
    let oom: Vec<String> = log.lines().filter(|l| l.contains("Out of memory: Killed process")).map(String::from).collect();
    if !oom.is_empty() {
        s.warn(format!("{} processes killed by the OOM killer this boot", oom.len()))
            .id("oom")
            .details(cap(oom, 6, ctx.verbose))
            .fix("check RAM use; consider zram (zram-generator) or more swap");
    }
    let mut seg: BTreeMap<String, usize> = BTreeMap::new();
    for l in log.lines().filter(|l| l.contains(" segfault at ")) {
        let name = l.split('[').next().unwrap_or("?").trim().to_string();
        *seg.entry(name).or_default() += 1;
    }
    if !seg.is_empty() {
        s.info(format!("{} segfaults logged by the kernel this boot", seg.values().sum::<usize>()))
            .id("segfaults")
            .details(seg.into_iter().map(|(k, n)| format!("{n:>3}× {k}")).collect::<Vec<_>>());
    }
}

fn locale(ctx: &Ctx, s: &mut Section) {
    let Some(conf) = read("/etc/locale.conf") else {
        s.info("/etc/locale.conf missing (system uses the C locale)").id("locale").fix("localectl set-locale LANG=en_US.UTF-8");
        return;
    };
    let kv = kv_file(&conf);
    let avail: Vec<String> = ctx.run("locale", &["-a"]).map(|o| o.lines().map(norm).collect()).unwrap_or_default();
    let mut missing: Vec<String> = kv
        .iter()
        .filter(|(k, _)| k.starts_with("LANG") || k.starts_with("LC_"))
        .map(|(_, v)| v.clone())
        .filter(|v| v != "C" && v != "POSIX" && !v.starts_with("C.") && !avail.contains(&norm(v)))
        .collect();
    missing.sort();
    missing.dedup();
    if missing.is_empty() {
        s.ok(format!("Locale {} is generated", kv.get("LANG").cloned().unwrap_or_default())).id("locale");
        return;
    }
    let f = s.warn(format!("Locales set but not generated: {}", missing.join(", ")));
    f.id("locale").detail("apps fall back to C/ASCII; some (Steam, Python, Java) misbehave");
    if let Some(localegen) = read("/etc/locale.gen") {
        let mut out = String::new();
        let mut changed = false;
        for l in localegen.lines() {
            let t = l.trim_start_matches('#').trim();
            let name = t.split_whitespace().next().unwrap_or("");
            if l.starts_with('#') && !name.is_empty() && missing.iter().any(|m| norm(m) == norm(name)) {
                out.push_str(t);
                changed = true;
            } else {
                out.push_str(l);
            }
            out.push('\n');
        }
        if changed {
            f.action(Action::new("Enable them in /etc/locale.gen and run locale-gen", Risk::Low).write("/etc/locale.gen", out, None).cmd(&["locale-gen"], None));
        }
    }
}

fn norm(l: &str) -> String {
    l.trim().to_lowercase().replace("utf-8", "utf8").replace('-', "")
}

fn boot_time(ctx: &Ctx, s: &mut Section) {
    let Some(o) = ctx.run("systemd-analyze", &["--no-pager"]) else { return };
    let first = o.stdout.lines().next().unwrap_or("").trim().to_string();
    if first.is_empty() {
        return;
    }
    let blame: Vec<String> = ctx
        .run("systemd-analyze", &["blame", "--no-pager"])
        .map(|o| o.lines().take(5).map(|l| l.trim().to_string()).collect())
        .unwrap_or_default();
    s.info(first.replace("Startup finished in ", "Boot time: ")).id("boot-time").details(blame);
}
