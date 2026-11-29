// SPDX-License-Identifier: GPL-3.0-or-later
//! Security basics (distro-independent).

use crate::action::{Action, Risk, Validator};
use crate::ctx::{cap, read, walk, Ctx};
use crate::report::Section;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub fn scan(ctx: &Ctx, s: &mut Section) {
    let fw = firewall(ctx, s);
    listening(ctx, s, fw);
    ssh(ctx, s);
    sudoers(ctx, s);
    accounts(ctx, s);
    suid(ctx, s);
    world_writable(ctx, s);
    home_perms(ctx, s);
}

fn firewall(ctx: &Ctx, s: &mut Section) -> bool {
    let active: Vec<&str> = ["nftables.service", "firewalld.service", "ufw.service", "iptables.service"].into_iter().filter(|u| ctx.unit_active(u)).collect();
    if active.is_empty() {
        s.warn("No firewall service is active")
            .id("firewall")
            .detail("fine behind a home router for a pure desktop; risky on public Wi-Fi or with services listening")
            .detail("not automated: a default ruleset could cut off things you host (game servers, SSH). Pick one and allow your ports:")
            .fix(if ctx.pacman() {
                "simple option: sudo pacman -S ufw && sudo ufw default deny incoming && sudo ufw allow <port> && sudo ufw enable"
            } else {
                "simple option: install ufw, then: sudo ufw default deny incoming && sudo ufw allow <port> && sudo ufw enable"
            });
        return false;
    }
    let mut f_ok = format!("Firewall active: {}", active.join(", "));
    if active.contains(&"nftables.service") && ctx.root
        && let Some(o) = ctx.run("nft", &["list", "ruleset"]) {
            let drop_input = o.stdout.lines().any(|l| l.contains("hook input") && l.contains("policy drop"));
            if !drop_input {
                s.warn("nftables is active but no input chain with `policy drop` was found").id("firewall").fix("sudo nft list ruleset");
                return true;
            }
            f_ok.push_str(" (input policy drop)");
        }
    s.ok(f_ok).id("firewall");
    true
}

fn listening(ctx: &Ctx, s: &mut Section, fw: bool) {
    let args: &[&str] = if ctx.root { &["-tulnpH"] } else { &["-tulnH"] };
    let Some(o) = ctx.run("ss", args) else { return };
    let mut exposed = BTreeSet::new();
    for l in o.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let local = f[4];
        let addr = local.rsplit_once(':').map(|x| x.0).unwrap_or(local);
        if addr.starts_with("127.") || addr.contains("[::1]") || addr == "::1" || addr.contains("%lo") {
            continue;
        }
        let port = local.rsplit(':').next().unwrap_or("?");
        let proc_ = f.iter().find(|x| x.starts_with("users:")).and_then(|u| u.split('"').nth(1)).unwrap_or("");
        exposed.insert(format!("{}/{port}{}", f[0], if proc_.is_empty() { String::new() } else { format!(" ({proc_})") }));
    }
    if exposed.is_empty() {
        s.ok("No services listening on non-loopback addresses").id("listening");
    } else {
        let f = if fw { s.info(format!("{} ports reachable from the network (if the firewall allows)", exposed.len())) } else { s.warn(format!("{} ports reachable from the network and no firewall", exposed.len())) };
        f.id("listening").details(cap(exposed.into_iter().collect(), 15, ctx.verbose));
        if !ctx.root {
            f.detail("run as root to see process names");
        }
    }
}

fn ssh(ctx: &Ctx, s: &mut Section) {
    if !Path::new("/usr/bin/sshd").exists() && !Path::new("/usr/sbin/sshd").exists() {
        return;
    }
    let running = ctx.unit_active("sshd.service") || ctx.unit_active("sshd.socket") || ctx.unit_active("ssh.service");
    if !running {
        s.ok("SSH server installed but not running").id("sshd");
        return;
    }
    if !ctx.root {
        s.needs_root("SSH server configuration").id("sshd");
        return;
    }
    let Some(o) = ctx.run("sshd", &["-T"]) else { return };
    if !o.ok() {
        s.fail("sshd configuration is invalid (sshd -T failed)").id("sshd").detail(o.stderr.lines().next().unwrap_or("").to_string());
        return;
    }
    let get = |k: &str| {
        o.stdout
            .lines()
            .find_map(|l| {
                let mut it = l.split_whitespace();
                (it.next()?.eq_ignore_ascii_case(k)).then(|| it.collect::<Vec<_>>().join(" "))
            })
            .unwrap_or_default()
    };
    let root_login = get("permitrootlogin");
    let pw = get("passwordauthentication");
    let includes_dropins = read("/etc/ssh/sshd_config").map(|t| t.lines().any(|l| l.trim_start().starts_with("Include") && l.contains("sshd_config.d"))).unwrap_or(false);
    if root_login == "yes" {
        let f = s.fail("SSH allows root login with a password");
        f.id("ssh-root");
        if includes_dropins {
            f.action(
                Action::new("Disallow root login (drop-in config + reload sshd)", Risk::Medium)
                    .write(format!("/etc/ssh/sshd_config.d/10-{}.conf", crate::app::APP), "PermitRootLogin no\n".into(), Some(Validator::Sshd))
                    .cmd(&["systemctl", "reload", "sshd.service"], None),
            );
        } else {
            f.fix("set `PermitRootLogin no` in /etc/ssh/sshd_config");
        }
    } else if root_login.is_empty() {
        s.info("SSH root login: sshd -T did not report PermitRootLogin").id("ssh-root").fix("check: sudo sshd -T | grep -i permitrootlogin");
    } else {
        s.ok(format!("SSH root login: {root_login}")).id("ssh-root");
    }
    if pw == "yes" {
        s.info("SSH password authentication is enabled")
            .id("ssh-password")
            .detail("keys are much safer if port 22 is reachable from the internet")
            .detail("not automated: disabling it without a working key would lock you out");
    }
}

fn sudoers(ctx: &Ctx, s: &mut Section) {
    if !ctx.root {
        s.needs_root("sudoers validation").id("sudoers");
        return;
    }
    if let Some(o) = ctx.run("visudo", &["-c"]) {
        if o.ok() {
            s.ok("sudoers files parse correctly (visudo -c)").id("sudoers");
        } else {
            s.fail("sudoers has errors — sudo may stop working").id("sudoers").details(o.stdout.lines().chain(o.stderr.lines()).map(String::from)).fix("sudo visudo -c");
        }
    }
    let mut files = vec![Path::new("/etc/sudoers").to_path_buf()];
    if let Ok(rd) = fs::read_dir("/etc/sudoers.d") {
        files.extend(rd.flatten().map(|e| e.path()));
    }
    let mut nopw = Vec::new();
    for f in files {
        for l in read(&f).unwrap_or_default().lines() {
            let t = l.trim();
            if !t.starts_with('#') && t.contains("NOPASSWD") {
                nopw.push(format!("{}: {t}", f.display()));
            }
        }
    }
    if !nopw.is_empty() {
        s.info("Passwordless sudo rules present").id("nopasswd").details(nopw).detail("any process running as that user can become root silently");
    }
}

fn accounts(ctx: &Ctx, s: &mut Section) {
    let passwd = read("/etc/passwd").unwrap_or_default();
    let uid0: Vec<&str> = passwd.lines().filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 2 && f[2] == "0" && f[0] != "root").then_some(f[0])
    }).collect();
    if !uid0.is_empty() {
        s.fail(format!("Accounts other than root with UID 0: {}", uid0.join(", "))).id("uid0").fix("investigate immediately — this is a classic backdoor");
    }
    if !ctx.root {
        return;
    }
    let shadow = read("/etc/shadow").unwrap_or_default();
    let shells: Vec<(String, String)> = passwd.lines().filter_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 7).then(|| (f[0].to_string(), f[6].to_string()))
    }).collect();
    for l in shadow.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 2 || !f[1].is_empty() {
            continue;
        }
        let user = f[0];
        let login = shells.iter().any(|(u, sh)| u == user && !sh.ends_with("nologin") && !sh.ends_with("false"));
        if login {
            s.fail(format!("Account '{user}' has an EMPTY password and a login shell"))
                .id(format!("emptypw:{user}"))
                .action(Action::new(format!("Lock the password of '{user}'"), Risk::High).cmd(&["passwd", "-l", user], Some(&["passwd", "-u", user])));
        }
    }
}

fn suid(ctx: &Ctx, s: &mut Section) {
    if !ctx.pacman() || !ctx.root {
        return;
    }
    let mut unowned = Vec::new();
    for root in ["/usr/bin", "/usr/lib", "/usr/local", "/opt"] {
        walk(Path::new(root), 10, &mut |p, md| {
            if md.is_file() && md.mode() & 0o6000 != 0 && !ctx.pkg_owns(p) {
                unowned.push((p.to_path_buf(), md.mode() & 0o7777));
            }
            true
        });
    }
    if unowned.is_empty() {
        s.ok("All setuid/setgid binaries belong to packages").id("suid");
        return;
    }
    let f = s.warn(format!("{} setuid/setgid files not owned by any package", unowned.len()));
    f.id("suid").detail("these run with elevated rights; make sure you know where they came from");
    for (p, mode) in unowned {
        f.detail(format!("{:o} {}", mode, p.display()));
        f.action(Action::new(format!("Remove setuid/setgid bit from {}", p.display()), Risk::Medium).chmod(&p, mode & !0o6000));
    }
}

fn world_writable(ctx: &Ctx, s: &mut Section) {
    let mut found = Vec::new();
    for root in ["/etc", "/usr/bin", "/usr/local", "/opt"] {
        walk(Path::new(root), 10, &mut |p, md| {
            let ww = md.mode() & 0o002 != 0;
            let sticky = md.mode() & 0o1000 != 0;
            if ww && !md.file_type().is_symlink() && !(md.is_dir() && sticky) {
                found.push((p.to_path_buf(), md.mode() & 0o7777));
            }
            true
        });
    }
    if found.is_empty() {
        s.ok("No world-writable files in /etc, /usr/bin, /usr/local, /opt").id("world-writable");
        return;
    }
    let f = s.warn(format!("{} world-writable files/dirs in system locations", found.len()));
    f.id("world-writable").detail("any local user or process could modify them");
    for (p, mode) in found.iter().take(if ctx.verbose { usize::MAX } else { 30 }) {
        f.detail(format!("{:o} {}", mode, p.display()));
        f.action(Action::new(format!("Remove world-write from {}", p.display()), Risk::Low).chmod(p, mode & !0o002));
    }
}

fn home_perms(ctx: &Ctx, s: &mut Section) {
    let Ok(md) = fs::metadata(&ctx.home) else { return };
    let m = md.mode() & 0o777;
    if m & 0o007 != 0 {
        s.info(format!("Home {} is accessible by other users (mode {m:o})", ctx.home.display()))
            .id("home-perms")
            .action(Action::new("Restrict home to its owner (chmod 700)", Risk::Low).chmod(&ctx.home, 0o700));
    } else {
        s.ok(format!("Home {} is private (mode {m:o})", ctx.home.display())).id("home-perms");
    }
}
