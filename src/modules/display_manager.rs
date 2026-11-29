// SPDX-License-Identifier: GPL-3.0-or-later
//! Display managers / greeters: greetd (+cosmic-greeter, tuigreet…), SDDM, GDM, LightDM.

use super::etc_config::{pam_has, pam_problems};
use crate::action::{Action, Risk, Validator};
use crate::ctx::{read, Ctx};
use crate::report::Section;
use std::path::{Path, PathBuf};

pub fn scan(ctx: &Ctx, s: &mut Section) {
    let dm = ctx.sys.display_manager.clone().unwrap_or_default();
    let enabled = ctx.unit_enabled("display-manager.service") || ctx.unit_enabled(&format!("{dm}.service"));
    s.info(format!("Display manager: {dm}{}", ctx.sys.greeter.as_ref().map(|g| format!(" ({g})")).unwrap_or_default())).id("dm");
    if !enabled {
        s.warn(format!("{dm}.service is linked as display-manager but not enabled")).id("dm-enabled");
    }
    for svc in pam_services(&dm) {
        check_pam_service(ctx, s, &svc);
    }
    leftovers(ctx, s, &dm);
}

/// PAM service names the active display manager authenticates with.
fn pam_services(dm: &str) -> Vec<String> {
    match dm {
        "greetd" | "cosmic-greeter" => {
            // only the config the active unit really uses (other tomls in /etc/greetd are inert)
            let t = read(crate::detect::greetd_config(dm)).unwrap_or_default();
            let svc = t
                .lines()
                .find_map(|l| {
                    let l = l.trim();
                    l.strip_prefix("service").filter(|r| r.trim_start().starts_with('=')).map(|r| r.trim_start_matches([' ', '=']).trim().trim_matches('"').to_string())
                })
                .unwrap_or_else(|| "greetd".into());
            vec![svc]
        }
        "sddm" => vec!["sddm".into()],
        "gdm" => vec!["gdm-password".into()],
        "lightdm" => vec!["lightdm".into()],
        "lxdm" => vec!["lxdm".into()],
        "ly" => vec!["ly".into()],
        _ => vec![],
    }
}

fn check_pam_service(ctx: &Ctx, s: &mut Section, svc: &str) {
    let path = PathBuf::from("/etc/pam.d").join(svc);
    if !path.exists() {
        s.fail(format!("Greeter uses PAM service '{svc}' but /etc/pam.d/{svc} does not exist"))
            .id(format!("pam-missing:{svc}"))
            .detail("PAM falls back to /etc/pam.d/other, which usually denies logins");
        return;
    }
    let probs = pam_problems(&path);
    if probs.iter().any(|p| p.0) {
        s.fail(format!("/etc/pam.d/{svc} references missing PAM modules — logins can fail")).id(format!("pam-broken:{svc}")).details(probs.into_iter().map(|p| p.1));
    }
    // GNOME Keyring auto-unlock
    let gk = Path::new("/usr/lib/security/pam_gnome_keyring.so").exists();
    if !gk {
        return;
    }
    let (auth, sess) = (pam_has(&path, "auth", "pam_gnome_keyring.so"), pam_has(&path, "session", "pam_gnome_keyring.so"));
    if auth && sess {
        s.ok(format!("GNOME Keyring unlocks at login (pam.d/{svc} has auth + session hooks)")).id(format!("keyring-pam:{svc}"));
        return;
    }
    let f = s.warn(format!("Login keyring will NOT auto-unlock: /etc/pam.d/{svc} lacks pam_gnome_keyring"));
    f.id(format!("keyring-pam:{svc}"))
        .detail(format!("missing: {}{}", if auth { "" } else { "auth " }, if sess { "" } else { "session" }))
        .detail("symptom: apps ask \"the login keyring did not get unlocked when you logged in\"");
    let Some(cur) = read(&path) else { return };
    let new = add_keyring_lines(&cur, auth, sess);
    f.action(
        Action::new(format!("Add pam_gnome_keyring to /etc/pam.d/{svc}"), Risk::High)
            .write(&path, new, Some(Validator::Pam))
            .note("Lines are `optional`, so a problem cannot block logins. Takes effect at next login. Test by logging out/in before rebooting."),
    );
    let _ = ctx;
}

fn leftovers(ctx: &Ctx, s: &mut Section, dm: &str) {
    if !ctx.pacman() {
        return;
    }
    for other in ["sddm", "gdm", "lightdm", "lxdm", "ly"] {
        if other == dm || !ctx.installed(other) || ctx.unit_enabled(&format!("{other}.service")) {
            continue;
        }
        s.info(format!("{other} is installed but not used (current display manager: {dm})")).id(format!("leftover:{other}")).action(
            Action::new(format!("Uninstall {other}"), Risk::Medium)
                .interactive(vec!["pacman".into(), "-Rns".into(), other.into()], Some(vec!["pacman".into(), "-S".into(), other.into()]))
                .note("Runs in your terminal so you can review what pacman removes."),
        );
    }
}

/// Insert pam_gnome_keyring after the last auth / session lines.
pub fn add_keyring_lines(cur: &str, has_auth: bool, has_sess: bool) -> String {
    let mut lines: Vec<String> = cur.lines().map(String::from).collect();
    let last = |lines: &Vec<String>, ty: &str| lines.iter().rposition(|l| l.trim_start().trim_start_matches('-').starts_with(ty));
    if !has_auth {
        let line = "auth       optional     pam_gnome_keyring.so".to_string();
        match last(&lines, "auth") {
            Some(i) => lines.insert(i + 1, line),
            None => lines.push(line),
        }
    }
    if !has_sess {
        let line = "session    optional     pam_gnome_keyring.so auto_start".to_string();
        match last(&lines, "session") {
            Some(i) => lines.insert(i + 1, line),
            None => lines.push(line),
        }
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    const ARCH_LOGIN: &str = "#%PAM-1.0\n\nauth       requisite    pam_nologin.so\nauth       include      system-local-login\naccount    include      system-local-login\nsession    include      system-local-login\npassword   include      system-local-login\n";

    #[test]
    fn inserts_after_last_auth_and_session() {
        let out = add_keyring_lines(ARCH_LOGIN, false, false);
        let l: Vec<&str> = out.lines().collect();
        assert_eq!(l[4], "auth       optional     pam_gnome_keyring.so");
        assert_eq!(l[7], "session    optional     pam_gnome_keyring.so auto_start");
        assert_eq!(l.len(), ARCH_LOGIN.lines().count() + 2);
    }

    #[test]
    fn idempotent_when_present() {
        assert_eq!(add_keyring_lines(ARCH_LOGIN, true, true), ARCH_LOGIN);
    }
}
