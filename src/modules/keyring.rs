// SPDX-License-Identifier: GPL-3.0-or-later
//! Secret storage: GNOME Keyring / KWallet (Secret Service providers).

use crate::ctx::{read, Ctx};
use crate::report::Section;
use std::fs;
use std::path::Path;

pub fn scan(ctx: &Ctx, s: &mut Section) {
    let gk = Path::new("/usr/bin/gnome-keyring-daemon").exists();
    let kw = Path::new("/usr/bin/kwalletd6").exists() || Path::new("/usr/bin/kwalletd5").exists();
    if !gk && !kw {
        s.info("No Secret Service provider installed (gnome-keyring / KWallet)")
            .id("provider")
            .detail("browsers, VS Code, git credential helpers will store secrets in plain files or ask every time");
        return;
    }
    if gk {
        let dir = ctx.home.join(".local/share/keyrings");
        if dir.join("login.keyring").exists() {
            s.ok("GNOME Keyring: login keyring exists").id("gk-login");
        } else {
            s.info("GNOME Keyring: no login keyring yet (created on first use)").id("gk-login");
        }
    }
    if gk && kw {
        let api = read(ctx.home.join(".config/kwalletrc")).map(|t| {
            let sec = t.split("[org.freedesktop.secrets]").nth(1).unwrap_or("");
            !sec.lines().take(4).any(|l| l.trim() == "apiEnabled=false")
        });
        s.info("Both GNOME Keyring and KWallet are installed")
            .id("both")
            .detail("whichever starts first owns the Secret Service; secrets saved in one are invisible to the other")
            .detail(if api.unwrap_or(true) { "KWallet's Secret Service API is not explicitly disabled" } else { "KWallet Secret Service API disabled in kwalletrc" });
    }
    let wallets = ctx.home.join(".local/share/kwalletd");
    let n = fs::read_dir(&wallets).map(|rd| rd.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "kwl")).count()).unwrap_or(0);
    if n > 0 {
        s.info(format!("{n} KWallet wallet file(s) in {}", wallets.display()))
            .id("kwallet-files")
            .detail("if you remove KDE, export anything you still need first (KWalletManager → Export) — never auto-deleted");
    }
}
