// SPDX-License-Identifier: GPL-3.0-or-later
//! Detects distro, package manager, init system, desktops/WMs and greeter so
//! that only matching modules run. Detection is intentionally broad (it knows
//! about many more systems than there are modules) so the UI can say honestly
//! "detected X — no module yet".

use crate::ctx::{kv_file, read};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct SystemInfo {
    pub distro_id: String,
    pub distro_like: Vec<String>,
    pub distro_name: String,
    pub pkg_manager: Option<&'static str>,
    pub init: &'static str,
    /// Session types installed (from wayland-sessions / xsessions DesktopNames)
    pub desktops_installed: Vec<String>,
    /// Desktops/WMs with a running process right now
    pub desktops_running: Vec<String>,
    pub display_manager: Option<String>,
    pub greeter: Option<String>,
    pub efi: bool,
}

impl SystemInfo {
    pub fn has_desktop(&self, name: &str) -> bool {
        let n = name.to_lowercase();
        self.desktops_installed.iter().chain(&self.desktops_running).any(|d| d.to_lowercase() == n)
    }
    pub fn running(&self, name: &str) -> bool {
        let n = name.to_lowercase();
        self.desktops_running.iter().any(|d| d.to_lowercase() == n)
    }
}

const PKG_MANAGERS: &[(&str, &str)] = &[
    ("pacman", "/usr/bin/pacman"),
    ("apt", "/usr/bin/apt-get"),
    ("dnf", "/usr/bin/dnf"),
    ("zypper", "/usr/bin/zypper"),
    ("xbps", "/usr/bin/xbps-install"),
    ("apk", "/sbin/apk"),
    ("emerge", "/usr/bin/emerge"),
    ("nix", "/run/current-system/sw/bin/nix-env"),
    ("eopkg", "/usr/bin/eopkg"),
];

/// process name -> desktop/WM label
const WM_PROCS: &[(&str, &str)] = &[
    ("cosmic-comp", "COSMIC"),
    ("kwin_wayland", "KDE"),
    ("kwin_x11", "KDE"),
    ("plasmashell", "KDE"),
    ("gnome-shell", "GNOME"),
    ("xfwm4", "XFCE"),
    ("xfce4-session", "XFCE"),
    ("cinnamon", "Cinnamon"),
    ("mate-session", "MATE"),
    ("budgie-wm", "Budgie"),
    ("lxqt-session", "LXQt"),
    ("Hyprland", "Hyprland"),
    (".Hyprland-wrapp", "Hyprland"), // ".Hyprland-wrapped" (e.g. Nix wrapper), cut to 15 chars by the kernel
    ("sway", "sway"),
    ("river", "river"),
    ("niri", "niri"),
    ("labwc", "labwc"),
    ("wayfire", "wayfire"),
    ("i3", "i3"),
    ("bspwm", "bspwm"),
    ("openbox", "Openbox"),
    ("awesome", "awesome"),
    ("dwm", "dwm"),
    ("qtile", "Qtile"),
    ("herbstluftwm", "herbstluftwm"),
    ("xmonad", "xmonad"),
];

pub fn detect() -> SystemInfo {
    let mut s = SystemInfo::default();
    let osr = read("/etc/os-release").or_else(|| read("/usr/lib/os-release")).unwrap_or_default();
    let kv = kv_file(&osr);
    s.distro_id = kv.get("ID").cloned().unwrap_or_else(|| "unknown".into());
    s.distro_like = kv.get("ID_LIKE").map(|v| v.split_whitespace().map(String::from).collect()).unwrap_or_default();
    s.distro_name = kv.get("PRETTY_NAME").cloned().unwrap_or_else(|| s.distro_id.clone());
    s.pkg_manager = PKG_MANAGERS.iter().find(|(_, p)| Path::new(p).exists()).map(|(n, _)| *n);
    s.init = if Path::new("/run/systemd/system").exists() {
        "systemd"
    } else if Path::new("/run/openrc").exists() {
        "openrc"
    } else if Path::new("/run/runit").exists() || Path::new("/etc/runit").exists() {
        "runit"
    } else if Path::new("/run/s6").exists() {
        "s6"
    } else {
        "unknown"
    };
    s.efi = Path::new("/sys/firmware/efi").exists();

    // Installed sessions
    for dir in ["/usr/share/wayland-sessions", "/usr/share/xsessions"] {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let Some(t) = read(e.path()) else { continue };
                let names = t
                    .lines()
                    .find_map(|l| l.strip_prefix("DesktopNames="))
                    .map(|v| v.split(';').filter(|x| !x.is_empty()).map(String::from).collect::<Vec<_>>())
                    .unwrap_or_else(|| t.lines().find_map(|l| l.strip_prefix("Name=")).map(|n| vec![n.to_string()]).unwrap_or_default());
                for n in names {
                    let n = normalize_de(&n);
                    if !s.desktops_installed.contains(&n) {
                        s.desktops_installed.push(n);
                    }
                }
            }
        }
    }
    // Running
    if let Ok(rd) = fs::read_dir("/proc") {
        for e in rd.flatten() {
            if !e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Ok(comm) = fs::read_to_string(e.path().join("comm")) else { continue };
            if let Some((_, label)) = WM_PROCS.iter().find(|(p, _)| *p == comm.trim()) {
                let l = label.to_string();
                if !s.desktops_running.contains(&l) {
                    s.desktops_running.push(l);
                }
            }
        }
    }
    // Display manager
    if let Ok(t) = fs::read_link("/etc/systemd/system/display-manager.service") {
        let unit = t.file_name().map(|f| f.to_string_lossy().trim_end_matches(".service").to_string());
        s.display_manager = unit;
    }
    if let Some(dm) = &s.display_manager {
        s.greeter = match dm.as_str() {
            "greetd" | "cosmic-greeter" => greetd_greeter(&greetd_config(dm)),
            other => Some(other.to_string()),
        };
    }
    s
}

fn normalize_de(n: &str) -> String {
    match n.to_lowercase().as_str() {
        "kde" | "plasma" | "plasma (wayland)" | "plasma (x11)" => "KDE".into(),
        "gnome" | "gnome-classic" => "GNOME".into(),
        "cosmic" => "COSMIC".into(),
        "xfce" => "XFCE".into(),
        "hyprland" => "Hyprland".into(),
        _ => n.to_string(),
    }
}

/// The greetd config file the active display-manager unit actually uses.
pub fn greetd_config(dm_unit: &str) -> std::path::PathBuf {
    let unit = format!("{dm_unit}.service");
    if let Some(o) = crate::ctx::run_cmd("systemctl", &["show", "-p", "ExecStart", "--value", &unit], 10) {
        // "{ path=/usr/bin/greetd ; argv[]=/usr/bin/greetd --config /etc/greetd/x.toml ; ... }"
        let toks: Vec<&str> = o.stdout.split_whitespace().collect();
        for (i, t) in toks.iter().enumerate() {
            if (*t == "--config" || *t == "-c") && i + 1 < toks.len() {
                return std::path::PathBuf::from(toks[i + 1].trim_end_matches(';'));
            }
            if let Some(p) = t.strip_prefix("--config=") {
                return std::path::PathBuf::from(p.trim_end_matches(';'));
            }
        }
    }
    let cosmic = Path::new("/etc/greetd/cosmic-greeter.toml");
    if dm_unit == "cosmic-greeter" && cosmic.exists() {
        return cosmic.to_path_buf();
    }
    "/etc/greetd/config.toml".into()
}

fn greetd_greeter(cfg: &Path) -> Option<String> {
    let t = read(cfg).unwrap_or_default();
    let cmd = t.lines().find_map(|l| l.trim().strip_prefix("command").map(|r| r.trim_start_matches([' ', '=']).trim_matches('"').to_string()))?;
    for g in ["cosmic-greeter", "tuigreet", "regreet", "gtkgreet", "wlgreet", "nwg-hello", "qtgreet", "agreety"] {
        if cmd.contains(g) {
            return Some(format!("greetd + {g}"));
        }
    }
    Some("greetd".into())
}
