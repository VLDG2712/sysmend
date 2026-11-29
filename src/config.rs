// SPDX-License-Identifier: GPL-3.0-or-later
//! User configuration: /etc/<app>/config.toml. Every field is optional.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
#[derive(Default)]
pub struct Config {
    pub thresholds: Thresholds,
    pub scan: ScanCfg,
    pub safety: SafetyCfg,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Thresholds {
    /// Warn when a filesystem is at least this full (%)
    pub disk_warn_pct: u64,
    /// Fail when a filesystem is at least this full (%)
    pub disk_fail_pct: u64,
    /// Warn when an EFI partition has less free space than this (MiB)
    pub esp_min_free_mib: u64,
    /// Suggest cache cleanup above this size (GiB)
    pub pkg_cache_gib: u64,
    /// NVMe endurance used (%) before warning
    pub nvme_wear_warn_pct: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ScanCfg {
    /// Skip slow checks (pacman -Qkk, update and CVE lookups)
    pub quick: bool,
    /// Module ids to never run (see the Environment section for ids)
    pub disabled_modules: Vec<String>,
    /// Finding ids to hide (press `i` on a finding in the TUI to add it here)
    pub ignore: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct SafetyCfg {
    /// Create a snapper snapshot before applying (if snapper is set up)
    pub snapshot: bool,
    /// Number of backup runs to keep in /var/lib/<app>/backups
    pub keep_backups: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds { disk_warn_pct: 85, disk_fail_pct: 95, esp_min_free_mib: 100, pkg_cache_gib: 5, nvme_wear_warn_pct: 80 }
    }
}

impl Default for SafetyCfg {
    fn default() -> Self {
        SafetyCfg { snapshot: true, keep_backups: 30 }
    }
}


impl Config {
    pub fn load() -> (Config, Option<String>) {
        let p = crate::app::config_path();
        match std::fs::read_to_string(&p) {
            Ok(t) => match toml::from_str(&t) {
                Ok(c) => (c, None),
                Err(e) => (Config::default(), Some(format!("{p}: {e} — using defaults"))),
            },
            Err(_) => (Config::default(), None),
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        let p = crate::app::config_path();
        if let Some(dir) = std::path::Path::new(&p).parent() {
            std::fs::create_dir_all(dir)?;
        }
        let body = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        let header = format!(
            "# {} configuration. Edit freely; unknown keys are ignored.\n# ignore = finding ids hidden from results, disabled_modules = module ids to skip.\n\n",
            crate::app::APP
        );
        std::fs::write(&p, header + &body)
    }

    pub fn ignored(&self, id: &str) -> bool {
        self.scan.ignore.iter().any(|x| x == id)
    }
}
