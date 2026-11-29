// SPDX-License-Identifier: GPL-3.0-or-later
//! Project identity. Renaming the project = change APP here + `name` in Cargo.toml.

pub const APP: &str = "sysmend";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn config_path() -> String {
    format!("/etc/{APP}/config.toml")
}

pub fn state_dir() -> String {
    format!("/var/lib/{APP}")
}

pub fn backups_dir() -> String {
    format!("{}/backups", state_dir())
}

pub const DISCLAIMER: &str = "\
This tool runs as root and can CHANGE, DELETE and REPLACE system and user files, \
install or remove packages, and enable or disable services.

Nothing is changed until you tick an action and confirm it. Every file it touches \
is backed up first and each run can be undone from the History screen \
(commands such as package removal are undone best-effort by running their inverse).

Even so, a wrong change to boot, PAM, fstab or sudo configuration can leave the \
system unbootable or lock you out. Keep your own backups and read each preview.

This program is free software licensed under the GNU GPL v3 or later and comes \
with ABSOLUTELY NO WARRANTY, to the extent permitted by applicable law.";
