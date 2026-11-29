// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared parsing helpers for modules.

use std::path::PathBuf;

/// A mounted block-backed filesystem from /proc/self/mounts.
pub struct Mount {
    pub dev: String,
    pub target: PathBuf,
    pub fstype: String,
    pub opts: Vec<String>,
}

pub const REAL_FS: &[&str] = &[
    "ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "zfs", "bcachefs", "jfs",
];

fn unescape(s: &str) -> String {
    // /proc/mounts escapes space, tab, newline, backslash as \ooo octal
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 4 <= b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 4], 8) {
                out.push(v);
                i += 4;
                continue;
            }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn mounts() -> Vec<Mount> {
    crate::ctx::read("/proc/self/mounts")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 || !REAL_FS.contains(&f[2]) {
                return None;
            }
            Some(Mount {
                dev: unescape(f[0]),
                target: PathBuf::from(unescape(f[1])),
                fstype: f[2].to_string(),
                opts: f[3].split(',').map(String::from).collect(),
            })
        })
        .collect()
}

/// Parse a bash array assignment like HOOKS=(base udev ...) possibly spanning lines.
pub fn bash_array(text: &str, key: &str) -> Option<Vec<String>> {
    let mut found = None;
    let pat = format!("{key}=(");
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue;
        }
        if t.starts_with(&pat) {
            // collect until closing paren
            let rest: String = text.lines().skip(i).collect::<Vec<_>>().join("\n");
            let start = rest.find('(')? + 1;
            let end = rest[start..].find(')')? + start;
            let body: Vec<String> = rest[start..end]
                .lines()
                .map(|l| l.split('#').next().unwrap_or(""))
                .flat_map(|l| l.split_whitespace())
                .map(|w| w.trim_matches('"').trim_matches('\'').to_string())
                .filter(|w| !w.is_empty())
                .collect();
            found = Some(body); // last assignment wins, like bash
        }
    }
    found
}

/// mkinitcpio config merged with drop-ins (later files win per key).
pub fn mkinitcpio_array(key: &str) -> Option<Vec<String>> {
    let mut val = crate::ctx::read("/etc/mkinitcpio.conf").and_then(|t| bash_array(&t, key));
    if let Ok(rd) = std::fs::read_dir("/etc/mkinitcpio.conf.d") {
        let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "conf")).collect();
        files.sort();
        for f in files {
            if let Some(v) = crate::ctx::read(&f).and_then(|t| bash_array(&t, key)) {
                val = Some(v);
            }
        }
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bash_array_multiline_and_comments() {
        let t = "#HOOKS=(old)\nHOOKS=(base systemd autodetect\n  microcode # cpu\n  modconf kms)\nMODULES=()\n";
        assert_eq!(bash_array(t, "HOOKS").unwrap(), vec!["base", "systemd", "autodetect", "microcode", "modconf", "kms"]);
        assert_eq!(bash_array(t, "MODULES").unwrap(), Vec::<String>::new());
        assert!(bash_array(t, "FILES").is_none());
    }
    #[test]
    fn unescapes_mount_paths() {
        assert_eq!(unescape("/run/media/My\\040Disk"), "/run/media/My Disk");
        assert_eq!(unescape("/plain"), "/plain");
    }
}
