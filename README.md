# sysmend

Scan a Linux system for problems, pick the fixes you want, apply them with automatic
backups, and undo any run later. Terminal UI (keyboard + mouse) or headless CLI.
**Runs as root only**, and shows an agree/disagree screen before it does anything.

Milestone 1 targets **Arch Linux + systemd + COSMIC + greetd** in depth. The
architecture is modular: it detects the distro, package manager, init system,
desktops/WMs and greeter, runs only the modules that apply, and says plainly
which detected components have no module yet.

> [!WARNING]
> **Early development.** It's tested on one Arch + COSMIC machine. Read every
> preview, keep your own backups, and try fixes in a VM first if you're not
> on that stack. Scanning is read-only; only ticked and confirmed fixes change anything.

## Build & run

Requires Rust 1.88 or newer.

```fish
cargo build --release
sudo ./target/release/sysmend            # interactive UI
sudo ./target/release/sysmend scan       # read-only report
```

Run it with `sudo` from your normal user so it audits *your* home/session
(it uses `SUDO_USER`, falling back to the owner of the active seat0 session).

## How it works

```
scan → findings (with optional fixes) → you tick fixes → review diffs → backup → apply → undo any time
```

* **Nothing changes until you tick an action and confirm.** HIGH-risk actions
  (boot, PAM, package removal) need an extra acknowledgement.
* Every file written, deleted, chmod'ed or chown'ed is backed up to
  `/var/lib/sysmend/backups/<timestamp>/` with a JSON manifest.
* **Undo** (History screen, `u`, or `sysmend undo last`) restores files, owners
  and modes, and runs inverse commands (e.g. `disable` ↔ `enable`, remove ↔ reinstall).
* Each action is atomic: if one of its steps fails, its earlier steps roll back.
* File edits are refused if the file changed since the scan.
* Critical files are validated after writing and auto-restored if invalid:
  PAM (all modules must exist), sudoers (`visudo -c`), fstab (`findmnt --verify`), sshd (`sshd -t`).
* Hard guards: never touches `/proc /sys /dev /run`, never deletes top-level system
  dirs or home dirs, never deletes package-owned files (must go through the package manager).
* Optional snapper snapshot before applying (if snapper has a `root` config).
* Commands that need prompts (`pacman -Syu`, `mkinitcpio -P`) run **in your terminal** (⌨).

## TUI keys

| Key | Action |
|---|---|
| ↑↓ / jk, Tab / ←→ | move, switch pane (mouse: click, wheel) |
| Space / click `[ ]` | tick a fix |
| `a` | review ticked fixes & apply |
| `f` | filter: issues → fixable → all |
| `i` | ignore this finding permanently (written to config) |
| `u` | history / undo |
| `r` | rescan · `?` help · `q` quit |

## Headless

```fish
sudo sysmend scan --plan plan.json     # writes every available fix, all "selected": false
sudo nvim plan.json                    # set "selected": true on what you want
sudo sysmend apply plan.json           # asks you to type 'agree' (or --i-agree)
sudo sysmend history
sudo sysmend undo last
```

Plan files are commands root will execute, so `apply` refuses plans that are not
root-owned or are group/world-writable.

## Configuration

`sudo sysmend init-config` writes `/etc/sysmend/config.toml`:

```toml
[thresholds]
disk_warn_pct = 85
disk_fail_pct = 95
esp_min_free_mib = 100
pkg_cache_gib = 5
nvme_wear_warn_pct = 80

[scan]
quick = false               # skip pacman -Qkk and network lookups
disabled_modules = []       # e.g. ["kde", "nvidia"]
ignore = []                 # finding ids, e.g. "security:firewall" (press `i` in the TUI)

[safety]
snapshot = true
keep_backups = 30
```

## Modules (milestone 1)

| id | area | applies when | fixes it can apply |
|---|---|---|---|
| disk | Disks | always | enable fstrim.timer, btrfs scrub timer |
| pacman | Packages | pacman present | upgrade, remove orphans, merge/discard .pacnew, reset configs to package default (from cache), reinstall corrupted packages, clean cache, stale lock |
| systemd | System | systemd | restart / reset / disable failed units (system + user), enable timesyncd, generate missing locales |
| nvidia | System | nvidia loaded | modeset=1 on cmdline, suspend services |
| mkinitcpio | Boot | mkinitcpio present | rebuild stale UKIs, add microcode hook, install microcode |
| security | Security | always | disable SSH root login, lock empty-password accounts, strip unowned setuid, remove world-write, chmod 700 home |
| dm | Desktop | a display manager | add pam_gnome_keyring (greetd/cosmic-greeter/SDDM/GDM/LightDM), remove unused DMs |
| keyring | Desktop | always | — (reports) |
| cosmic | Desktop | COSMIC installed | reset corrupt RON keys, drop redundant overrides, remove orphan app configs, install portal |
| kde | Desktop | Plasma not running | uninstall Plasma (reviewed in pacman), remove KDE leftovers in ~ |
| xdg | Desktop | always | fix root-owned files in ~, remove dead autostart/launchers/symlinks |
| etc | Config | always | remove broken symlinks; inventories PAM, systemd overrides, unowned /etc files |

Detected but not covered yet (reported in *Environment*): apt/dnf/zypper/xbps/apk/emerge/nix,
OpenRC/runit/s6, GNOME/KDE-as-active/XFCE/Hyprland/sway/i3/…, other greeters.

### Adding a module

1. Create `src/modules/<name>.rs` with `pub fn scan(ctx: &Ctx, s: &mut Section)`.
2. Add one line to `MODULES` in `src/modules/mod.rs` with an `applies` predicate on `SystemInfo`.
3. Attach fixes with `finding.action(Action::new(..).write(..)/delete(..)/cmd(..))` —
   the engine handles backup, validation and undo.
4. Test on a VM of that distro/desktop before shipping anything that writes.

## Security notes

* Backups and the undo log live in `/var/lib/sysmend/` (root-only, mode 700).
  They contain copies of the files that were changed, which can include private ones.
* Files are written atomically through a temp file created with `O_EXCL | O_NOFOLLOW`,
  so a symlink planted in a user-writable directory cannot redirect a root write.
* Known limitation: changes inside directories the audited user controls (their home)
  are not race-proof. A process running as that user that swaps a *parent directory*
  for a symlink between the safety checks and the change could redirect a delete or
  chown. Don't apply fixes while untrusted code runs as that user.

Found a security problem? Please open a private
[security advisory](https://github.com/VLDG2712/sysmend/security/advisories/new)
instead of a public issue.

## Contributing

Issues and pull requests are welcome, especially modules for other distros,
init systems and desktops (see *Adding a module*). Please run
`cargo clippy --all-targets` and `cargo test` before opening a PR, and test
anything that writes on a VM of the system it targets.

## License

GPL-3.0-or-later — see `LICENSE`. Dependency licenses are checked with
[`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) (`cargo deny check licenses`, config in `deny.toml`).
