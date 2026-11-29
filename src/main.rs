// SPDX-License-Identifier: GPL-3.0-or-later
//! sysmend — scan, fix and undo for Linux systems (Arch + COSMIC first; modular).
//!
//! Copyright (C) 2026  VLDG2712
//! This program is free software: you can redistribute it and/or modify it
//! under the terms of the GNU General Public License as published by the Free
//! Software Foundation, either version 3 of the License, or (at your option)
//! any later version. It is distributed WITHOUT ANY WARRANTY. See LICENSE.

mod action;
mod app;
mod config;
mod ctx;
mod detect;
mod engine;
mod modules;
mod report;
mod tui;

use action::Action;
use clap::{Parser, Subcommand};
use config::Config;
use ctx::Ctx;
use engine::ApplyIo;
use report::{Category, Printer};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Scan, fix and undo system problems. Must run as root. Without a subcommand: interactive UI.")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print a report without changing anything
    Scan {
        /// Only these areas (comma-separated): env,disk,packages,system,boot,security,desktop,config
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Skip slow checks (pacman -Qkk, update/CVE lookups)
        #[arg(long)]
        quick: bool,
        /// Only warnings and failures
        #[arg(short, long)]
        quiet: bool,
        /// Full lists
        #[arg(short, long)]
        verbose: bool,
        #[arg(long)]
        no_color: bool,
        /// Also write every available fix to a plan file (edit "selected": true, then `apply`)
        #[arg(long)]
        plan: Option<PathBuf>,
    },
    /// Apply the selected actions of a plan file
    Apply {
        plan: PathBuf,
        /// Accept the disclaimer non-interactively
        #[arg(long)]
        i_agree: bool,
    },
    /// List previous runs
    History,
    /// Undo a previous run ("last" or an id from `history`)
    Undo {
        id: String,
        #[arg(long)]
        i_agree: bool,
    },
    /// Write the default config file to /etc/<app>/config.toml
    InitConfig,
}

#[derive(Serialize, Deserialize)]
struct PlanEntry {
    finding: String,
    selected: bool,
    action: Action,
}

struct CliIo;
impl ApplyIo for CliIo {
    fn log(&mut self, line: String) {
        println!("{line}");
    }
    fn interactive(&mut self, argv: &[String]) -> bool {
        println!("$ {}", argv.join(" "));
        std::process::Command::new(&argv[0]).args(&argv[1..]).status().map(|s| s.success()).unwrap_or(false)
    }
}

fn agree_prompt() -> bool {
    println!("\n{}\n", app::DISCLAIMER);
    print!("Type 'agree' to continue: ");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    s.trim().eq_ignore_ascii_case("agree")
}

fn main() {
    let cli = Cli::parse();
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("{} must be run as root:  sudo {}", app::APP, std::env::args().next().unwrap_or_else(|| app::APP.into()));
        std::process::exit(1);
    }
    let code = match cli.cmd {
        None => match tui::run() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("UI error: {e}");
                1
            }
        },
        Some(Cmd::Scan { only, quick, quiet, verbose, no_color, plan }) => scan(only, quick, quiet, verbose, no_color, plan),
        Some(Cmd::Apply { plan, i_agree }) => apply(plan, i_agree),
        Some(Cmd::History) => {
            for t in engine::history() {
                let ok = t.actions.iter().filter(|a| a.ok).count();
                println!("{}  {}  {ok}/{} ok{}  {}", t.id, t.created, t.actions.len(), if t.undone { "  (undone)" } else { "" }, t.actions.iter().map(|a| a.label.as_str()).collect::<Vec<_>>().join(" · "));
            }
            0
        }
        Some(Cmd::Undo { id, i_agree }) => {
            let h = engine::history();
            let t = if id == "last" { h.into_iter().find(|t| !t.undone) } else { h.into_iter().find(|t| t.id == id) };
            match t {
                None => {
                    eprintln!("no such run (see `{} history`)", app::APP);
                    1
                }
                Some(mut t) => {
                    if !i_agree && !agree_prompt() {
                        1
                    } else if engine::undo(&mut t, &mut CliIo) {
                        0
                    } else {
                        1
                    }
                }
            }
        }
        Some(Cmd::InitConfig) => {
            let p = app::config_path();
            if std::path::Path::new(&p).exists() {
                eprintln!("{p} already exists — not overwriting");
                1
            } else {
                match Config::default().save() {
                    Ok(()) => {
                        println!("wrote {p}");
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                }
            }
        }
    };
    std::process::exit(code);
}

fn scan(only: Vec<String>, quick: bool, quiet: bool, verbose: bool, no_color: bool, plan: Option<PathBuf>) -> i32 {
    let (mut cfg, warn) = Config::load();
    if let Some(w) = warn {
        eprintln!("{w}");
    }
    cfg.scan.quick |= quick;
    let sys = detect::detect();
    let ctx = Ctx::new(verbose, cfg, sys);
    let p = Printer::new(no_color, quiet);
    p.header(&format!("{} {} — {} — user {}", app::APP, app::VERSION, ctx.sys.distro_name, ctx.user));
    let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let mut progress = |m: &str| {
        if tty {
            eprint!("\r\x1b[2K  scanning {m}…")
        }
    };
    let secs = modules::scan_all(&ctx, &mut progress);
    if tty {
        eprint!("\r\x1b[2K");
    }
    let secs: Vec<_> = secs.into_iter().filter(|s| only.is_empty() || only.iter().any(|o| o == s.category.key())).collect();
    for c in Category::ALL {
        let of: Vec<&report::Section> = secs.iter().filter(|s| s.category == c).collect();
        if !of.is_empty() {
            p.category(c, &of);
        }
    }
    if let Some(path) = plan {
        let entries: Vec<PlanEntry> = secs
            .iter()
            .flat_map(|s| &s.findings)
            .flat_map(|f| f.actions.iter().map(move |a| PlanEntry { finding: f.id.clone(), selected: false, action: a.clone() }))
            .collect();
        let written = serde_json::to_string_pretty(&entries).map(|j| std::fs::write(&path, j)).ok().and_then(|r| r.ok());
        if written.is_some() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        match written {
            Some(()) => println!("\nplan with {} actions written to {} — set \"selected\": true on the ones you want, then: {} apply {}", entries.len(), path.display(), app::APP, path.display()),
            _ => eprintln!("could not write plan to {}", path.display()),
        }
    }
    p.summary(&secs)
}

fn apply(plan: PathBuf, i_agree: bool) -> i32 {
    // A plan is a list of commands root will execute: only trust root-owned, non-writable files.
    // Check and read through the same open file, so it can't be swapped in between.
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let mut file = match std::fs::File::open(&plan) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot read plan {}: {e}", plan.display());
            return 1;
        }
    };
    match file.metadata() {
        Ok(md) if md.is_file() && md.uid() == 0 && md.mode() & 0o022 == 0 => {}
        Ok(_) => {
            eprintln!("refusing {}: plan files must be owned by root and not group/world-writable (sudo chown root: {0}; sudo chmod 600 {0})", plan.display());
            return 1;
        }
        Err(e) => {
            eprintln!("cannot read plan {}: {e}", plan.display());
            return 1;
        }
    }
    let mut text = String::new();
    if let Err(e) = file.read_to_string(&mut text) {
        eprintln!("cannot read plan {}: {e}", plan.display());
        return 1;
    }
    let entries: Vec<PlanEntry> = match serde_json::from_str(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("invalid plan {}: {e}", plan.display());
            return 1;
        }
    };
    let acts: Vec<Action> = entries.into_iter().filter(|e| e.selected).map(|e| e.action).collect();
    if acts.is_empty() {
        println!("no actions selected in {}", plan.display());
        return 0;
    }
    println!("{} actions selected:", acts.len());
    for a in &acts {
        println!("  [{}] {}", a.risk.label(), a.label);
    }
    if !i_agree && !agree_prompt() {
        return 1;
    }
    let (cfg, _) = Config::load();
    let ctx = Ctx::new(false, cfg, detect::detect());
    let t = engine::apply(&ctx, &acts, &mut CliIo);
    let ok = t.actions.iter().filter(|a| a.ok).count();
    println!("\n{ok}/{} succeeded — undo with: {} undo {}", t.actions.len(), app::APP, t.id);
    if ok == t.actions.len() { 0 } else { 2 }
}
