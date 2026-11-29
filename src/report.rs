// SPDX-License-Identifier: GPL-3.0-or-later
use crate::action::Action;
use std::io::IsTerminal;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Status {
    Ok,
    Info,
    Skip,
    Warn,
    Fail,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
pub enum Category {
    Environment,
    Disk,
    Packages,
    System,
    Boot,
    Security,
    Desktop,
    Config,
}

impl Category {
    pub const ALL: [Category; 8] = [
        Category::Environment,
        Category::Disk,
        Category::Packages,
        Category::System,
        Category::Boot,
        Category::Security,
        Category::Desktop,
        Category::Config,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Category::Environment => "Environment",
            Category::Disk => "Disks & filesystems",
            Category::Packages => "Packages",
            Category::System => "System & services",
            Category::Boot => "Boot",
            Category::Security => "Security",
            Category::Desktop => "Desktop & session",
            Category::Config => "Config files",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Category::Environment => "env",
            Category::Disk => "disk",
            Category::Packages => "packages",
            Category::System => "system",
            Category::Boot => "boot",
            Category::Security => "security",
            Category::Desktop => "desktop",
            Category::Config => "config",
        }
    }
}

#[derive(Clone)]
pub struct Finding {
    pub id: String,
    pub module: &'static str,
    pub status: Status,
    pub title: String,
    pub details: Vec<String>,
    pub fix: Vec<String>,
    pub actions: Vec<Action>,
}

impl Finding {
    pub fn id(&mut self, id: impl AsRef<str>) -> &mut Self {
        self.id = format!("{}:{}", self.module, id.as_ref());
        self
    }
    pub fn detail(&mut self, d: impl Into<String>) -> &mut Self {
        let d = d.into();
        if !d.is_empty() {
            self.details.push(d);
        }
        self
    }
    pub fn details<I: IntoIterator<Item = String>>(&mut self, it: I) -> &mut Self {
        self.details.extend(it.into_iter().filter(|d| !d.is_empty()));
        self
    }
    pub fn fix(&mut self, f: impl Into<String>) -> &mut Self {
        self.fix.push(f.into());
        self
    }
    pub fn action(&mut self, a: Action) -> &mut Self {
        self.actions.push(a);
        self
    }
}

fn slug(t: &str) -> String {
    let mut out = String::new();
    for c in t.to_lowercase().chars() {
        if c.is_ascii_alphabetic() {
            out.push(c);
        } else if !c.is_ascii_digit() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').chars().take(60).collect()
}

#[derive(Clone)]
pub struct Section {
    pub module: &'static str,
    pub category: Category,
    pub name: &'static str,
    pub findings: Vec<Finding>,
}

impl Section {
    pub fn new(module: &'static str, category: Category, name: &'static str) -> Self {
        Section { module, category, name, findings: Vec::new() }
    }
    pub fn add(&mut self, status: Status, title: impl Into<String>) -> &mut Finding {
        let title = title.into();
        self.findings.push(Finding {
            id: format!("{}:{}", self.module, slug(&title)),
            module: self.module,
            status,
            title,
            details: vec![],
            fix: vec![],
            actions: vec![],
        });
        self.findings.last_mut().unwrap()
    }
    pub fn ok(&mut self, t: impl Into<String>) -> &mut Finding {
        self.add(Status::Ok, t)
    }
    pub fn info(&mut self, t: impl Into<String>) -> &mut Finding {
        self.add(Status::Info, t)
    }
    pub fn warn(&mut self, t: impl Into<String>) -> &mut Finding {
        self.add(Status::Warn, t)
    }
    pub fn fail(&mut self, t: impl Into<String>) -> &mut Finding {
        self.add(Status::Fail, t)
    }
    pub fn skip(&mut self, t: impl Into<String>) -> &mut Finding {
        self.add(Status::Skip, t)
    }
    pub fn needs_root(&mut self, what: &str) -> &mut Finding {
        self.add(Status::Skip, format!("{what}: needs root"))
    }
    pub fn missing_tool(&mut self, what: &str, tool: &str, pkg: &str) -> &mut Finding {
        let f = self.add(Status::Skip, format!("{what}: `{tool}` not installed"));
        f.fix(format!("install package: {pkg}"));
        f
    }
}

/// Plain-text output for `scan`.
pub struct Printer {
    color: bool,
    quiet: bool,
}

impl Printer {
    pub fn new(no_color: bool, quiet: bool) -> Self {
        let color = !no_color && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal();
        Printer { color, quiet }
    }
    fn c(&self, code: &str, s: &str) -> String {
        if self.color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    pub fn header(&self, s: &str) {
        println!("{}", self.c("1", s));
    }
    pub fn dim(&self, s: &str) -> String {
        self.c("2", s)
    }
    pub fn category(&self, cat: Category, secs: &[&Section]) {
        let shown: Vec<&Finding> = secs
            .iter()
            .flat_map(|s| &s.findings)
            .filter(|f| !self.quiet || f.status >= Status::Warn)
            .collect();
        if shown.is_empty() {
            return;
        }
        println!();
        println!("{}", self.c("1;4", cat.name()));
        for f in shown {
            let tag = match f.status {
                Status::Ok => self.c("32", " OK  "),
                Status::Info => self.c("36", "INFO "),
                Status::Skip => self.c("2", "SKIP "),
                Status::Warn => self.c("33;1", "WARN "),
                Status::Fail => self.c("31;1", "FAIL "),
            };
            let fixes = if f.actions.is_empty() { String::new() } else { self.c("35", &format!("  [{} fix(es)]", f.actions.len())) };
            println!("  {tag} {}{fixes}", f.title);
            for d in &f.details {
                println!("          {}", self.dim(d));
            }
            for x in &f.fix {
                println!("          {} {}", self.c("35", "→"), x);
            }
        }
    }
    pub fn summary(&self, secs: &[Section]) -> i32 {
        let all = || secs.iter().flat_map(|x| &x.findings);
        let count = |s: Status| all().filter(|f| f.status == s).count();
        let fixable: usize = all().map(|f| f.actions.len()).sum();
        println!();
        println!(
            "{}  {}  {}  {}  {}  {}",
            self.c("31;1", &format!("{} fail", count(Status::Fail))),
            self.c("33;1", &format!("{} warn", count(Status::Warn))),
            self.c("32", &format!("{} ok", count(Status::Ok))),
            self.c("36", &format!("{} info", count(Status::Info))),
            self.c("2", &format!("{} skipped", count(Status::Skip))),
            self.c("35", &format!("{fixable} fixes available (run without arguments for the interactive UI)")),
        );
        if count(Status::Fail) > 0 {
            2
        } else if count(Status::Warn) > 0 {
            1
        } else {
            0
        }
    }
}
