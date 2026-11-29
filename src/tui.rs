// SPDX-License-Identifier: GPL-3.0-or-later
//! Interactive terminal UI (ratatui). Keyboard + mouse.

use crate::action::{Action, Risk};
use crate::config::Config;
use crate::ctx::Ctx;
use crate::engine::{self, ApplyIo, Txn};
use crate::report::{Category, Finding, Section, Status};
use ratatui::crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::layout::{Alignment, Constraint, Layout, Margin, Position, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};
use std::collections::{BTreeSet, HashMap};
use std::io::{stdout, Write};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

#[derive(PartialEq, Clone, Copy)]
enum Pane {
    Cats,
    Findings,
    Actions,
}

#[derive(PartialEq, Clone, Copy)]
enum Filter {
    All,
    Issues,
    Fixable,
}

impl Filter {
    fn label(self) -> &'static str {
        match self {
            Filter::All => "all",
            Filter::Issues => "issues",
            Filter::Fixable => "fixable",
        }
    }
}

enum Screen {
    Disclaimer { agree: bool },
    Scanning { step: String, tick: usize },
    Main,
    Confirm { ack_high: bool },
    Log { title: String, lines: Vec<String> },
    History { state: ListState, confirm: bool },
    Help,
}

enum ScanMsg {
    Progress(String),
    Done(Vec<Section>),
}

#[derive(Clone, Copy)]
enum Hit {
    Cat(usize),
    Finding(usize),
    Action(usize),
    Agree,
    Disagree,
    ApplyBtn,
    BackBtn,
    AckBox,
    HistRow(usize),
}

type Key3 = (usize, usize, usize);

struct App {
    screen: Screen,
    cfg: Config,
    cfg_warning: Option<String>,
    sections: Vec<Section>,
    cats: Vec<Category>,
    cat: ListState,
    find: ListState,
    act: ListState,
    focus: Pane,
    filter: Filter,
    selected: BTreeSet<Key3>,
    preview_cache: HashMap<Key3, String>,
    preview_scroll: u16,
    status: String,
    scan_rx: Option<Receiver<ScanMsg>>,
    hits: Vec<(Rect, Hit)>,
    history: Vec<Txn>,
    quit: bool,
    distro: String,
}

pub fn run() -> std::io::Result<()> {
    let (cfg, cfg_warning) = Config::load();
    let mut terminal = ratatui::init();
    execute!(stdout(), EnableMouseCapture)?;
    let mut app = App {
        screen: Screen::Disclaimer { agree: false },
        cfg,
        cfg_warning,
        sections: vec![],
        cats: vec![],
        cat: ListState::default().with_selected(Some(0)),
        find: ListState::default().with_selected(Some(0)),
        act: ListState::default().with_selected(Some(0)),
        focus: Pane::Findings,
        filter: Filter::Issues,
        selected: BTreeSet::new(),
        preview_cache: HashMap::new(),
        preview_scroll: 0,
        status: String::new(),
        scan_rx: None,
        hits: vec![],
        history: vec![],
        quit: false,
        distro: String::new(),
    };
    let res = app.event_loop(&mut terminal);
    let _ = execute!(stdout(), DisableMouseCapture);
    ratatui::restore();
    res
}

impl App {
    fn event_loop(&mut self, term: &mut DefaultTerminal) -> std::io::Result<()> {
        while !self.quit {
            self.pump_scan();
            term.draw(|f| self.draw(f))?;
            if event::poll(Duration::from_millis(80))? {
                match event::read()? {
                    Event::Key(k) if k.kind == KeyEventKind::Press => self.on_key(k, term)?,
                    Event::Mouse(m) => match m.kind {
                        MouseEventKind::Down(MouseButton::Left) => self.on_click(m.column, m.row, term)?,
                        MouseEventKind::ScrollDown => self.scroll(1),
                        MouseEventKind::ScrollUp => self.scroll(-1),
                        _ => {}
                    },
                    _ => {}
                }
            } else if let Screen::Scanning { tick, .. } = &mut self.screen {
                *tick += 1;
            }
        }
        Ok(())
    }

    // ---------- scanning ----------

    fn start_scan(&mut self) {
        let (tx, rx) = channel();
        let cfg = self.cfg.clone();
        std::thread::spawn(move || {
            let sys = crate::detect::detect();
            let ctx = Ctx::new(false, cfg, sys);
            let mut progress = |m: &str| {
                let _ = tx.send(ScanMsg::Progress(m.to_string()));
            };
            let secs = crate::modules::scan_all(&ctx, &mut progress);
            let _ = tx.send(ScanMsg::Done(secs));
        });
        self.scan_rx = Some(rx);
        self.screen = Screen::Scanning { step: "detecting system".into(), tick: 0 };
        self.selected.clear();
        self.preview_cache.clear();
    }

    fn pump_scan(&mut self) {
        let Some(rx) = &self.scan_rx else { return };
        while let Ok(m) = rx.try_recv() {
            match m {
                ScanMsg::Progress(s) => {
                    if let Screen::Scanning { step, .. } = &mut self.screen {
                        *step = s;
                    }
                }
                ScanMsg::Done(secs) => {
                    self.distro = secs
                        .first()
                        .and_then(|s| s.findings.first())
                        .map(|f| f.title.trim_start_matches("Distro: ").to_string())
                        .unwrap_or_default();
                    self.sections = secs;
                    self.cats = Category::ALL.iter().copied().filter(|c| self.sections.iter().any(|s| s.category == *c && !s.findings.is_empty())).collect();
                    // start on the first category that has issues
                    let first_issue = self.cats.iter().position(|c| self.cat_counts(*c).0 + self.cat_counts(*c).1 > 0).unwrap_or(0);
                    self.cat.select(Some(first_issue));
                    self.find.select(Some(0));
                    self.act.select(Some(0));
                    self.screen = Screen::Main;
                    self.scan_rx = None;
                    let fixes: usize = self.sections.iter().flat_map(|s| &s.findings).map(|f| f.actions.len()).sum();
                    self.status = format!("Scan complete — {fixes} fixes available. Space = tick, a = review & apply, ? = help");
                    if let Some(w) = self.cfg_warning.take() {
                        self.status = w;
                    }
                    return;
                }
            }
        }
    }

    // ---------- data views ----------

    fn cur_cat(&self) -> Option<Category> {
        self.cat.selected().and_then(|i| self.cats.get(i).copied())
    }

    fn visible(&self) -> Vec<(usize, usize)> {
        let Some(c) = self.cur_cat() else { return vec![] };
        let mut v = Vec::new();
        for (si, s) in self.sections.iter().enumerate().filter(|(_, s)| s.category == c) {
            for (fi, f) in s.findings.iter().enumerate() {
                let keep = match self.filter {
                    Filter::All => true,
                    Filter::Issues => f.status >= Status::Warn || !f.actions.is_empty() || c == Category::Environment,
                    Filter::Fixable => !f.actions.is_empty(),
                };
                if keep {
                    v.push((si, fi));
                }
            }
        }
        // worst first
        v.sort_by_key(|(si, fi)| std::cmp::Reverse(self.sections[*si].findings[*fi].status));
        v
    }

    fn cur_finding(&self) -> Option<((usize, usize), &Finding)> {
        let vis = self.visible();
        let (si, fi) = *vis.get(self.find.selected()?)?;
        Some(((si, fi), &self.sections[si].findings[fi]))
    }

    fn cat_counts(&self, c: Category) -> (usize, usize, usize) {
        let fs = self.sections.iter().filter(|s| s.category == c).flat_map(|s| &s.findings);
        let (mut fail, mut warn, mut fix) = (0, 0, 0);
        for f in fs {
            match f.status {
                Status::Fail => fail += 1,
                Status::Warn => warn += 1,
                _ => {}
            }
            fix += f.actions.len();
        }
        (fail, warn, fix)
    }

    fn selected_actions(&self) -> Vec<(Key3, &Action)> {
        self.selected.iter().filter_map(|k| self.sections.get(k.0)?.findings.get(k.1)?.actions.get(k.2).map(|a| (*k, a))).collect()
    }

    // ---------- input ----------

    fn scroll(&mut self, d: i32) {
        match self.screen {
            Screen::Main => {
                if self.focus == Pane::Actions {
                    self.preview_scroll = (self.preview_scroll as i32 + d * 3).max(0) as u16;
                } else {
                    self.move_sel(d);
                }
            }
            Screen::Log { .. } | Screen::Confirm { .. } => self.preview_scroll = (self.preview_scroll as i32 + d * 3).max(0) as u16,
            _ => {}
        }
    }

    fn move_sel(&mut self, d: i32) {
        let (state, len) = match self.focus {
            Pane::Cats => (&mut self.cat, self.cats.len()),
            Pane::Findings => {
                let n = self.visible().len();
                (&mut self.find, n)
            }
            Pane::Actions => {
                let n = self.cur_finding().map(|(_, f)| f.actions.len()).unwrap_or(0);
                (&mut self.act, n)
            }
        };
        if len == 0 {
            return;
        }
        let cur = state.selected().unwrap_or(0) as i32;
        let next = (cur + d).clamp(0, len as i32 - 1) as usize;
        state.select(Some(next));
        match self.focus {
            Pane::Cats => {
                self.find.select(Some(0));
                self.act.select(Some(0));
            }
            Pane::Findings => self.act.select(Some(0)),
            Pane::Actions => {}
        }
        self.preview_scroll = 0;
    }

    fn toggle_current(&mut self) {
        let Some(((si, fi), f)) = self.cur_finding() else { return };
        if f.actions.is_empty() {
            self.status = "This finding has no automatic fix — see the recommendation.".into();
            return;
        }
        let ai = self.act.selected().unwrap_or(0).min(f.actions.len() - 1);
        let k = (si, fi, ai);
        if !self.selected.remove(&k) {
            self.selected.insert(k);
        }
        self.status = format!("{} action(s) ticked — press a to review and apply", self.selected.len());
    }

    fn ignore_current(&mut self) {
        let Some((_, f)) = self.cur_finding() else { return };
        let id = f.id.clone();
        if !self.cfg.scan.ignore.contains(&id) {
            self.cfg.scan.ignore.push(id.clone());
        }
        match self.cfg.save() {
            Ok(()) => {
                for s in &mut self.sections {
                    s.findings.retain(|f| f.id != id);
                }
                self.selected.clear();
                self.preview_cache.clear();
                self.status = format!("Ignoring '{id}' from now on (saved to {}).", crate::app::config_path());
            }
            Err(e) => self.status = format!("Could not save config: {e}"),
        }
    }

    fn on_key(&mut self, k: KeyEvent, term: &mut DefaultTerminal) -> std::io::Result<()> {
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit = true;
            return Ok(());
        }
        match &mut self.screen {
            Screen::Disclaimer { agree } => match k.code {
                KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab => *agree = !*agree,
                KeyCode::Char('a') | KeyCode::Char('y') => self.start_scan(),
                KeyCode::Char('d') | KeyCode::Char('n') | KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
                KeyCode::Enter => {
                    if *agree {
                        self.start_scan()
                    } else {
                        self.quit = true
                    }
                }
                _ => {}
            },
            Screen::Scanning { .. } => {
                if matches!(k.code, KeyCode::Char('q') | KeyCode::Esc) {
                    self.quit = true;
                }
            }
            Screen::Help => self.screen = Screen::Main,
            Screen::Log { .. } => match k.code {
                KeyCode::Down | KeyCode::Char('j') => self.scroll(1),
                KeyCode::Up | KeyCode::Char('k') => self.scroll(-1),
                KeyCode::Char('q') => self.quit = true,
                _ => {
                    self.preview_scroll = 0;
                    self.start_scan();
                }
            },
            Screen::Confirm { ack_high } => match k.code {
                KeyCode::Esc | KeyCode::Char('b') | KeyCode::Backspace => {
                    self.preview_scroll = 0;
                    self.screen = Screen::Main
                }
                KeyCode::Char('h') | KeyCode::Char(' ') => *ack_high = !*ack_high,
                KeyCode::Down | KeyCode::Char('j') => self.scroll(1),
                KeyCode::Up | KeyCode::Char('k') => self.scroll(-1),
                KeyCode::Enter | KeyCode::Char('y') => self.try_apply(term)?,
                _ => {}
            },
            Screen::History { state, confirm } => match k.code {
                KeyCode::Esc | KeyCode::Char('b') => {
                    if *confirm {
                        *confirm = false
                    } else {
                        self.screen = Screen::Main
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let n = self.history.len();
                    if n > 0 {
                        state.select(Some((state.selected().unwrap_or(0) + 1).min(n - 1)));
                    }
                }
                KeyCode::Up | KeyCode::Char('k') => state.select(Some(state.selected().unwrap_or(0).saturating_sub(1))),
                KeyCode::Enter | KeyCode::Char('u') => {
                    let idx = state.selected().unwrap_or(0);
                    if self.history.get(idx).is_some_and(|t| !t.undone) {
                        *confirm = true;
                    }
                }
                KeyCode::Char('y') if *confirm => {
                    let idx = state.selected().unwrap_or(0);
                    self.do_undo(idx, term)?;
                }
                _ => {}
            },
            Screen::Main => match k.code {
                KeyCode::Char('q') => self.quit = true,
                KeyCode::Char('?') => self.screen = Screen::Help,
                KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                    self.focus = match self.focus {
                        Pane::Cats => Pane::Findings,
                        Pane::Findings => Pane::Actions,
                        Pane::Actions => Pane::Cats,
                    }
                }
                KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                    self.focus = match self.focus {
                        Pane::Cats => Pane::Actions,
                        Pane::Findings => Pane::Cats,
                        Pane::Actions => Pane::Findings,
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
                KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
                KeyCode::PageDown => self.preview_scroll = self.preview_scroll.saturating_add(10),
                KeyCode::PageUp => self.preview_scroll = self.preview_scroll.saturating_sub(10),
                KeyCode::Char(' ') => {
                    if self.focus != Pane::Actions {
                        self.focus = Pane::Actions;
                    }
                    self.toggle_current();
                }
                KeyCode::Enter => {
                    if self.focus == Pane::Actions {
                        self.toggle_current()
                    } else {
                        self.focus = if self.focus == Pane::Cats { Pane::Findings } else { Pane::Actions }
                    }
                }
                KeyCode::Char('f') => {
                    self.filter = match self.filter {
                        Filter::Issues => Filter::Fixable,
                        Filter::Fixable => Filter::All,
                        Filter::All => Filter::Issues,
                    };
                    self.find.select(Some(0));
                    self.act.select(Some(0));
                }
                KeyCode::Char('i') => self.ignore_current(),
                KeyCode::Char('x') => {
                    self.selected.clear();
                    self.status = "Selection cleared".into();
                }
                KeyCode::Char('r') => self.start_scan(),
                KeyCode::Char('H') | KeyCode::Char('u') => self.open_history(),
                KeyCode::Char('a') => {
                    if self.selected.is_empty() {
                        self.status = "Nothing ticked yet — select an action and press Space".into();
                    } else {
                        self.preview_scroll = 0;
                        self.screen = Screen::Confirm { ack_high: false };
                    }
                }
                _ => {}
            },
        }
        Ok(())
    }

    fn on_click(&mut self, x: u16, y: u16, term: &mut DefaultTerminal) -> std::io::Result<()> {
        let hit = self.hits.iter().rev().find(|(r, _)| r.contains(Position { x, y })).map(|(r, h)| (*r, *h));
        let Some((r, h)) = hit else { return Ok(()) };
        match h {
            Hit::Agree => self.start_scan(),
            Hit::Disagree => self.quit = true,
            Hit::Cat(off) => {
                self.focus = Pane::Cats;
                let i = off + (y - r.y) as usize;
                if i < self.cats.len() {
                    self.cat.select(Some(i));
                    self.find.select(Some(0));
                    self.act.select(Some(0));
                }
            }
            Hit::Finding(off) => {
                self.focus = Pane::Findings;
                let i = off + (y - r.y) as usize;
                if i < self.visible().len() {
                    self.find.select(Some(i));
                    self.act.select(Some(0));
                    self.preview_scroll = 0;
                }
            }
            Hit::Action(off) => {
                self.focus = Pane::Actions;
                let i = off + (y - r.y) as usize;
                let n = self.cur_finding().map(|(_, f)| f.actions.len()).unwrap_or(0);
                if i < n {
                    let same = self.act.selected() == Some(i);
                    self.act.select(Some(i));
                    self.preview_scroll = 0;
                    // click on the checkbox column, or second click, toggles
                    if x <= r.x + 4 || same {
                        self.toggle_current();
                    }
                }
            }
            Hit::ApplyBtn => self.try_apply(term)?,
            Hit::BackBtn => self.screen = Screen::Main,
            Hit::AckBox => {
                if let Screen::Confirm { ack_high } = &mut self.screen {
                    *ack_high = !*ack_high;
                }
            }
            Hit::HistRow(off) => {
                if let Screen::History { state, .. } = &mut self.screen {
                    let i = off + (y - r.y) as usize;
                    if i < self.history.len() {
                        state.select(Some(i));
                    }
                }
            }
        }
        Ok(())
    }

    fn open_history(&mut self) {
        self.history = engine::history();
        self.screen = Screen::History { state: ListState::default().with_selected(Some(0)), confirm: false };
    }

    // ---------- apply / undo ----------

    fn try_apply(&mut self, term: &mut DefaultTerminal) -> std::io::Result<()> {
        let Screen::Confirm { ack_high } = self.screen else { return Ok(()) };
        let acts: Vec<Action> = self.selected_actions().into_iter().map(|(_, a)| a.clone()).collect();
        if acts.iter().any(|a| a.risk == Risk::High) && !ack_high {
            self.status = "Tick the HIGH-risk acknowledgement first (h)".into();
            return Ok(());
        }
        // Low risk first, interactive commands last-ish within the same order users picked
        let ctx = Ctx::new(false, self.cfg.clone(), crate::detect::detect());
        let mut io = TuiIo { term, lines: vec![], title: "Applying".into() };
        let txn = engine::apply(&ctx, &acts, &mut io);
        let ok = txn.actions.iter().filter(|a| a.ok).count();
        let mut lines = io.lines;
        lines.push(String::new());
        lines.push(format!("{ok}/{} actions succeeded. Undo any time from History (u). Backup: {}", txn.actions.len(), txn.dir().display()));
        lines.push("Press any key to rescan, q to quit.".into());
        self.selected.clear();
        self.preview_scroll = 0;
        self.screen = Screen::Log { title: "Apply finished".into(), lines };
        Ok(())
    }

    fn do_undo(&mut self, idx: usize, term: &mut DefaultTerminal) -> std::io::Result<()> {
        let Some(mut txn) = self.history.get(idx).cloned() else { return Ok(()) };
        let mut io = TuiIo { term, lines: vec![], title: format!("Undoing {}", txn.id) };
        let ok = engine::undo(&mut txn, &mut io);
        let mut lines = io.lines;
        lines.push(String::new());
        lines.push(if ok { "Undo complete.".into() } else { "Undo finished with problems — see above.".into() });
        lines.push("Press any key to rescan, q to quit.".into());
        self.screen = Screen::Log { title: "Undo finished".into(), lines };
        Ok(())
    }

    // ---------- drawing ----------

    fn draw(&mut self, f: &mut Frame) {
        self.hits.clear();
        let area = f.area();
        match &self.screen {
            Screen::Disclaimer { .. } => self.draw_disclaimer(f, area),
            Screen::Scanning { step, tick } => {
                let spin = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"][tick % 10];
                let r = centered(area, 60, 5);
                f.render_widget(Clear, r);
                f.render_widget(
                    Paragraph::new(vec![Line::from(""), Line::from(format!("{spin}  scanning: {step}")).bold()])
                        .alignment(Alignment::Center)
                        .block(Block::bordered().border_type(BorderType::Rounded).title(format!(" {} ", crate::app::APP))),
                    r,
                );
            }
            Screen::Main => self.draw_main(f, area),
            Screen::Confirm { .. } => self.draw_confirm(f, area),
            Screen::Log { title, lines } => {
                let t = title.clone();
                let l = lines.clone();
                draw_log(f, area, &t, &l, self.preview_scroll);
            }
            Screen::History { .. } => self.draw_history(f, area),
            Screen::Help => self.draw_help(f, area),
        }
    }

    fn draw_disclaimer(&mut self, f: &mut Frame, area: Rect) {
        let agree = matches!(self.screen, Screen::Disclaimer { agree: true });
        let w = area.width.clamp(40, 84);
        let r = centered(area, w, 24.min(area.height));
        f.render_widget(Clear, r);
        let block = Block::bordered()
            .border_type(BorderType::Double)
            .border_style(Style::new().fg(Color::Yellow))
            .title(Line::from(format!(" ⚠  {} {} — read before continuing ", crate::app::APP, crate::app::VERSION)).bold().centered());
        let inner = block.inner(r);
        f.render_widget(block, r);
        let [text, buttons] = Layout::vertical([Constraint::Fill(1), Constraint::Length(3)]).areas(inner.inner(Margin::new(2, 1)));
        f.render_widget(Paragraph::new(crate::app::DISCLAIMER).wrap(Wrap { trim: false }), text);
        let [_, b1, _, b2, _] = Layout::horizontal([Constraint::Fill(1), Constraint::Length(16), Constraint::Length(4), Constraint::Length(16), Constraint::Fill(1)]).areas(buttons);
        let btn = |label: &str, on: bool, color: Color| {
            Paragraph::new(label.to_string()).alignment(Alignment::Center).block(
                Block::bordered().border_type(BorderType::Rounded).border_style(if on { Style::new().fg(color).bold() } else { Style::new().dim() }),
            )
        };
        f.render_widget(btn("I agree", agree, Color::Green), b1);
        f.render_widget(btn("Disagree", !agree, Color::Red), b2);
        self.hits.push((b1, Hit::Agree));
        self.hits.push((b2, Hit::Disagree));
    }

    fn draw_main(&mut self, f: &mut Frame, area: Rect) {
        let [header, body, footer] = Layout::vertical([Constraint::Length(1), Constraint::Fill(1), Constraint::Length(2)]).areas(area);
        let all = || self.sections.iter().flat_map(|s| &s.findings);
        let (fail, warn) = (all().filter(|f| f.status == Status::Fail).count(), all().filter(|f| f.status == Status::Warn).count());
        f.render_widget(
            Line::from(vec![
                Span::styled(format!(" {} ", crate::app::APP), Style::new().bg(Color::Cyan).fg(Color::Black).bold()),
                Span::raw(format!(" {}  ", self.distro)),
                Span::styled(format!("{fail} fail "), Style::new().fg(Color::Red).bold()),
                Span::styled(format!("{warn} warn "), Style::new().fg(Color::Yellow).bold()),
                Span::styled(format!(" {} ticked ", self.selected.len()), Style::new().fg(Color::Magenta).bold()),
                Span::styled(format!(" filter: {} ", self.filter.label()), Style::new().dim()),
            ]),
            header,
        );
        let narrow = body.width < 110;
        let (cats_r, finds_r, right) = if narrow {
            let [top, right] = Layout::vertical([Constraint::Percentage(45), Constraint::Fill(1)]).areas(body);
            let [c, fi] = Layout::horizontal([Constraint::Length(24), Constraint::Fill(1)]).areas(top);
            (c, fi, right)
        } else {
            let [c, fi, r] = Layout::horizontal([Constraint::Length(26), Constraint::Percentage(36), Constraint::Fill(1)]).areas(body);
            (c, fi, r)
        };
        let focus_style = |p: Pane| if self.focus == p { Style::new().fg(Color::Cyan) } else { Style::new().dim() };

        // categories
        let items: Vec<ListItem> = self
            .cats
            .iter()
            .map(|c| {
                let (fl, wn, fx) = self.cat_counts(*c);
                let mut spans = vec![Span::raw(format!("{:<14}", short_cat(*c)))];
                if fl > 0 {
                    spans.push(Span::styled(format!("{fl}✗ "), Style::new().fg(Color::Red).bold()));
                }
                if wn > 0 {
                    spans.push(Span::styled(format!("{wn}! "), Style::new().fg(Color::Yellow)));
                }
                if fx > 0 && fl + wn == 0 {
                    spans.push(Span::styled(format!("{fx}⚒"), Style::new().fg(Color::Magenta)));
                }
                ListItem::new(Line::from(spans))
            })
            .collect();
        let cb = Block::bordered().border_type(BorderType::Rounded).border_style(focus_style(Pane::Cats)).title(" Areas ");
        let ci = cb.inner(cats_r);
        f.render_stateful_widget(List::new(items).block(cb).highlight_style(Style::new().add_modifier(Modifier::REVERSED)), cats_r, &mut self.cat);
        self.hits.push((ci, Hit::Cat(self.cat.offset())));

        // findings
        let vis = self.visible();
        let items: Vec<ListItem> = vis
            .iter()
            .map(|(si, fi)| {
                let fnd = &self.sections[*si].findings[*fi];
                let ticked = self.selected.iter().filter(|k| k.0 == *si && k.1 == *fi).count();
                let mut spans = vec![status_span(fnd.status), Span::raw(" "), Span::raw(fnd.title.clone())];
                if !fnd.actions.is_empty() {
                    spans.push(Span::styled(format!(" ⚒{}", fnd.actions.len()), Style::new().fg(Color::Magenta)));
                }
                if ticked > 0 {
                    spans.push(Span::styled(format!(" ✔{ticked}"), Style::new().fg(Color::Green).bold()));
                }
                ListItem::new(Line::from(spans))
            })
            .collect();
        let title = format!(" {} ({}) ", self.cur_cat().map(|c| c.name()).unwrap_or(""), vis.len());
        let fb = Block::bordered().border_type(BorderType::Rounded).border_style(focus_style(Pane::Findings)).title(title);
        let fi_inner = fb.inner(finds_r);
        if vis.is_empty() {
            f.render_widget(Paragraph::new("Nothing to show with this filter (press f to change)").dim().block(fb), finds_r);
        } else {
            f.render_stateful_widget(List::new(items).block(fb).highlight_style(Style::new().add_modifier(Modifier::REVERSED)), finds_r, &mut self.find);
        }
        self.hits.push((fi_inner, Hit::Finding(self.find.offset())));

        // detail / actions / preview
        let cur = self.cur_finding().map(|(k, f)| (k, f.clone()));
        let (n_actions, has) = cur.as_ref().map(|(_, f)| (f.actions.len(), true)).unwrap_or((0, false));
        let act_h = if n_actions == 0 { 0 } else { (n_actions as u16 + 2).min(right.height / 3).max(3) };
        let [detail_r, act_r, prev_r] = Layout::vertical([Constraint::Percentage(if n_actions == 0 { 100 } else { 40 }), Constraint::Length(act_h), Constraint::Fill(1)]).areas(right);
        if let Some(((si, fi), fnd)) = cur {
            let mut lines: Vec<Line> = vec![Line::from(vec![status_span(fnd.status), Span::raw(" "), Span::raw(fnd.title.clone()).bold()])];
            lines.push(Line::from(Span::styled(format!("module: {} · id: {}", self.sections[si].name, fnd.id), Style::new().dim())));
            for d in &fnd.details {
                lines.push(Line::from(format!("  {d}")));
            }
            for x in &fnd.fix {
                lines.push(Line::from(vec![Span::styled("  → ", Style::new().fg(Color::Magenta)), Span::raw(x.clone())]));
            }
            if fnd.actions.is_empty() && fnd.status >= Status::Warn {
                lines.push(Line::from(Span::styled("  (no automatic fix for this — apply the recommendation yourself)", Style::new().dim())));
            }
            let db = Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().dim()).title(" Details ");
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(db), detail_r);

            if n_actions > 0 {
                let items: Vec<ListItem> = fnd
                    .actions
                    .iter()
                    .enumerate()
                    .map(|(ai, a)| {
                        let on = self.selected.contains(&(si, fi, ai));
                        ListItem::new(Line::from(vec![
                            Span::styled(if on { "[x] " } else { "[ ] " }, if on { Style::new().fg(Color::Green).bold() } else { Style::new() }),
                            risk_span(a.risk),
                            Span::raw(" "),
                            Span::raw(a.label.clone()),
                            Span::styled(if a.has_interactive() { "  ⌨" } else { "" }, Style::new().dim()),
                        ]))
                    })
                    .collect();
                let ab = Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(focus_style(Pane::Actions))
                    .title(" Fixes — Space/click to tick ");
                let ai_inner = ab.inner(act_r);
                f.render_stateful_widget(List::new(items).block(ab).highlight_style(Style::new().add_modifier(Modifier::REVERSED)), act_r, &mut self.act);
                self.hits.push((ai_inner, Hit::Action(self.act.offset())));

                let ai = self.act.selected().unwrap_or(0).min(n_actions - 1);
                let key = (si, fi, ai);
                let prev = self.preview_cache.entry(key).or_insert_with(|| fnd.actions[ai].preview()).clone();
                let pb = Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().dim()).title(" Preview (PgUp/PgDn) ");
                f.render_widget(Paragraph::new(diff_text(&prev)).wrap(Wrap { trim: false }).scroll((self.preview_scroll, 0)).block(pb), prev_r);
            }
        } else if !has {
            f.render_widget(Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().dim()).title(" Details "), detail_r);
        }

        // footer
        let keys = " ↑↓/jk move · Tab pane · Space tick · a apply · f filter · i ignore · u history · r rescan · ? help · q quit";
        f.render_widget(
            Paragraph::new(vec![Line::from(Span::styled(self.status.clone(), Style::new().fg(Color::Cyan))), Line::from(Span::styled(keys, Style::new().dim()))]),
            footer,
        );
    }

    fn draw_confirm(&mut self, f: &mut Frame, area: Rect) {
        let ack = matches!(self.screen, Screen::Confirm { ack_high: true });
        let acts = self.selected_actions();
        let high = acts.iter().any(|(_, a)| a.risk == Risk::High);
        let mut lines: Vec<Line> = vec![Line::from(format!("{} action(s) will run in this order:", acts.len())).bold(), Line::from("")];
        for (_, a) in &acts {
            lines.push(Line::from(vec![risk_span(a.risk), Span::raw(" "), Span::raw(a.label.clone()).bold()]));
            for l in a.preview().lines().take(40) {
                lines.push(diff_line(l));
            }
            lines.push(Line::from(""));
        }
        let snap = if self.cfg.safety.snapshot && crate::ctx::which("snapper").is_some() { "a snapper snapshot will be taken first (if configured for /)" } else { "no filesystem snapshot (snapper not set up); file backups + undo only" };
        let r = area.inner(Margin::new(2, 1));
        let [body, opts, btns] = Layout::vertical([Constraint::Fill(1), Constraint::Length(if high { 3 } else { 2 }), Constraint::Length(3)]).areas(r);
        f.render_widget(Clear, area);
        f.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((self.preview_scroll, 0)).block(Block::bordered().border_type(BorderType::Rounded).title(" Review changes (↑↓ scroll) ")),
            body,
        );
        let mut o = vec![Line::from(Span::styled(format!("Backups go to {} · {snap}", crate::app::backups_dir()), Style::new().dim()))];
        if high {
            o.push(Line::from(vec![
                Span::styled(if ack { "[x] " } else { "[ ] " }, Style::new().fg(Color::Red).bold()),
                Span::styled("I read the HIGH-risk previews and have a way to recover (live USB / snapshot)  (h)", Style::new().fg(Color::Red)),
            ]));
            let ack_r = Rect { y: opts.y + 1, height: 1, ..opts };
            self.hits.push((ack_r, Hit::AckBox));
        }
        f.render_widget(Paragraph::new(o), opts);
        let [_, b1, _, b2, _] = Layout::horizontal([Constraint::Fill(1), Constraint::Length(18), Constraint::Length(4), Constraint::Length(14), Constraint::Fill(1)]).areas(btns);
        let can = !high || ack;
        f.render_widget(
            Paragraph::new("Apply (Enter)").alignment(Alignment::Center).block(Block::bordered().border_type(BorderType::Rounded).border_style(if can { Style::new().fg(Color::Green).bold() } else { Style::new().dim() })),
            b1,
        );
        f.render_widget(Paragraph::new("Back (Esc)").alignment(Alignment::Center).block(Block::bordered().border_type(BorderType::Rounded)), b2);
        self.hits.push((b1, Hit::ApplyBtn));
        self.hits.push((b2, Hit::BackBtn));
    }

    fn draw_history(&mut self, f: &mut Frame, area: Rect) {
        let r = area.inner(Margin::new(2, 1));
        let [list_r, info_r] = Layout::vertical([Constraint::Fill(1), Constraint::Length(4)]).areas(r);
        let items: Vec<ListItem> = self
            .history
            .iter()
            .map(|t| {
                let ok = t.actions.iter().filter(|a| a.ok).count();
                ListItem::new(Line::from(vec![
                    Span::raw(format!("{}  ", t.created)),
                    Span::raw(format!("{ok}/{} actions  ", t.actions.len())),
                    if t.undone { Span::styled("undone  ", Style::new().dim()) } else { Span::styled("active  ", Style::new().fg(Color::Green)) },
                    Span::styled(t.actions.iter().map(|a| a.label.clone()).collect::<Vec<_>>().join(" · "), Style::new().dim()),
                ]))
            })
            .collect();
        let empty = items.is_empty();
        let b = Block::bordered().border_type(BorderType::Rounded).title(" History — Enter = undo a run, Esc = back ");
        let inner = b.inner(list_r);
        f.render_widget(Clear, area);
        if let Screen::History { state, confirm } = &mut self.screen {
            if empty {
                f.render_widget(Paragraph::new("No runs yet.").block(b), list_r);
            } else {
                f.render_stateful_widget(List::new(items).block(b).highlight_style(Style::new().add_modifier(Modifier::REVERSED)), list_r, state);
            }
            let off = state.offset();
            let msg = if *confirm {
                Line::from(Span::styled("Undo this run? Files are restored and inverse commands run. Press y to confirm, Esc to cancel.", Style::new().fg(Color::Yellow).bold()))
            } else {
                Line::from(Span::styled(format!("Backups live in {}", crate::app::backups_dir()), Style::new().dim()))
            };
            f.render_widget(Paragraph::new(msg).wrap(Wrap { trim: false }), info_r);
            self.hits.push((inner, Hit::HistRow(off)));
        }
    }

    fn draw_help(&self, f: &mut Frame, area: Rect) {
        let r = centered(area, 78.min(area.width), 26.min(area.height));
        f.render_widget(Clear, r);
        let t = format!(
            "Navigation\n  ↑/↓ j/k  move            Tab / ←→  switch pane\n  mouse    click to select, click [ ] to tick, wheel to scroll\n\n\
             Actions\n  Space    tick/untick the highlighted fix\n  a        review ticked fixes and apply\n  x        clear all ticks\n  u        history: undo previous runs\n\n\
             View\n  f        filter: issues → fixable → all\n  i        ignore this finding permanently (saved in config)\n  r        rescan\n  PgUp/Dn  scroll the preview\n\n\
             Risk: low = easily undone · medium = changes behaviour · HIGH = boot/login/packages\n⌨ = runs in your terminal (pacman/mkinitcpio prompts)\n\n\
             Config: {}\nBackups: {}\n\npress any key",
            crate::app::config_path(),
            crate::app::backups_dir()
        );
        f.render_widget(Paragraph::new(t).block(Block::bordered().border_type(BorderType::Rounded).title(" Help ")), r);
    }
}

fn short_cat(c: Category) -> &'static str {
    match c {
        Category::Environment => "Environment",
        Category::Disk => "Disks",
        Category::Packages => "Packages",
        Category::System => "System",
        Category::Boot => "Boot",
        Category::Security => "Security",
        Category::Desktop => "Desktop",
        Category::Config => "Config files",
    }
}

fn status_span(s: Status) -> Span<'static> {
    match s {
        Status::Ok => Span::styled(" OK ", Style::new().fg(Color::Green)),
        Status::Info => Span::styled("INFO", Style::new().fg(Color::Cyan)),
        Status::Skip => Span::styled("SKIP", Style::new().dim()),
        Status::Warn => Span::styled("WARN", Style::new().fg(Color::Yellow).bold()),
        Status::Fail => Span::styled("FAIL", Style::new().fg(Color::Red).bold()),
    }
}

fn risk_span(r: Risk) -> Span<'static> {
    let st = match r {
        Risk::Low => Style::new().fg(Color::Green),
        Risk::Medium => Style::new().fg(Color::Yellow),
        Risk::High => Style::new().fg(Color::White).bg(Color::Red).bold(),
    };
    Span::styled(format!("{:^6}", r.label()), st)
}

fn diff_line(l: &str) -> Line<'static> {
    let st = if l.starts_with("+++") || l.starts_with("---") {
        Style::new().bold()
    } else if l.starts_with('+') {
        Style::new().fg(Color::Green)
    } else if l.starts_with('-') {
        Style::new().fg(Color::Red)
    } else if l.starts_with("@@") {
        Style::new().fg(Color::Cyan)
    } else if l.starts_with('$') {
        Style::new().fg(Color::Yellow)
    } else {
        Style::new()
    };
    Line::from(Span::styled(format!("  {l}"), st))
}

fn diff_text(s: &str) -> Text<'static> {
    Text::from(s.lines().map(diff_line).collect::<Vec<_>>())
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h }
}

fn draw_log(f: &mut Frame, area: Rect, title: &str, lines: &[String], scroll: u16) {
    f.render_widget(Clear, area);
    let h = area.height.saturating_sub(2) as usize;
    // auto-follow the tail unless the user scrolled
    let start = if scroll == 0 { lines.len().saturating_sub(h) } else { (scroll as usize).min(lines.len().saturating_sub(1)) };
    let text: Vec<Line> = lines[start..]
        .iter()
        .map(|l| {
            let st = if l.contains('✗') || l.contains("! ") {
                Style::new().fg(Color::Red)
            } else if l.contains('✓') {
                Style::new().fg(Color::Green)
            } else if l.starts_with('▶') || l.starts_with('↺') {
                Style::new().bold()
            } else {
                Style::new()
            };
            Line::from(Span::styled(l.clone(), st))
        })
        .collect();
    f.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }).block(Block::bordered().border_type(BorderType::Rounded).title(format!(" {title} "))), area);
}

/// ApplyIo that renders a live log and hands the terminal to interactive commands.
struct TuiIo<'a> {
    term: &'a mut DefaultTerminal,
    lines: Vec<String>,
    title: String,
}

impl ApplyIo for TuiIo<'_> {
    fn log(&mut self, line: String) {
        self.lines.push(line);
        let (t, l) = (self.title.clone(), self.lines.clone());
        let _ = self.term.draw(|f| draw_log(f, f.area(), &t, &l, 0));
    }

    fn interactive(&mut self, argv: &[String]) -> bool {
        let _ = execute!(stdout(), DisableMouseCapture, LeaveAlternateScreen);
        let _ = disable_raw_mode();
        println!("\n\x1b[1;36m── {} : running in your terminal ──\x1b[0m\n$ {}\n", crate::app::APP, argv.join(" "));
        let ok = std::process::Command::new(&argv[0]).args(&argv[1..]).status().map(|s| s.success()).unwrap_or(false);
        print!("\n\x1b[1m{}\x1b[0m — press Enter to return to {}", if ok { "finished" } else { "FAILED" }, crate::app::APP);
        let _ = stdout().flush();
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
        let _ = enable_raw_mode();
        let _ = execute!(stdout(), EnterAlternateScreen, EnableMouseCapture);
        let _ = self.term.clear();
        self.lines.push(format!("    $ {} → {}", argv.join(" "), if ok { "ok" } else { "failed" }));
        ok
    }
}
