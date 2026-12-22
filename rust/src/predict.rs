//! Local echo. Keystrokes are drawn immediately at the program's insertion point and checked
//! against the real screen as it arrives.
//!
//! The predictor keeps only the keys whose effect has not been seen yet and re-derives the
//! picture from the real screen each time, so a wrong guess can never leave debris behind.
//! It relies on one property shared by shells, editors, Claude Code and Codex: after drawing,
//! they park the terminal cursor at the insertion point, even when they hide it.
use crate::vt::*;
use std::collections::VecDeque;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Ch(u32),
    Bs,
    Left,
    Right,
    /// A key whose effect cannot be guessed. Nothing after it is drawn until it has landed.
    Barrier,
}

struct Key {
    kind: Kind,
    idx: u64,
    at: u64,
    acked: u64,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Adaptive,
    Always,
    Never,
}

pub struct Overlay {
    pub cells: Vec<(usize, usize, Cell)>,
    pub cursor: (usize, usize),
}

pub struct Predictor {
    pub mode: Mode,
    keys: VecDeque<Key>,
    trusted: bool,
    credits: u32,
    apps: Vec<(u64, bool)>,
    app: u64,
    secure: bool,
    line: bool,
    base: Option<(Vec<u32>, usize)>,
    left: usize,
    right: usize,
    bad_since: u64,
    out_at: u64,
    pub echo_us: f64,
    pub shown: u64,
    pub correct: u64,
    pub wrong: u64,
}

const GRACE: u64 = 80_000;

fn border(c: u32) -> bool {
    matches!(c, 0x2502 | 0x2503 | 0x2551 | 0x2590 | 0x2595 | 0x258F | 0x258C)
}
fn blank(c: &Cell) -> bool {
    c.cp == 32 || c.cp == 0
}
/// Suggestion or placeholder text: dim or grey, and replaced as soon as something is typed.
fn ghost(c: &Cell) -> bool {
    if blank(c) {
        return false;
    }
    let v = c.fg & 0xFF_FFFF;
    c.at & DIM != 0
        || match c.fg >> 24 {
            1 => v == 8 || (235..=248).contains(&v),
            2 => {
                let (r, g, b) = (v >> 16, v >> 8 & 255, v & 255);
                let (hi, lo) = (r.max(g).max(b), r.min(g).min(b));
                hi - lo < 28 && hi < 190
            }
            _ => false,
        }
}

fn row_text(vt: &Vt, r: usize) -> Vec<u32> {
    vt.grid[r].c.iter().map(|c| c.cp).collect()
}

/// Applies keys to a line of text; returns the leftmost column touched and the new cursor.
fn apply(t: &mut Vec<u32>, mut col: usize, keys: &VecDeque<Key>, n: usize) -> (usize, usize) {
    let mut lo = col;
    let len = t.len();
    for k in keys.iter().take(n) {
        match k.kind {
            Kind::Ch(c) => {
                let w = width(c).max(1);
                if col + w <= len {
                    t[col..].rotate_right(w);
                    t[col] = c;
                    if w == 2 {
                        t[col + 1] = 32;
                    }
                    col += w;
                }
            }
            Kind::Bs if col > 0 => {
                col -= 1;
                t[col..].rotate_left(1);
                t[len - 1] = 32;
            }
            Kind::Left => col = col.saturating_sub(1),
            Kind::Right => col = (col + 1).min(len - 1),
            _ => {}
        }
        lo = lo.min(col);
    }
    (lo, col)
}

impl Predictor {
    pub fn new(mode: Mode) -> Self {
        Predictor { mode, keys: VecDeque::new(), trusted: false, credits: 0, apps: vec![], app: 0, secure: false, line: false, base: None, left: 0, right: 0, bad_since: 0, out_at: 0, echo_us: 0.0, shown: 0, correct: 0, wrong: 0 }
    }

    /// The server reports terminal settings and which program is in the foreground.
    pub fn state(&mut self, flags: u8, app: u64) {
        self.secure = flags & 3 == 1; // line mode without echo: a password prompt
        self.line = flags & 3 == 3; // line mode, echoed by the terminal itself
        if app != self.app {
            let (old, t) = (self.app, self.trusted);
            self.apps.retain(|a| a.0 != old);
            self.apps.push((old, t));
            if self.apps.len() > 16 {
                self.apps.remove(0);
            }
            self.app = app;
            self.trusted = self.apps.iter().any(|a| a.0 == app && a.1);
        }
        if self.secure {
            self.keys.clear();
            self.base = None;
        }
    }

    fn drop_all(&mut self) {
        let last = self.keys.back().map(|k| (k.idx, k.at));
        self.keys.clear();
        self.base = None;
        self.left = 0;
        self.right = 0;
        self.bad_since = 0;
        if let Some((idx, at)) = last {
            self.keys.push_back(Key { kind: Kind::Barrier, idx, at, acked: 0 });
        }
    }
    fn fail(&mut self) {
        if self.trusted {
            self.wrong += 1;
        }
        self.trusted = false;
        self.credits = 0;
        self.drop_all();
    }

    /// Records a key sent as frame `idx`.
    pub fn key(&mut self, mut kind: Kind, idx: u64, now: u64, vt: &Vt) {
        if self.mode == Mode::Never || self.secure {
            return;
        }
        match kind {
            Kind::Ch(_) => self.left += 1,
            Kind::Bs | Kind::Left if self.left == 0 => kind = Kind::Barrier,
            Kind::Right if self.right == 0 => kind = Kind::Barrier,
            Kind::Bs => self.left -= 1,
            Kind::Left => {
                self.left -= 1;
                self.right += 1;
            }
            Kind::Right => {
                self.right -= 1;
                self.left += 1;
            }
            Kind::Barrier => {}
        }
        if kind == Kind::Barrier {
            self.left = 0;
            self.right = 0;
            if let Some(k) = self.keys.back_mut() {
                if k.kind == Kind::Barrier {
                    *k = Key { kind, idx, at: now, acked: 0 };
                    return;
                }
            }
        }
        if self.keys.is_empty() {
            self.base = Some((row_text(vt, vt.row), vt.col));
        }
        self.keys.push_back(Key { kind, idx, at: now, acked: 0 });
        if self.keys.len() > 400 {
            self.fail();
        }
    }
    /// An escape or mouse click may move the program into a state where letters are commands.
    pub fn distrust(&mut self) {
        self.trusted = false;
    }

    /// Whether the typed text `keys[..n]` is what now stands left of the cursor.
    fn evidence(&self, n: usize, vt: &Vt) -> bool {
        let mut s: Vec<u32> = vec![];
        for k in self.keys.iter().take(n) {
            match k.kind {
                Kind::Ch(c) => {
                    s.push(c);
                    if width(c) == 2 {
                        s.push(32);
                    }
                }
                Kind::Bs => drop(s.pop()),
                _ => return false,
            }
        }
        let m = s.len().min(vt.col).min(24);
        if m == 0 || s[s.len() - m..].iter().all(|c| *c == 32) {
            return false;
        }
        let r = &vt.grid[vt.row].c;
        if !(0..m).all(|i| r[vt.col - m + i].cp == s[s.len() - m + i]) {
            return false;
        }
        // One matching letter could be a coincidence (say, `l` moving onto an "l").
        m >= 2 || self.trusted || self.base.as_ref().map_or(false, |(b, _)| b.get(vt.col - 1) != Some(&r[vt.col - 1].cp))
    }

    fn accept(&mut self, n: usize, now: u64, vt: &Vt) {
        if n > 0 {
            let mut credit = false;
            for i in 0..n {
                let k = &self.keys[i];
                if let Kind::Ch(c) = k.kind {
                    credit |= c != 32;
                    self.correct += self.trusted as u64;
                }
                if i == n - 1 {
                    let d = (now - k.at) as f64;
                    self.echo_us = if self.echo_us == 0.0 { d } else { self.echo_us + (d - self.echo_us) / 8.0 };
                }
            }
            self.keys.drain(..n);
            if credit {
                self.trusted = true;
                self.credits += 1;
            }
        }
        self.base = Some((row_text(vt, vt.row), vt.col));
        self.bad_since = 0;
    }

    /// Reconciles with the real screen. `una` is the first input frame not yet acknowledged.
    pub fn update(&mut self, vt: &Vt, una: u64, now: u64, output: bool) {
        if output {
            self.out_at = now;
        }
        if self.keys.is_empty() || !vt.at_ground() || vt.sync {
            return;
        }
        for k in self.keys.iter_mut() {
            if k.idx < una && k.acked == 0 {
                k.acked = now;
            }
        }
        // Barriers clear once acknowledged and the program has reacted (or evidently won't).
        let out_at = self.out_at;
        let done = |k: &Key| k.kind == Kind::Barrier && k.acked != 0 && (out_at >= k.acked || now - k.acked > 40_000);
        if let Some(b) = self.keys.iter().rposition(done) {
            self.keys.drain(..=b);
            self.base = None;
            self.bad_since = 0;
        }
        let seg = self.keys.iter().position(|k| k.kind == Kind::Barrier).unwrap_or(self.keys.len());
        if seg == 0 {
            return;
        }
        let acked = self.keys.iter().take(seg).filter(|k| k.acked != 0).count();
        if let Some((text, col)) = &self.base {
            for n in (0..=acked).rev() {
                let mut t = text.clone();
                let (lo, c) = apply(&mut t, *col, &self.keys, n);
                let r = &vt.grid[vt.row].c;
                if c == vt.col && c <= r.len() && c <= t.len() && !vt.wrap && (lo..c).all(|i| t[i] == r[i].cp) {
                    if n > 0 {
                        return self.accept(n, now, vt);
                    }
                    self.bad_since = 0;
                    // The program took the key and showed nothing: it is not echoing.
                    let patience = if self.trusted && self.credits > 4 { 700_000 } else { 250_000 };
                    if self.keys[0].acked != 0 && now - self.keys[0].acked > patience {
                        self.fail();
                    }
                    return;
                }
            }
        }
        for n in (1..=acked).rev() {
            if self.evidence(n, vt) {
                return self.accept(n, now, vt);
            }
        }
        if self.base.is_none() && acked == 0 {
            return self.accept(0, now, vt);
        }
        if self.bad_since == 0 {
            self.bad_since = now;
        } else if now - self.bad_since > GRACE + self.echo_us as u64 / 4 {
            self.fail();
        }
    }

    /// When `update` should run again without new input.
    pub fn deadline(&self, now: u64) -> u64 {
        if self.keys.iter().any(|k| k.acked != 0) || self.bad_since != 0 {
            now + 20_000
        } else {
            u64::MAX
        }
    }

    /// What to draw on top of the real screen right now.
    pub fn overlay(&mut self, vt: &Vt) -> Option<Overlay> {
        if self.keys.is_empty() || !self.trusted || self.bad_since != 0 || self.base.is_none() || !vt.can_overlay() || vt.wrap {
            return None;
        }
        if self.mode == Mode::Adaptive && self.echo_us < 12_000.0 {
            return None;
        }
        let real = &vt.grid[vt.row].c;
        // Never echo at something that looks like a secret prompt, whatever the tty says.
        let before: String = real[..vt.col].iter().filter_map(|c| char::from_u32(c.cp)).collect::<String>().to_lowercase();
        if before.trim_end().ends_with(':') && ["password", "passphrase", "passcode", " pin"].iter().any(|w| before.contains(w)) {
            return None;
        }
        // Line mode with no prompt in front of the typed text: the program is probably not reading
        // yet, and may be about to turn echo off for a password.
        let count = |k: Kind| self.keys.iter().filter(|x| std::mem::discriminant(&x.kind) == std::mem::discriminant(&k)).count();
        if self.line && vt.col <= (self.left + count(Kind::Bs)).saturating_sub(count(Kind::Ch(0))) {
            return None;
        }
        let mut r = real.clone();
        let (cols, mut col) = (vt.cols, vt.col);
        // Programs that hide the cursor paint their own as one inverse cell; carry it along.
        let inv = |i: usize| i < cols && real[i].at & INVERSE != 0;
        let soft = !vt.cursor_on && inv(col) && !inv(col + 1) && (col == 0 || !inv(col - 1));
        if soft {
            r[col].at &= !INVERSE;
        }
        let mut style = if self.left > self.keys.len() && col > 0 { r[col - 1] } else { Cell { fg: 0, at: 0, ..r[col] } };
        if ghost(&style) || style.at & INVERSE != 0 {
            style.fg = 0;
            style.at = 0;
        }
        let mut drew = false;
        for k in &self.keys {
            match k.kind {
                Kind::Ch(c) => {
                    let w = width(c);
                    if w == 0 || col + w + 1 >= cols || border(r[col + w].cp) || border(r[col].cp) {
                        break;
                    }
                    let is_ghost = ghost(&r[col]) || (soft && !blank(&r[col]) && ghost(&r[col + 1]));
                    if is_ghost {
                        if r[col].cp != c {
                            let mut e = col;
                            while e + 1 < cols && !(blank(&r[e]) && blank(&r[e + 1])) && !border(r[e].cp) {
                                r[e] = Cell { cp: 32, fg: 0, at: 0, bg: r[e].bg };
                                e += 1;
                            }
                        }
                    } else if !blank(&r[col]) || !blank(&r[col + 1]) {
                        let mut e = col;
                        while e + w < cols && !(blank(&r[e]) && blank(&r[e + 1])) && !border(r[e].cp) {
                            e += 1;
                        }
                        r[col..(e + w).min(cols)].rotate_right(w);
                    }
                    r[col] = Cell { cp: c, at: style.at & 0xFFF | if w == 2 { WIDECH } else { 0 }, ..style };
                    if w == 2 {
                        r[col + 1] = Cell { cp: 32, at: style.at & 0xFFF | CONT, ..style };
                    }
                    col += w;
                }
                Kind::Bs => {
                    if col == 0 || r[col - 1].at & CONT != 0 {
                        break;
                    }
                    col -= 1;
                    let mut e = col + 1;
                    while e + 1 < cols && !(blank(&r[e]) && blank(&r[e + 1])) && !border(r[e].cp) {
                        e += 1;
                    }
                    r[col..e].rotate_left(1);
                    r[e - 1] = Cell { cp: 32, fg: 0, at: 0, bg: r[e - 1].bg };
                }
                Kind::Left if col > 0 && r[col - 1].at & CONT == 0 => col -= 1,
                Kind::Right if col + 2 < cols && r[col].at & WIDECH == 0 => col += 1,
                _ => break,
            }
            drew = true;
        }
        if !drew {
            return None;
        }
        if soft {
            r[col].at |= INVERSE;
        }
        self.shown += 1;
        let cells = (0..cols).filter(|&i| r[i] != real[i]).map(|i| (vt.row, i, r[i])).collect();
        Some(Overlay { cells, cursor: (vt.row, col) })
    }
}
