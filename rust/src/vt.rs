//! A terminal model. The client uses it to know what is really on screen (so local echo can be
//! drawn and undone exactly); the server uses it to repaint when a client re-attaches.
//! It never renders: the real terminal always receives the program's original bytes.

use crate::width::{WIDE, ZERO};
use std::collections::VecDeque;
use std::io::Write;

pub const BOLD: u32 = 1;
pub const DIM: u32 = 2;
pub const ITALIC: u32 = 4;
pub const UNDER: u32 = 8;
pub const BLINK: u32 = 16;
pub const INVERSE: u32 = 32;
pub const HIDDEN: u32 = 64;
pub const STRIKE: u32 = 128;
pub const WIDECH: u32 = 1 << 12;
pub const CONT: u32 = 1 << 13;
const STYLE: u32 = 0xFFF;
pub const IDX: u32 = 1 << 24;
pub const RGB: u32 = 2 << 24;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cell {
    pub cp: u32,
    pub fg: u32,
    pub bg: u32,
    pub at: u32,
}
pub const BLANK: Cell = Cell { cp: 32, fg: 0, bg: 0, at: 0 };

#[derive(Clone)]
pub struct Row {
    pub c: Vec<Cell>,
    /// Contents are certain (not left over from before we started).
    pub known: bool,
    /// Holds grapheme clusters whose width terminals disagree about.
    pub fuzzy: bool,
}

#[derive(Clone, Copy)]
struct Saved {
    row: usize,
    col: usize,
    pen: Cell,
    origin: bool,
    gfx: [bool; 2],
    so: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum St {
    Ground,
    Esc,
    EscInter(u8),
    Csi,
    Str(u8),
    StrEsc(u8),
}

pub struct Vt {
    pub cols: usize,
    pub rows: usize,
    pub grid: Vec<Row>,
    other: Vec<Row>,
    pub alt: bool,
    pub row: usize,
    pub col: usize,
    pub wrap: bool,
    pub pen: Cell,
    saved: [Option<Saved>; 2],
    top: usize,
    bot: usize,
    gfx: [bool; 2],
    so: bool,
    insert: bool,
    pub origin: bool,
    pub autowrap: bool,
    tabs: Vec<bool>,
    /// DEC private modes as last set by the program, other than those modelled above.
    pub modes: Vec<(u32, bool)>,
    pub cursor_on: bool,
    pub sync: bool,
    pub kitty: [Vec<u32>; 2],
    pub other_keys: u32,
    pub cursor_style: u32,
    pub title: Vec<u8>,
    pub link_open: bool,
    pub cpr_requests: u32,
    pub scrollback: VecDeque<Vec<Cell>>,
    pub scrollback_max: usize,
    st: St,
    par: Vec<u32>,
    sub: u32,
    have: bool,
    lead: u8,
    inter: u8,
    text: Vec<u8>,
    u8n: u32,
    u8v: u32,
    last: u32,
}

enum Skip {
    To(usize),
    After(usize),
    No,
}

fn newlines(d: &[u8]) -> usize {
    d.chunks(255).map(|c| c.iter().fold(0u8, |n, b| n + (*b == b'\n') as u8) as usize).sum()
}

fn in_table(t: &[(u32, u32)], c: u32) -> bool {
    t.binary_search_by(|r| if c < r.0 { std::cmp::Ordering::Greater } else if c > r.1 { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }).is_ok()
}

pub fn width(c: u32) -> usize {
    if c < 0x300 {
        1
    } else if in_table(&ZERO, c) {
        0
    } else if c >= 0x1100 && in_table(&WIDE, c) {
        2
    } else {
        1
    }
}

const GFX: [u32; 32] = [
    0x25C6, 0x2592, 0x2409, 0x240C, 0x240D, 0x240A, 0xB0, 0xB1, 0x2424, 0x240B, 0x2518, 0x2510, 0x250C, 0x2514, 0x253C, 0x23BA, 0x23BB, 0x2500, 0x23BC, 0x23BD,
    0x251C, 0x2524, 0x2534, 0x252C, 0x2502, 0x2264, 0x2265, 0x3C0, 0x2260, 0xA3, 0xB7, 32,
];

fn new_row(cols: usize, fill: Cell, known: bool) -> Row {
    Row { c: vec![fill; cols], known, fuzzy: false }
}

pub fn put_cp(out: &mut Vec<u8>, cp: u32) {
    let mut b = [0u8; 4];
    out.extend_from_slice(char::from_u32(cp).unwrap_or(' ').encode_utf8(&mut b).as_bytes());
}

/// Writes the SGR sequence that sets exactly this cell's style.
pub fn put_sgr(out: &mut Vec<u8>, c: &Cell) {
    out.extend_from_slice(b"\x1b[0");
    for (bit, n) in [(BOLD, 1), (DIM, 2), (ITALIC, 3), (BLINK, 5), (INVERSE, 7), (HIDDEN, 8), (STRIKE, 9)] {
        if c.at & bit != 0 {
            let _ = write!(out, ";{n}");
        }
    }
    if c.at & UNDER != 0 {
        match (c.at >> 8) & 7 {
            0 | 1 => out.extend_from_slice(b";4"),
            n => drop(write!(out, ";4:{n}")),
        }
    }
    for (v, base) in [(c.fg, 30), (c.bg, 40)] {
        let i = v & 0xFF_FFFF;
        let _ = match v >> 24 {
            0 => Ok(()),
            1 if i < 8 => write!(out, ";{}", base + i),
            1 if i < 16 => write!(out, ";{}", base + 52 + i),
            1 => write!(out, ";{};5;{}", base + 8, i),
            _ => write!(out, ";{};2;{};{};{}", base + 8, i >> 16, (i >> 8) & 255, i & 255),
        };
    }
    out.push(b'm');
}

pub fn put_cup(out: &mut Vec<u8>, row: usize, col: usize) {
    let _ = write!(out, "\x1b[{};{}H", row + 1, col + 1);
}

pub fn same_style(a: &Cell, b: &Cell) -> bool {
    a.fg == b.fg && a.bg == b.bg && a.at & STYLE == b.at & STYLE
}

impl Vt {
    pub fn new(cols: usize, rows: usize, scrollback_max: usize) -> Self {
        let (cols, rows) = (cols.max(2), rows.max(2));
        Vt {
            cols,
            rows,
            grid: vec![new_row(cols, BLANK, false); rows],
            other: vec![new_row(cols, BLANK, true); rows],
            alt: false,
            row: 0,
            col: 0,
            wrap: false,
            pen: BLANK,
            saved: [None, None],
            top: 0,
            bot: rows - 1,
            gfx: [false; 2],
            so: false,
            insert: false,
            origin: false,
            autowrap: true,
            tabs: (0..cols).map(|i| i % 8 == 0).collect(),
            modes: vec![],
            cursor_on: true,
            sync: false,
            kitty: [vec![], vec![]],
            other_keys: 0,
            cursor_style: 0,
            title: vec![],
            link_open: false,
            cpr_requests: 0,
            scrollback: VecDeque::new(),
            scrollback_max,
            st: St::Ground,
            par: vec![],
            sub: 0,
            have: false,
            lead: 0,
            inter: 0,
            text: vec![],
            u8n: 0,
            u8v: 0,
            last: 32,
        }
    }

    /// True when other escape sequences can safely be inserted into the stream here.
    pub fn at_ground(&self) -> bool {
        self.st == St::Ground && self.u8n == 0
    }
    /// True when text drawn by absolute position lands where the model says.
    pub fn can_overlay(&self) -> bool {
        self.at_ground() && !self.sync && !self.origin && !self.insert && !self.link_open && !self.gfx[self.so as usize] && !self.mode(69) && !self.grid[self.row].fuzzy
    }
    pub fn mode(&self, m: u32) -> bool {
        self.modes.iter().any(|x| x.0 == m && x.1)
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let (cols, rows) = (cols.max(2), rows.max(2));
        if (cols, rows) == (self.cols, self.rows) {
            return;
        }
        // Keep the cursor's row visible: rows leave from the top, as terminals do.
        let cut = (self.row + 1).saturating_sub(rows);
        for (i, g) in [&mut self.grid, &mut self.other].into_iter().enumerate() {
            if i == 0 {
                g.drain(..cut);
            }
            g.truncate(rows);
            for r in g.iter_mut() {
                r.c.resize(cols, BLANK);
            }
            while g.len() < rows {
                g.push(new_row(cols, BLANK, true));
            }
        }
        self.row -= cut;
        self.col = self.col.min(cols - 1);
        self.wrap = false;
        self.tabs = (0..cols).map(|i| i % 8 == 0).collect();
        self.top = 0;
        self.bot = rows - 1;
        self.cols = cols;
        self.rows = rows;
    }

    /// Moves the model so that its cursor sits where the real terminal reports it.
    pub fn align(&mut self, row: usize, col: usize) {
        let row = row.min(self.rows - 1);
        while self.row < row {
            self.grid.pop();
            self.grid.insert(0, new_row(self.cols, BLANK, false));
            self.row += 1;
        }
        while self.row > row {
            self.grid.remove(0);
            self.grid.push(new_row(self.cols, BLANK, true));
            self.row -= 1;
        }
        self.col = col.min(self.cols - 1);
        self.grid[row + 1..].iter_mut().for_each(|r| r.known = true);
    }

    fn fill(&self) -> Cell {
        Cell { cp: 32, fg: 0, bg: self.pen.bg, at: 0 }
    }
    fn scroll_up(&mut self, top: usize, n: usize) {
        let n = n.min(self.bot + 1 - top);
        let fill = self.fill();
        for i in 0..n {
            if top == 0 && !self.alt && self.scrollback_max > 0 {
                let r = &self.grid[i].c;
                let len = r.iter().rposition(|c| *c != BLANK).map_or(0, |p| p + 1);
                if self.scrollback.len() >= self.scrollback_max {
                    self.scrollback.pop_front();
                }
                self.scrollback.push_back(r[..len].to_vec());
            }
        }
        self.grid[top..=self.bot].rotate_left(n);
        for r in &mut self.grid[self.bot + 1 - n..=self.bot] {
            r.c.fill(fill);
            r.known = true;
            r.fuzzy = false;
        }
    }
    fn scroll_down(&mut self, top: usize, n: usize) {
        let n = n.min(self.bot + 1 - top);
        let fill = self.fill();
        self.grid[top..=self.bot].rotate_right(n);
        for r in &mut self.grid[top..top + n] {
            r.c.fill(fill);
            r.known = true;
            r.fuzzy = false;
        }
    }
    fn index(&mut self) {
        self.wrap = false;
        if self.row == self.bot {
            self.scroll_up(self.top, 1);
        } else if self.row + 1 < self.rows {
            self.row += 1;
        }
    }

    fn print(&mut self, mut cp: u32) {
        if self.gfx[self.so as usize] && (0x60..0x80).contains(&cp) {
            cp = GFX[(cp - 0x60) as usize];
        }
        let w = width(cp);
        if w == 0 {
            // Combining marks keep the base cell; clusters that may change its width are flagged.
            if cp == 0x200D || (0xFE00..=0xFE0F).contains(&cp) {
                self.grid[self.row].fuzzy = true;
            }
            return;
        }
        if (0x1F1E6..=0x1F1FF).contains(&cp) || (0x1F3FB..=0x1F3FF).contains(&cp) {
            self.grid[self.row].fuzzy = true;
        }
        if self.wrap && self.autowrap {
            self.col = 0;
            self.index();
        }
        self.wrap = false;
        if w == 2 && self.col + 1 >= self.cols {
            if !self.autowrap {
                return;
            }
            self.col = 0;
            self.index();
        }
        let (col, cols, pen) = (self.col, self.cols, self.pen);
        let r = &mut self.grid[self.row].c;
        if self.insert {
            r[col..].rotate_right(w);
        }
        if r[col].at & CONT != 0 && col > 0 {
            r[col - 1].cp = 32;
            r[col - 1].at &= !WIDECH;
        }
        let end = col + w;
        if end < cols && r[end].at & CONT != 0 {
            r[end].cp = 32;
            r[end].at &= !CONT;
        }
        r[col] = Cell { cp, at: pen.at | if w == 2 { WIDECH } else { 0 }, ..pen };
        if w == 2 {
            r[col + 1] = Cell { cp: 32, at: pen.at | CONT, ..pen };
        }
        if end >= cols {
            self.col = cols - 1;
            self.wrap = true;
        } else {
            self.col = end;
        }
        self.last = cp;
    }

    pub fn feed(&mut self, data: &[u8]) {
        let mut at = 0;
        // Of a flood, only what stays within reach has to be laid out.
        while data.len() - at > 8192 {
            match self.skip(&data[at..]) {
                Skip::To(n) => at += n,
                Skip::After(n) => {
                    self.draw(&data[at..at + n]);
                    at += n;
                }
                Skip::No => break,
            }
        }
        self.draw(&data[at..]);
    }

    /// Looks for a stretch of plain, possibly coloured lines that will all have scrolled out of
    /// the history by the end of `d`, and moves past it with only its lasting effects.
    fn skip(&mut self, d: &[u8]) -> Skip {
        if !self.at_ground() || self.alt || self.top != 0 || self.bot != self.rows - 1 {
            return Skip::No;
        }
        // How far does it consist of lines whose only lasting effects are on the pen?
        let mut at = 0;
        let mut fx: Vec<(usize, usize)> = vec![];
        while at < d.len() {
            let block = &d[at..(at + 64).min(d.len())];
            if !block.iter().fold(false, |x, &b| x | (b < 32 && b != 9 && b != 10 && b != 13)) {
                at += block.len();
                continue;
            }
            at += block.iter().position(|&b| b < 32 && !matches!(b, 9 | 10 | 13)).unwrap();
            let len = match &d[at..] {
                [7, ..] => 1,
                [14 | 15, ..] => {
                    fx.push((at, 1));
                    1
                }
                [0x1b, b'(' | b')', _, ..] => {
                    fx.push((at, 3));
                    3
                }
                [0x1b, b'[', r @ ..] => match r.iter().position(|b| !matches!(b, b'0'..=b'9' | b';' | b':')) {
                    Some(p) if r[p] == b'm' => {
                        fx.push((at, p + 3));
                        p + 3
                    }
                    Some(p) if r[p] == b'K' => p + 3,
                    _ => 0,
                },
                _ => 0,
            };
            if len == 0 {
                break;
            }
            at += len;
        }
        // Lines from `end` on, which must start a fresh row, refill the screen and the history.
        let plain = &d[..at];
        let mut left = self.rows + self.scrollback_max + 1;
        let mut end = at;
        while end > 256 && left > 0 {
            let n = newlines(&plain[end - 256..end]);
            if n >= left {
                break;
            }
            left -= n;
            end -= 256;
        }
        loop {
            let Some(p) = plain[..end].iter().rposition(|b| *b == b'\n') else { break };
            left = left.saturating_sub(1);
            if left == 0 && p > 0 && plain[p - 1] == b'\r' {
                end = p + 1;
                break;
            }
            end = p;
        }
        if left > 0 || !plain[..end].ends_with(b"\r\n") || newlines(&plain[..end]) <= self.rows {
            // Too little to skip before something that has to be laid out in full.
            let line = d[at..].iter().take(4096).position(|b| *b == b'\n').map_or(4096, |p| p + 1);
            return if at < d.len() { Skip::After((at + line).min(d.len())) } else { Skip::No };
        }
        for (at, n) in fx.into_iter().filter(|f| f.0 < end) {
            d[at..at + n].iter().for_each(|b| self.byte(*b));
        }
        self.row = self.bot;
        self.col = 0;
        self.wrap = false;
        Skip::To(end)
    }

    fn draw(&mut self, data: &[u8]) {
        let mut i = 0;
        while i < data.len() {
            let b = data[i];
            if b == b'\n' && self.st == St::Ground && self.u8n == 0 {
                self.index();
                i += 1;
                continue;
            }
            if self.st == St::Ground && self.u8n == 0 && (32..127).contains(&b) {
                // Fast path: a run of plain ASCII within the current line.
                if !self.wrap && !self.insert && !self.gfx[self.so as usize] {
                    let room = self.cols - 1 - self.col;
                    let run = data[i..].iter().take(room).take_while(|c| (32..127).contains(*c)).count();
                    if run > 0 {
                        let (col, pen) = (self.col, self.pen);
                        let r = &mut self.grid[self.row].c;
                        if r[col].at & CONT != 0 && col > 0 {
                            r[col - 1].cp = 32;
                            r[col - 1].at &= !WIDECH;
                        }
                        for (c, &ch) in r[col..col + run].iter_mut().zip(&data[i..i + run]) {
                            *c = Cell { cp: ch as u32, ..pen };
                        }
                        if r[col + run].at & CONT != 0 {
                            r[col + run].cp = 32;
                            r[col + run].at &= !CONT;
                        }
                        self.col += run;
                        i += run;
                        self.last = data[i - 1] as u32;
                        continue;
                    }
                }
                self.print(b as u32);
                i += 1;
                continue;
            }
            i += 1;
            self.byte(b);
        }
    }

    fn byte(&mut self, b: u8) {
        if let St::Str(k) = self.st {
            match b {
                0x1b => self.st = St::StrEsc(k),
                7 if k == b']' => self.osc(),
                0x18 | 0x1a => self.st = St::Ground,
                _ => {
                    if k == b']' && self.text.len() < 2048 {
                        self.text.push(b)
                    }
                }
            }
            return;
        }
        if let St::StrEsc(k) = self.st {
            if k == b']' {
                self.osc();
            }
            self.st = St::Ground;
            if b != b'\\' {
                self.st = St::Esc;
                self.byte(b);
            }
            return;
        }
        if self.u8n > 0 && b & 0xC0 != 0x80 {
            self.u8n = 0;
            self.print(0xFFFD);
        }
        if b < 32 {
            return self.control(b);
        }
        match self.st {
            St::Ground => match b {
                0x7f => {}
                0..=0x7e => self.print(b as u32),
                0x80..=0xBF => {
                    if self.u8n > 0 {
                        self.u8v = (self.u8v << 6) | (b & 0x3F) as u32;
                        self.u8n -= 1;
                        if self.u8n == 0 {
                            self.print(self.u8v);
                        }
                    } else {
                        self.print(0xFFFD);
                    }
                }
                _ => {
                    let (n, v) = if b < 0xE0 { (1, b & 0x1F) } else if b < 0xF0 { (2, b & 0xF) } else { (3, b & 7) };
                    self.u8n = n;
                    self.u8v = v as u32;
                }
            },
            St::Esc => self.esc(b),
            St::EscInter(k) => {
                self.st = St::Ground;
                match k {
                    b'(' => self.gfx[0] = b == b'0',
                    b')' => self.gfx[1] = b == b'0',
                    b'#' if b == b'8' => {
                        for r in &mut self.grid {
                            r.c.fill(Cell { cp: b'E' as u32, ..BLANK });
                        }
                    }
                    _ => {}
                }
            }
            St::Csi => match b {
                b'0'..=b'9' => {
                    self.sub = (self.sub * 10 + (b - b'0') as u32).min(65535);
                    self.have = true;
                }
                b';' | b':' => {
                    self.push_par(b == b':');
                }
                b'<'..=b'?' => self.lead = b,
                0x20..=0x2f => self.inter = b,
                0x40..=0x7e => {
                    self.push_par(false);
                    self.st = St::Ground;
                    self.csi(b);
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// Parameters are stored as value | flags: bit 31 = omitted, bit 30 = followed by ':'.
    fn push_par(&mut self, colon: bool) {
        if self.par.len() < 32 {
            let v = if self.have { self.sub } else { 1 << 31 };
            self.par.push(v | (colon as u32) << 30);
        }
        self.sub = 0;
        self.have = false;
    }
    fn p(&self, i: usize, def: u32) -> u32 {
        match self.par.get(i) {
            Some(v) if v >> 31 == 0 => v & 0xFFFF,
            _ => def,
        }
    }
    fn p1(&self, i: usize) -> usize {
        self.p(i, 1).max(1) as usize
    }

    fn control(&mut self, b: u8) {
        match b {
            0x1b => {
                self.st = St::Esc;
            }
            0x18 | 0x1a => self.st = St::Ground,
            8 => {
                self.wrap = false;
                self.col = self.col.saturating_sub(1);
            }
            9 => {
                self.wrap = false;
                self.col = (self.col + 1..self.cols).find(|&c| self.tabs[c]).unwrap_or(self.cols - 1);
            }
            10..=12 => self.index(),
            13 => {
                self.col = 0;
                self.wrap = false;
            }
            14 => self.so = true,
            15 => self.so = false,
            _ => {}
        }
    }

    fn save(&mut self) {
        self.saved[self.alt as usize] = Some(Saved { row: self.row, col: self.col, pen: self.pen, origin: self.origin, gfx: self.gfx, so: self.so });
    }
    fn restore(&mut self) {
        let s = self.saved[self.alt as usize].unwrap_or(Saved { row: 0, col: 0, pen: BLANK, origin: false, gfx: [false; 2], so: false });
        self.row = s.row.min(self.rows - 1);
        self.col = s.col.min(self.cols - 1);
        self.pen = s.pen;
        self.origin = s.origin;
        self.gfx = s.gfx;
        self.so = s.so;
        self.wrap = false;
    }

    fn esc(&mut self, b: u8) {
        self.st = St::Ground;
        match b {
            b'[' => {
                self.st = St::Csi;
                self.par.clear();
                self.sub = 0;
                self.have = false;
                self.lead = 0;
                self.inter = 0;
            }
            b']' | b'P' | b'_' | b'^' | b'X' => {
                self.text.clear();
                self.st = St::Str(b);
            }
            0x20..=0x2f => self.st = St::EscInter(b),
            b'7' => self.save(),
            b'8' => self.restore(),
            b'D' => self.index(),
            b'E' => {
                self.col = 0;
                self.index();
            }
            b'M' => {
                self.wrap = false;
                if self.row == self.top {
                    self.scroll_down(self.top, 1);
                } else {
                    self.row = self.row.saturating_sub(1);
                }
            }
            b'H' => self.tabs[self.col] = true,
            b'c' => {
                let mut n = Vt::new(self.cols, self.rows, self.scrollback_max);
                n.scrollback = std::mem::take(&mut self.scrollback);
                n.grid.iter_mut().for_each(|r| r.known = true);
                n.cpr_requests = self.cpr_requests;
                *self = n;
            }
            _ => {}
        }
    }

    fn osc(&mut self) {
        self.st = St::Ground;
        let t = &self.text;
        if t.starts_with(b"0;") || t.starts_with(b"2;") {
            self.title = t[2..].to_vec();
        } else if t.starts_with(b"8;") {
            self.link_open = !t.ends_with(b";");
        }
    }

    fn goto(&mut self, row: usize, col: usize) {
        let (lo, hi) = if self.origin { (self.top, self.bot) } else { (0, self.rows - 1) };
        self.row = (lo + row).min(hi);
        self.col = col.min(self.cols - 1);
        self.wrap = false;
    }

    fn erase(&mut self, row: usize, from: usize, to: usize) {
        let fill = self.fill();
        let cols = self.cols;
        let r = &mut self.grid[row];
        r.c[from..to].fill(fill);
        if from == 0 && to == cols {
            r.known = true;
            r.fuzzy = false;
        }
    }

    fn switch_alt(&mut self, on: bool, clear: bool) {
        if on != self.alt {
            std::mem::swap(&mut self.grid, &mut self.other);
            self.alt = on;
        }
        if on && clear {
            for r in 0..self.rows {
                self.erase(r, 0, self.cols);
            }
        }
        self.wrap = false;
    }

    fn set_mode(&mut self, m: u32, on: bool) {
        match m {
            6 => {
                self.origin = on;
                self.goto(0, 0);
            }
            7 => self.autowrap = on,
            25 => self.cursor_on = on,
            47 | 1047 => self.switch_alt(on, on),
            1048 => {
                if on {
                    self.save()
                } else {
                    self.restore()
                }
            }
            1049 => {
                if on {
                    if !self.alt {
                        self.save();
                    }
                    self.switch_alt(true, true);
                } else if self.alt {
                    self.switch_alt(false, false);
                    self.restore();
                }
            }
            2026 => self.sync = on,
            _ => match self.modes.iter_mut().find(|x| x.0 == m) {
                Some(x) => x.1 = on,
                None => self.modes.push((m, on)),
            },
        }
    }

    fn csi(&mut self, b: u8) {
        let n = self.p1(0);
        if self.lead != 0 || self.inter != 0 {
            match (self.lead, self.inter, b) {
                (b'?', 0, b'h' | b'l') => {
                    for i in 0..self.par.len() {
                        self.set_mode(self.p(i, 0), b == b'h');
                    }
                }
                (b'>', 0, b'u') => {
                    let v = self.p(0, 0);
                    let k = &mut self.kitty[self.alt as usize];
                    if k.len() < 32 {
                        k.push(v);
                    }
                }
                (b'<', 0, b'u') => {
                    let k = &mut self.kitty[self.alt as usize];
                    k.truncate(k.len().saturating_sub(n));
                }
                (b'=', 0, b'u') => {
                    let (v, how) = (self.p(0, 0), self.p(1, 1));
                    let k = &mut self.kitty[self.alt as usize];
                    if k.is_empty() {
                        k.push(0);
                    }
                    let t = k.last_mut().unwrap();
                    *t = match how {
                        2 => *t | v,
                        3 => *t & !v,
                        _ => v,
                    };
                }
                (b'>', 0, b'm') if self.p(0, 0) == 4 => self.other_keys = self.p(1, 0),
                (0, b' ', b'q') => self.cursor_style = self.p(0, 0),
                (0, b'!', b'p') => {
                    self.pen = BLANK;
                    self.origin = false;
                    self.insert = false;
                    self.autowrap = true;
                    self.cursor_on = true;
                    self.top = 0;
                    self.bot = self.rows - 1;
                    self.gfx = [false; 2];
                    self.so = false;
                    self.saved[self.alt as usize] = None;
                }
                (b'?', 0, b'n') if self.p(0, 0) == 6 => self.cpr_requests += 1,
                (b'?', 0, b'J' | b'K') => {}
                _ => {}
            }
            return;
        }
        let (row, col, cols) = (self.row, self.col, self.cols);
        match b {
            b'A' => {
                let lim = if row >= self.top { self.top } else { 0 };
                self.row = row.saturating_sub(n).max(lim);
                self.wrap = false;
            }
            b'B' | b'e' => {
                let lim = if row <= self.bot { self.bot } else { self.rows - 1 };
                self.row = (row + n).min(lim);
                self.wrap = false;
            }
            b'C' | b'a' => {
                self.col = (col + n).min(cols - 1);
                self.wrap = false;
            }
            b'D' => {
                self.col = col.saturating_sub(n);
                self.wrap = false;
            }
            b'E' | b'F' => {
                self.col = 0;
                let up = b == b'F';
                self.row = if up { row.saturating_sub(n).max(if row >= self.top { self.top } else { 0 }) } else { (row + n).min(if row <= self.bot { self.bot } else { self.rows - 1 }) };
                self.wrap = false;
            }
            b'G' | b'`' => {
                self.col = (n - 1).min(cols - 1);
                self.wrap = false;
            }
            b'd' => {
                let c = self.col;
                self.goto(n - 1, c);
            }
            b'H' | b'f' => self.goto(n - 1, self.p1(1) - 1),
            b'I' => (0..n.min(cols)).for_each(|_| self.control(9)),
            b'Z' => {
                for _ in 0..n.min(cols) {
                    self.col = (0..self.col).rev().find(|&c| self.tabs[c]).unwrap_or(0);
                }
                self.wrap = false;
            }
            b'J' => {
                self.wrap = false;
                match self.p(0, 0) {
                    0 => {
                        self.erase(row, col, cols);
                        (row + 1..self.rows).for_each(|r| self.erase(r, 0, cols));
                    }
                    1 => {
                        (0..row).for_each(|r| self.erase(r, 0, cols));
                        self.erase(row, 0, col + 1);
                    }
                    2 => (0..self.rows).for_each(|r| self.erase(r, 0, cols)),
                    3 => self.scrollback.clear(),
                    _ => {}
                }
            }
            b'K' => {
                self.wrap = false;
                match self.p(0, 0) {
                    0 => self.erase(row, col, cols),
                    1 => self.erase(row, 0, col + 1),
                    2 => self.erase(row, 0, cols),
                    _ => {}
                }
            }
            b'X' => {
                self.wrap = false;
                self.erase(row, col, (col + n).min(cols))
            }
            b'@' | b'P' => {
                let n = n.min(cols - col);
                let fill = self.fill();
                let r = &mut self.grid[row].c[col..];
                if b == b'@' {
                    r.rotate_right(n);
                    r[..n].fill(fill);
                } else {
                    r.rotate_left(n);
                    let l = r.len();
                    r[l - n..].fill(fill);
                }
                self.wrap = false;
            }
            b'L' | b'M' if (self.top..=self.bot).contains(&row) => {
                if b == b'L' {
                    self.scroll_down(row, n);
                } else {
                    let keep = std::mem::take(&mut self.scrollback_max);
                    self.scroll_up(row, n);
                    self.scrollback_max = keep;
                }
                self.col = 0;
                self.wrap = false;
            }
            b'S' => self.scroll_up(self.top, n),
            b'T' if self.par.len() <= 1 => self.scroll_down(self.top, n),
            b'b' => (0..n.min(4096)).for_each(|_| self.print(self.last)),
            b'g' => match self.p(0, 0) {
                0 => self.tabs[col] = false,
                3 => self.tabs.fill(false),
                _ => {}
            },
            b'h' | b'l' if self.p(0, 0) == 4 => self.insert = b == b'h',
            b'm' => self.sgr(),
            b'n' if self.p(0, 0) == 6 => self.cpr_requests += 1,
            b'r' => {
                let (t, bt) = (n - 1, (self.p(1, self.rows as u32).max(1) as usize).min(self.rows) - 1);
                if t < bt {
                    self.top = t;
                    self.bot = bt;
                    self.goto(0, 0);
                }
            }
            b's' => self.save(),
            b'u' => self.restore(),
            _ => {}
        }
    }

    fn sgr(&mut self) {
        let mut i = 0;
        while i < self.par.len() {
            let v = self.p(i, 0);
            let colon = self.par[i] >> 30 & 1 == 1;
            let pen = &mut self.pen;
            match v {
                0 => *pen = BLANK,
                1 => pen.at |= BOLD,
                2 => pen.at |= DIM,
                3 => pen.at |= ITALIC,
                4 => {
                    pen.at = pen.at & !0x700 | UNDER;
                    if colon {
                        i += 1;
                        let k = self.p(i, 1) & 7;
                        self.pen.at = if k == 0 { self.pen.at & !(UNDER | 0x700) } else { self.pen.at | k << 8 };
                    }
                }
                5 | 6 => pen.at |= BLINK,
                7 => pen.at |= INVERSE,
                8 => pen.at |= HIDDEN,
                9 => pen.at |= STRIKE,
                21 => pen.at = pen.at & !0x700 | UNDER | 2 << 8,
                22 => pen.at &= !(BOLD | DIM),
                23 => pen.at &= !ITALIC,
                24 => pen.at &= !(UNDER | 0x700),
                25 => pen.at &= !BLINK,
                27 => pen.at &= !INVERSE,
                28 => pen.at &= !HIDDEN,
                29 => pen.at &= !STRIKE,
                30..=37 => pen.fg = IDX | (v - 30),
                39 => pen.fg = 0,
                40..=47 => pen.bg = IDX | (v - 40),
                49 => pen.bg = 0,
                90..=97 => pen.fg = IDX | (v - 82),
                100..=107 => pen.bg = IDX | (v - 92),
                38 | 48 | 58 => {
                    let mut c = 0;
                    match self.p(i + 1, 0) {
                        5 => {
                            c = IDX | self.p(i + 2, 0) & 255;
                            i += 2;
                        }
                        2 => {
                            // 38:2::r:g:b has a colour-space slot that 38;2;r;g;b lacks.
                            let mut end = i + 1;
                            while colon && end < self.par.len() && self.par[end] >> 30 & 1 == 1 {
                                end += 1;
                            }
                            let j = if colon && end - i >= 5 { i + 3 } else { i + 2 };
                            c = RGB | (self.p(j, 0) & 255) << 16 | (self.p(j + 1, 0) & 255) << 8 | self.p(j + 2, 0) & 255;
                            i = if colon { end } else { j + 2 };
                        }
                        _ => i = self.par.len(),
                    }
                    if v == 38 {
                        self.pen.fg = c
                    } else if v == 48 {
                        self.pen.bg = c
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    /// Emits cells `from..to` of a row, assuming the cursor is already there.
    pub fn put_cells(out: &mut Vec<u8>, cells: &[Cell]) {
        let mut cur: Option<Cell> = None;
        for c in cells {
            if c.at & CONT != 0 {
                continue;
            }
            if cur.map_or(true, |p| !same_style(&p, c)) {
                put_sgr(out, c);
                cur = Some(*c);
            }
            put_cp(out, c.cp);
        }
    }

    /// Restores cursor position (including a pending wrap) and pen after an overlay.
    pub fn put_cursor(&self, out: &mut Vec<u8>) {
        if self.wrap {
            let r = &self.grid[self.row].c;
            let c = if r[self.col].at & CONT != 0 { self.col - 1 } else { self.col };
            put_cup(out, self.row, c);
            Self::put_cells(out, &r[c..=c]);
        } else {
            put_cup(out, self.row, self.col);
        }
        put_sgr(out, &self.pen);
    }

    fn put_rows(out: &mut Vec<u8>, rows: &[Row]) {
        for (i, r) in rows.iter().enumerate() {
            let len = r.c.iter().rposition(|c| *c != BLANK).map_or(0, |p| p + 1);
            if len > 0 {
                put_cup(out, i, 0);
                Self::put_cells(out, &r.c[..len]);
            }
        }
        out.extend_from_slice(b"\x1b[0m");
    }

    /// Everything a blank terminal needs to look and behave like this one.
    pub fn repaint(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(16384);
        o.extend_from_slice(b"\x1b[?2026h\x1b[0m\x1b[r\x1b[H");
        for l in &self.scrollback {
            Self::put_cells(&mut o, l);
            o.extend_from_slice(b"\x1b[0m\x1b[K\r\n");
        }
        // Push the history off screen, then draw the screen itself.
        put_cup(&mut o, self.rows - 1, 0);
        for _ in 0..self.rows.min(self.scrollback.len()) {
            o.extend_from_slice(b"\r\n");
        }
        o.extend_from_slice(b"\x1b[H\x1b[2J");
        let (main, alt) = if self.alt { (&self.other, Some(&self.grid)) } else { (&self.grid, None) };
        Self::put_rows(&mut o, main);
        if let Some(a) = alt {
            if let Some(s) = self.saved[0] {
                put_cup(&mut o, s.row, s.col);
            }
            o.extend_from_slice(b"\x1b[?1049h");
            Self::put_rows(&mut o, a);
        }
        for (m, on) in &self.modes {
            let _ = write!(o, "\x1b[?{}{}", m, if *on { 'h' } else { 'l' });
        }
        for f in &self.kitty[self.alt as usize] {
            let _ = write!(o, "\x1b[>{f}u");
        }
        if self.other_keys != 0 {
            let _ = write!(o, "\x1b[>4;{}m", self.other_keys);
        }
        if self.cursor_style != 0 {
            let _ = write!(o, "\x1b[{} q", self.cursor_style);
        }
        if !self.title.is_empty() {
            o.extend_from_slice(b"\x1b]2;");
            o.extend_from_slice(&self.title);
            o.push(7);
        }
        if (self.top, self.bot) != (0, self.rows - 1) {
            let _ = write!(o, "\x1b[{};{}r", self.top + 1, self.bot + 1);
        }
        for (i, g) in self.gfx.iter().enumerate() {
            if *g {
                o.extend_from_slice(if i == 0 { b"\x1b(0" } else { b"\x1b)0" });
            }
        }
        if self.so {
            o.push(14);
        }
        if !self.autowrap {
            o.extend_from_slice(b"\x1b[?7l");
        }
        if self.insert {
            o.extend_from_slice(b"\x1b[4h");
        }
        self.put_cursor(&mut o);
        if self.origin {
            o.extend_from_slice(b"\x1b[?6h");
            put_cup(&mut o, self.row.saturating_sub(self.top), self.col);
        }
        o.extend_from_slice(if self.cursor_on { b"\x1b[?25h" } else { b"\x1b[?25l" });
        o.extend_from_slice(b"\x1b[?2026l");
        o
    }

    /// Undoes every mode a program left on, so a dropped session never wrecks the terminal.
    pub fn reset_sequence(&self) -> Vec<u8> {
        let mut o = Vec::new();
        if !self.at_ground() {
            o.push(0x18);
        }
        for f in &self.kitty[self.alt as usize] {
            let _ = f;
            o.extend_from_slice(b"\x1b[<u");
        }
        if self.alt {
            o.extend_from_slice(b"\x1b[?1049l");
            for _ in &self.kitty[0] {
                o.extend_from_slice(b"\x1b[<u");
            }
        }
        for (m, on) in &self.modes {
            if *on {
                let _ = write!(o, "\x1b[?{m}l");
            }
        }
        if self.other_keys != 0 {
            o.extend_from_slice(b"\x1b[>4m");
        }
        if (self.top, self.bot) != (0, self.rows - 1) {
            o.extend_from_slice(b"\x1b7\x1b[r\x1b8");
        }
        if self.link_open {
            o.extend_from_slice(b"\x1b]8;;\x1b\\");
        }
        if self.insert {
            o.extend_from_slice(b"\x1b[4l");
        }
        if self.cursor_style != 0 {
            o.extend_from_slice(b"\x1b[0 q");
        }
        o.extend_from_slice(b"\x1b[?2026l\x1b[?6l\x1b[?7h\x1b(B\x0f\x1b[0m\x1b[?25h");
        o
    }

    /// Plain-text dump used by the cross-implementation tests.
    pub fn dump(&self) -> String {
        let mut s = String::new();
        for r in &self.grid {
            for c in r.c.iter().filter(|c| c.at & CONT == 0) {
                s.push(char::from_u32(c.cp).unwrap_or(' '));
            }
            s.truncate(s.trim_end_matches(' ').len());
            s.push('\n');
        }
        let mut h = 0xcbf29ce484222325u64;
        for c in self.grid.iter().flat_map(|r| &r.c) {
            for v in [c.cp, c.fg, c.bg, c.at] {
                h = (h ^ v as u64).wrapping_mul(0x100000001b3);
            }
        }
        s + &format!("cursor {} {} wrap {} alt {} on {} title {} style {:016x}\n", self.row, self.col, self.wrap as u8, self.alt as u8, self.cursor_on as u8, String::from_utf8_lossy(&self.title), h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skipping_changes_nothing() {
        let mut r = 3u64;
        let mut rand = move |n: usize| {
            r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (r >> 33) as usize % n
        };
        let odd: [&[u8]; 14] = [b"\x1b[31m", b"\x1b[0;1;48;5;20m", b"\x1b[m\x1b[K", b"\x1b(0", b"\x1b(B", b"\x07", b"\x0e", b"\x0f", b"\x1b[4:3m", "\u{65e5}\u{672c}\u{e9}".as_bytes(), b"\t", b"\x1b]0;title\x07", b"\x1b[?2004h", b"\x1b[5;10r\x1b[r"];
        let mut skipped = 0;
        for round in 0..400 {
            let (cols, rows, hist) = (20 + rand(100), 2 + rand(40), rand(2) * rand(120));
            let (mut a, mut b) = (Vt::new(cols, rows, hist), Vt::new(cols, rows, hist));
            let kinds = if round % 3 == 0 { 14 } else { 11 };
            for _ in 0..3 {
                let mut d = vec![];
                while d.len() < 60_000 {
                    for _ in 0..rand(cols * 2) {
                        d.push(32 + rand(95) as u8);
                    }
                    if rand(4) == 0 {
                        d.extend_from_slice(odd[rand(kinds)]);
                    }
                    d.extend_from_slice(if rand(50) == 0 { b"\n" } else { b"\r\n" });
                    if kinds == 14 && rand(3) > 0 {
                        d.extend_from_slice(b"plain\r\n");
                    }
                }
                let cut = d.len() - rand(40);
                a.draw(&d[..cut]);
                a.draw(&d[cut..]);
                if let Skip::To(_) = b.skip(&d[..cut]) {
                    skipped += 1;
                }
                b = Vt::new(cols, rows, hist);
                b.feed(&d[..cut]);
                b.feed(&d[cut..]);
                let mut c = Vt::new(cols, rows, hist);
                c.draw(&d);
                for (x, y) in [(b.dump().into_bytes(), c.dump().into_bytes()), (b.repaint(), c.repaint())] {
                    let i = (0..x.len().max(y.len())).find(|&i| x.get(i) != y.get(i));
                    let show = |v: &[u8]| i.map(|i| String::from_utf8_lossy(&v[i.saturating_sub(60).min(v.len())..(i + 60).min(v.len())]).into_owned());
                    assert_eq!(show(&x), show(&y), "round {round}, {cols}x{rows}, history {hist}");
                }
            }
        }
        assert!(skipped > 300, "{skipped}");
    }
}
