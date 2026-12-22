//! The terminal at our end: keys, instant echo and the screen.
use crate::codec::{Decoder, Encoder};
use crate::cli::Opts;
use crate::link::*;
use crate::path::*;
use crate::predict::*;
use crate::streams::{Side, StartInfo};
use crate::sys::*;
use crate::vt::*;
use libc::*;

struct Screen {
    vt: Vt,
    fd: i32,
    out: Vec<u8>,
    shown: Option<Overlay>,
    /// Output being gathered until the program's frame is complete.
    batch: Vec<u8>,
    undo: Vec<u8>,
    batch_at: u64,
    banner: String,
    /// A message shown in the banner's place for a while.
    notice: String,
    notice_until: u64,
    cpr_ours: Vec<u32>, // how many program-issued cursor queries precede each of ours
}

impl Screen {
    fn cells(out: &mut Vec<u8>, cells: &[(usize, usize, Cell)]) {
        let mut next = (usize::MAX, 0);
        let mut last: Option<Cell> = None;
        for (r, c, cell) in cells {
            if cell.at & CONT != 0 {
                continue;
            }
            if (*r, *c) != next {
                put_cup(out, *r, *c);
            }
            if last.map_or(true, |l| !same_style(&l, cell)) {
                put_sgr(out, cell);
                last = Some(*cell);
            }
            put_cp(out, cell.cp);
            next = (*r, c + if cell.at & WIDECH != 0 { 2 } else { 1 });
        }
    }

    fn undo_overlay(&mut self) -> Vec<u8> {
        let mut o = vec![];
        if let Some(s) = self.shown.take() {
            let real: Vec<_> = s.cells.iter().filter(|(r, c, _)| *r < self.vt.rows && *c < self.vt.cols).map(|&(r, c, _)| {
                let c = if self.vt.grid[r].c[c].at & CONT != 0 { c - 1 } else { c };
                (r, c, self.vt.grid[r].c[c])
            }).collect();
            Self::cells(&mut o, &real);
            self.vt.put_cursor(&mut o);
        }
        o
    }

    fn tell(&mut self, text: String, now: u64) {
        self.notice = text;
        self.notice_until = now + 5_000_000;
    }

    fn feed(&mut self, d: &[u8], now: u64) {
        if self.batch.is_empty() {
            self.undo = self.undo_overlay();
            self.batch_at = now;
        }
        self.vt.feed(d);
        self.batch.extend_from_slice(d);
    }

    fn overlay(&self, p: &mut Predictor) -> Option<Overlay> {
        if !self.vt.can_overlay() {
            return None;
        }
        let mut ov = p.overlay(&self.vt);
        let spot = [0, self.vt.rows - 1].into_iter().find(|&r| r != self.vt.row && self.vt.grid[r].known);
        let text = if self.banner.is_empty() { &self.notice } else { &self.banner };
        if let Some(at) = spot.filter(|_| !text.is_empty()) {
            let o = ov.get_or_insert(Overlay { cells: vec![], cursor: (self.vt.row, self.vt.col) });
            let mut text: Vec<char> = format!(" {text} ").chars().collect();
            text.resize(self.vt.cols, ' ');
            let cells = text.iter().enumerate().map(|(i, c)| (at, i, Cell { cp: *c as u32, fg: IDX | 15, bg: IDX | 4, at: BOLD }));
            o.cells.splice(0..0, cells);
        }
        ov
    }

    /// Emits gathered output and refreshes the overlay as one atomic update.
    fn paint(&mut self, p: &mut Predictor, now: u64) {
        if !self.batch.is_empty() && (!self.vt.at_ground() || self.vt.sync) && now - self.batch_at < 50_000 && self.batch.len() < 1 << 18 {
            return;
        }
        let ov = self.overlay(p);
        let same = match (&ov, &self.shown) {
            (None, None) => true,
            (Some(a), Some(b)) => a.cursor == b.cursor && a.cells == b.cells,
            _ => false,
        };
        if self.batch.is_empty() && same {
            return;
        }
        let undo = if self.batch.is_empty() { self.undo_overlay() } else { std::mem::take(&mut self.undo) };
        let wrap = ov.is_some() || !undo.is_empty();
        if wrap {
            self.out.extend_from_slice(b"\x1b[?2026h");
            self.out.extend_from_slice(&undo);
            // Our own update brackets the program's; its markers would end ours early.
            let b = &self.batch;
            let mut i = 0;
            while i < b.len() {
                if b[i] == 0x1b && (b[i..].starts_with(b"\x1b[?2026h") || b[i..].starts_with(b"\x1b[?2026l")) {
                    i += 8;
                    continue;
                }
                self.out.push(b[i]);
                i += 1;
            }
        } else if self.out.is_empty() {
            std::mem::swap(&mut self.out, &mut self.batch);
        } else {
            self.out.extend_from_slice(&self.batch);
        }
        self.batch.clear();
        if let Some(o) = &ov {
            Self::cells(&mut self.out, &o.cells);
            put_cup(&mut self.out, o.cursor.0, o.cursor.1);
            put_sgr(&mut self.out, &self.vt.pen);
        }
        if wrap && !self.vt.sync {
            self.out.extend_from_slice(b"\x1b[?2026l");
        }
        self.shown = ov;
    }

    fn flush(&mut self) {
        while !self.out.is_empty() {
            match write_fd(self.fd, &self.out) {
                Io::N(n) if n == self.out.len() => self.out.clear(),
                Io::N(n) => drop(self.out.drain(..n)),
                _ => break,
            }
        }
    }
    fn ask_cursor(&mut self) {
        self.cpr_ours.push(self.vt.cpr_requests);
        self.vt.cpr_requests = 0;
        self.out.extend_from_slice(b"\x1b[6n");
    }
}

/// Splits what the terminal sends into keys.
enum Tok<'a> {
    Char(u32, &'a [u8]),
    Key(Kind, &'a [u8]),
    Neutral(&'a [u8]), // reports and releases that do not edit anything
    Motion(&'a [u8]),
    Click(&'a [u8]),
    Cursor(usize, usize, &'a [u8]),
}

fn next_token<'a>(b: &'a [u8], paste: &mut bool) -> (Tok<'a>, usize) {
    if *paste {
        let end = b.windows(6).position(|w| w == b"\x1b[201~").map(|p| p + 6);
        *paste = end.is_none();
        let n = end.unwrap_or(b.len());
        return (Tok::Key(Kind::Barrier, &b[..n]), n);
    }
    let c = b[0];
    if c == 0x1b && b.len() > 1 {
        if b[1] == b'[' || b[1] == b'O' {
            let mut n = 2;
            while n < b.len() && !(0x40..=0x7e).contains(&b[n]) {
                n += 1;
            }
            n = (n + 1).min(b.len());
            let s = &b[..n];
            let body = &s[2..n - 1];
            let t = match s[n - 1] {
                b'D' if body.is_empty() => Tok::Key(Kind::Left, s),
                b'C' if body.is_empty() => Tok::Key(Kind::Right, s),
                b'I' | b'O' if body.is_empty() && b[1] == b'[' => Tok::Neutral(s),
                b'M' | b'm' if body.first() == Some(&b'<') => {
                    let btn: u32 = std::str::from_utf8(&body[1..]).ok().and_then(|t| t.split(';').next()?.parse().ok()).unwrap_or(0);
                    if btn & 0x23 == 0x23 { Tok::Motion(s) } else if btn & 0x60 != 0 || s[n - 1] == b'm' { Tok::Neutral(s) } else { Tok::Click(s) }
                }
                b'R' if body.contains(&b';') && body[0] != b'?' => {
                    let mut it = body.split(|c| *c == b';').map(|x| std::str::from_utf8(x).ok().and_then(|x| x.parse::<usize>().ok()));
                    match (it.next().flatten(), it.next().flatten()) {
                        (Some(r), Some(c)) => Tok::Cursor(r, c, s),
                        _ => Tok::Neutral(s),
                    }
                }
                b'~' if body == b"200" => {
                    *paste = true;
                    let (_, m) = next_token(&b[n..], paste).len_only(b.len() > n);
                    return (Tok::Key(Kind::Barrier, &b[..n + m]), n + m);
                }
                b'c' | b'n' | b'y' | b't' if body.first().map_or(false, |x| !x.is_ascii_digit()) || s[n - 1] == b't' => Tok::Neutral(s),
                b'u' if body.first() == Some(&b'?') => Tok::Neutral(s),
                _ if body.windows(2).any(|w| w == b":3") => Tok::Neutral(s), // key release
                _ => Tok::Key(Kind::Barrier, s),
            };
            return (t, n);
        }
        if matches!(b[1], b']' | b'P' | b'_') {
            // A reply such as a colour report, ended by BEL or ST.
            let e = (2..b.len()).find(|&i| b[i] == 7 || (b[i] == b'\\' && b[i - 1] == 0x1b)).map_or(b.len(), |i| i + 1);
            return (Tok::Neutral(&b[..e]), e);
        }
        return (Tok::Key(Kind::Barrier, &b[..2]), 2);
    }
    if c == 0x7f {
        return (Tok::Key(Kind::Bs, &b[..1]), 1);
    }
    if c < 32 {
        return (Tok::Key(Kind::Barrier, &b[..1]), 1);
    }
    let n = if c < 0x80 { 1 } else if c < 0xE0 { 2 } else if c < 0xF0 { 3 } else { 4 }.min(b.len());
    match std::str::from_utf8(&b[..n]).ok().and_then(|s| s.chars().next()) {
        Some(ch) if width(ch as u32) > 0 => (Tok::Char(ch as u32, &b[..n]), n),
        _ => (Tok::Key(Kind::Barrier, &b[..n]), n),
    }
}
trait LenOnly {
    fn len_only(self, any: bool) -> ((), usize);
}
impl LenOnly for (Tok<'_>, usize) {
    fn len_only(self, any: bool) -> ((), usize) {
        ((), if any { self.1 } else { 0 })
    }
}

struct Input {
    enc: Encoder,
    motion: Option<Vec<u8>>,
    motion_at: u64,
    paste: bool,
    line_start: bool,
    /// The escape character (~), and whether it is being held back until we see what follows it.
    escape: Option<u8>,
    tilde: bool,
    act: Option<Act>,
    /// Keys wait for a clock tick (--hide-typing).
    hide: bool,
    held: Vec<u8>,
    tick: u64,
    chaff_until: u64,
}

/// What a key after the escape character asks for.
#[derive(PartialEq)]
enum Act {
    Quit,
    Suspend,
    Forwards,
    Help,
}

/// Queues input bytes, compressing anything as large as a paste.
fn send_bytes(l: &mut Link, enc: &mut Encoder, mut d: &[u8]) -> u64 {
    let mut idx = 0;
    while !d.is_empty() {
        if d.len() <= 40 {
            return l.push(K_RAW, d.to_vec());
        }
        let (n, body) = enc.encode(d, MAX_BODY, false);
        idx = l.push(K_OUT, body);
        d = &d[n..];
    }
    idx
}

impl Input {
    fn handle(&mut self, b: &[u8], l: &mut Link, p: &mut Predictor, s: &mut Screen, now: u64) {
        let mut i = 0;
        let mut run: Vec<u8> = vec![]; // consecutive tokens leave in one frame
        while i < b.len() {
            if b.len() - i == 0 {
                break;
            }
            let (t, n) = next_token(&b[i..], &mut self.paste);
            i += n;
            if let Tok::Cursor(r, c, raw) = &t {
                if s.cpr_ours.first() == Some(&0) {
                    s.cpr_ours.remove(0);
                    if s.cpr_ours.is_empty() && s.batch.is_empty() && s.vt.at_ground() {
                        s.vt.align(r - 1.min(*r), c - 1.min(*c));
                    }
                    continue;
                }
                if let Some(k) = s.cpr_ours.first_mut() {
                    *k -= 1;
                } else {
                    s.vt.cpr_requests = s.vt.cpr_requests.saturating_sub(1);
                }
                run.extend_from_slice(raw);
                continue;
            }
            if let Tok::Motion(m) = &t {
                // Only the latest pointer position matters; 30 a second is plenty.
                if self.motion.is_none() {
                    self.motion_at = now + 33_000;
                }
                self.motion = Some(m.to_vec());
                continue;
            }
            if let Some(m) = self.motion.take() {
                run.extend_from_slice(&m);
            }
            let (kind, raw) = match &t {
                Tok::Char(c, r) => (Some(Kind::Ch(*c)), *r),
                Tok::Key(k, r) => (Some(*k), *r),
                Tok::Click(r) => (Some(Kind::Barrier), *r),
                Tok::Neutral(r) => (None, *r),
                _ => unreachable!(),
            };
            let was = std::mem::take(&mut self.tilde);
            if was && kind.is_some() {
                self.act = match raw {
                    b"." => Some(Act::Quit),
                    b"\x1a" => Some(Act::Suspend),
                    b"#" => Some(Act::Forwards),
                    b"?" => Some(Act::Help),
                    _ => None,
                };
                if self.act.is_some() {
                    self.line_start = true;
                    return;
                }
                let e = self.escape.unwrap_or(b'~');
                if raw != [e] {
                    let idx = send_bytes(l, &mut self.enc, &[e]);
                    p.key(Kind::Ch(e as u32), idx, now, &s.vt);
                }
            } else if self.line_start && self.escape.map_or(false, |e| raw == [e]) {
                self.tilde = true;
                self.line_start = false;
                continue;
            } else if was {
                self.tilde = true; // a report from the terminal came in between
            }
            if kind.is_some() {
                self.line_start = raw == b"\r";
            }
            if raw[0] == 0x1b && (raw.len() == 1 || raw.starts_with(b"\x1b[27")) || matches!(t, Tok::Click(_)) {
                p.distrust();
            }
            run.extend_from_slice(raw);
            if let Some(k) = kind {
                // Frame boundaries follow keys, so acknowledgements say which key has landed.
                let idx = send_bytes(l, &mut self.enc, &run);
                run.clear();
                p.key(k, idx, now, &s.vt);
            }
        }
        if !run.is_empty() {
            send_bytes(l, &mut self.enc, &run);
        }
    }
}

/// Terminal type and such, as options for the server.
pub fn describe(o: &Opts, cols: usize, rows: usize) -> String {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let mut a = format!(" --size {cols}x{rows} --ports {} --term {}", o.ports, safe(&env("TERM")));
    if fast_aes() {
        a += " --aes";
    }
    for (f, k) in [("--colorterm", "COLORTERM"), ("--term-program", "TERM_PROGRAM"), ("--term-version", "TERM_PROGRAM_VERSION"), ("--lang", "LANG")] {
        if !env(k).is_empty() {
            a += &format!(" {f} {}", safe(&env(k)));
        }
    }
    a
}

/// Keeps only characters no shell treats specially. (fish and POSIX shells disagree about
/// backslashes inside quotes, so nothing that needs nested quoting is ever sent.)
pub fn safe(s: &str) -> String {
    let t: String = s.chars().filter(|c| c.is_ascii_alphanumeric() || "._:@+-".contains(*c)).collect();
    if t.is_empty() { "-".into() } else { t }
}

fn size_frame(cols: usize, rows: usize) -> Vec<u8> {
    let mut z = vec![];
    put_varint(&mut z, cols as u64);
    put_varint(&mut z, rows as u64);
    z
}

/// The interactive session. `side` carries the forwardings, if any were asked for.
pub fn run(o: &Opts, start: &StartInfo, mut path: Path, mut side: Option<Side>) -> Result<i32, String> {
    let Some(tio) = get_termios(0) else { return Err("standard input is not a terminal".into()) };
    let (cols, rows) = term_size(0);
    let sig = signals(&[SIGWINCH, SIGHUP, SIGTERM]);
    // A private descriptor for output, so that O_NONBLOCK does not leak into the parent shell.
    let tty = unsafe {
        let name = ttyname(1);
        if name.is_null() { -1 } else { open(name, O_WRONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC) }
    };
    set_raw(0, &tio);
    let mut now = now();
    let mut s = Screen { vt: Vt::new(cols, rows, 0), fd: if tty < 0 { 1 } else { tty }, out: vec![], shown: None, batch: vec![], undo: vec![], batch_at: 0, banner: String::new(), notice: String::new(), notice_until: 0, cpr_ours: vec![] };
    let mut p = Predictor::new(o.predict);
    let mut l = Link::new(&start.lanes[0].1, start.aes, false, now);
    l.uniform = o.hide_typing;
    let mut dec = Decoder::new();
    let mut inp = Input { enc: Encoder::new(), motion: None, motion_at: 0, paste: false, line_start: true, escape: o.escape, tilde: false, act: None, hide: o.hide_typing, held: vec![], tick: 0, chaff_until: 0 };
    let mut code: Option<Result<i32, String>> = None;
    let mut lost = false; // our own terminal went away
    l.push(K_SIZE, size_frame(cols, rows));
    let mut held = start.held;
    s.ask_cursor();
    s.flush();
    let mut buf = vec![0u8; 65536];
    let mut raw = vec![]; // decoded but not drawn yet
    let mut early: Vec<u8> = vec![]; // output is held until the cursor position is known
    let mut cpr_wait = now + 700_000;
    let mut banner_at = u64::MAX;

    while code.is_none() {
        // ---- timers
        let mut wake = path.deadline(&l, now).min(p.deadline(now)).min(banner_at);
        if inp.motion.is_some() {
            wake = wake.min(inp.motion_at);
        }
        if !inp.held.is_empty() || now < inp.chaff_until {
            wake = wake.min(inp.tick);
        }
        if !s.batch.is_empty() {
            wake = wake.min(s.batch_at + 50_000);
        }
        if !s.notice.is_empty() {
            wake = wake.min(s.notice_until);
        }
        if !s.cpr_ours.is_empty() {
            wake = wake.min(now + 50_000);
        }
        let mut f = vec![pfd(0, POLLIN), pfd(sig, POLLIN), pfd(if s.out.is_empty() { -1 } else { s.fd }, POLLOUT)];
        f.extend(path.fds());
        if let Some(x) = side.as_mut() {
            wake = wake.min(x.watch(&mut f, now));
        }
        poll_until(&mut f, wake);
        now = crate::sys::now();

        // ---- signals
        if f[1].revents != 0 {
            let mut b = [0; 16];
            if let Io::N(n) = read_fd(sig, &mut b) {
                for &x in &b[..n] {
                    if x as i32 == SIGWINCH {
                        let (c, r) = term_size(0);
                        s.undo_overlay();
                        s.vt.resize(c, r);
                        let idx = l.push(K_SIZE, size_frame(c, r));
                        p.key(Kind::Barrier, idx, now, &s.vt);
                        s.ask_cursor();
                    } else {
                        // The terminal is gone. The server keeps the session only if it is busy.
                        l.push(K_HANGUP, vec![]);
                        (code, lost) = (Some(Ok(129)), true);
                    }
                }
            }
        }

        // ---- network
        path.receive(&mut l, now);
        let mut output = false;
        while s.out.len() < 1 << 20 {
            // Everything that has arrived is drawn in one go, except what must happen in between.
            let next = l.pop();
            if !raw.is_empty() && (raw.len() > 1 << 20 || !matches!(next, Some((K_OUT | K_RAW, _)))) {
                if !s.cpr_ours.is_empty() && now <= cpr_wait {
                    early.append(&mut raw);
                } else {
                    if early.is_empty() {
                        s.feed(&raw, now);
                    } else {
                        early.append(&mut raw);
                        s.feed(&early, now);
                        early.clear();
                    }
                    raw.clear();
                    s.paint(&mut p, now);
                    output = true;
                }
            }
            let Some((k, body)) = next else { break };
            match k {
                K_RAW => raw.extend_from_slice(&body),
                K_OUT => {
                    if dec.decode(&body, &mut raw).is_none() {
                        code = Some(Err("corrupt stream".into()));
                        break;
                    }
                }
                K_STATE if !body.is_empty() => {
                    let mut at = 1;
                    p.state(body[0], get_varint(&body, &mut at).unwrap_or(0));
                }
                K_EXIT => code = Some(Ok(body.first().copied().unwrap_or(0) as i32)),
                _ => {}
            }
        }
        if let Some(b) = l.peer_bye {
            code = code.or(Some(match b {
                1 => Err("this session was attached from somewhere else".into()),
                _ => Err("the session was ended".into()),
            }));
        }

        // ---- keyboard
        if f[0].revents != 0 {
            match read_fd(0, &mut buf) {
                Io::N(n) if inp.hide => inp.held.extend_from_slice(&buf[..n]),
                Io::N(n) => inp.handle(&buf[..n], &mut l, &mut p, &mut s, now),
                Io::Again => {}
                Io::Closed => {
                    l.push(K_HANGUP, vec![]);
                    (code, lost) = (Some(Ok(129)), true);
                }
            }
        }
        if inp.hide && now >= inp.tick {
            // Keys leave on a steady clock that keeps ticking for a while after the last one, so
            // that packet times do not tell when, or how many, keys were pressed.
            if !inp.held.is_empty() {
                let b = std::mem::take(&mut inp.held);
                inp.handle(&b, &mut l, &mut p, &mut s, now);
                let mut x = [0; 2];
                random(&mut x);
                inp.chaff_until = now + 1_000_000 + u16::from_le_bytes(x) as u64 * 16;
            } else if now < inp.chaff_until {
                l.push(K_FILLER, vec![]);
            }
            inp.tick = now + 20_000;
        }
        match inp.act.take() {
            Some(Act::Quit) => {
                l.push(K_HANGUP, vec![]);
                code = Some(Err("disconnected".into()));
            }
            Some(Act::Help) => {
                let e = o.escape.unwrap_or(b'~') as char;
                s.tell(format!("{e}. quit   {e}^Z suspend   {e}# forwarded connections   {e}{e} type {e}"), now);
            }
            Some(Act::Forwards) => s.tell(side.as_ref().map_or("nothing is forwarded".into(), |x| format!("{} forwarded connections are open", x.mux.forwards())), now),
            Some(Act::Suspend) => {
                let undo = s.undo_overlay();
                s.out.extend_from_slice(&undo);
                let r = s.vt.reset_sequence();
                s.out.extend_from_slice(&r);
                s.out.extend_from_slice(b"\r\n");
                s.flush();
                unsafe {
                    tcsetattr(0, TCSADRAIN, &tio);
                    kill(getpid(), SIGTSTP);
                }
                // Back again. What the screen should show is the server's to say.
                set_raw(0, &tio);
                now = crate::sys::now();
                let (c, r) = term_size(0);
                s.vt = Vt::new(c, r, 0);
                (s.batch, s.shown, s.cpr_ours) = (vec![], None, vec![]);
                l.push(K_SIZE, size_frame(c, r));
                let idx = l.push(K_REDRAW, vec![]);
                p.key(Kind::Barrier, idx, now, &s.vt);
                s.ask_cursor();
                cpr_wait = now + 700_000;
            }
            None => {}
        }
        if inp.motion.is_some() && now >= inp.motion_at {
            let m = inp.motion.take().unwrap();
            send_bytes(&mut l, &mut inp.enc, &m);
        }
        if !early.is_empty() && (s.cpr_ours.is_empty() || now > cpr_wait) {
            if s.vt.row == 0 && !s.cpr_ours.is_empty() {
                // The terminal does not report its cursor: start from a clean screen instead.
                s.cpr_ours.clear();
                let nl = vec![b'\n'; s.vt.rows];
                s.out.extend_from_slice(&nl);
                s.feed(b"\x1b[H\x1b[2J", now);
            }
            let e = std::mem::take(&mut early);
            s.feed(&e, now);
            output = true;
        }

        // ---- liveness
        if let Err(e) = path.tend(&mut l, now) {
            code = code.or(Some(Err(e)));
        }
        s.banner = if !path.stuck() {
            String::new()
        } else if !path.connected {
            format!("mrg: no reply yet{}. Enter ~ . quits", if o.via == "udp" { " over UDP" } else { "" })
        } else {
            format!("mrg: no contact for {} s, reconnecting. Typed keys are kept. Enter ~ . quits", path.quiet / 1_000_000)
        };
        banner_at = if path.stuck() { now + 1_000_000 - path.quiet % 1_000_000 } else { u64::MAX };
        if now >= s.notice_until {
            s.notice.clear();
        }

        p.update(&s.vt, l.una, now, output);
        s.paint(&mut p, now);
        s.flush();
        l.hold_back(s.out.len() > 1 << 18);
        path.send(&mut l, now);
        if let Some(x) = side.as_mut() {
            if let Err(e) = x.step(&f, now) {
                if held {
                    l.push(K_HANGUP, vec![]);
                    code = code.or(Some(Err(e.clone())));
                }
                s.tell(format!("mrg: forwarding has stopped: {e}"), now);
                side = None;
            } else if let Some(e) = x.mux.fatal.take() {
                l.push(K_HANGUP, vec![]);
                code = code.or(Some(Err(e)));
            } else if held && x.mux.ready() {
                l.push(K_GO, vec![]);
                held = false;
            } else if !x.mux.log.is_empty() {
                let t = x.mux.log.drain(..).collect::<Vec<_>>().join("; ");
                s.tell(format!("mrg: {t}"), now);
            }
        }
    }

    // ---- leave the terminal as it was found
    if !early.is_empty() {
        s.feed(&early, now);
    }
    let undo = if s.batch.is_empty() { s.undo_overlay() } else { std::mem::take(&mut s.undo) };
    s.out.extend_from_slice(&undo);
    let b = std::mem::take(&mut s.batch);
    s.out.extend_from_slice(&b);
    let r = s.vt.reset_sequence();
    s.out.extend_from_slice(&r);
    let mut code = code.unwrap();
    if s.vt.col != 0 && code.is_err() {
        s.out.extend_from_slice(b"\r\n");
    }
    let end = crate::sys::now() + 400_000;
    l.force_ack();
    let hangup = lost || code.is_err();
    loop {
        now = crate::sys::now();
        s.flush();
        path.send(&mut l, now);
        if now > end || (s.out.is_empty() && (!hangup || l.idle())) {
            break;
        }
        let mut f = vec![pfd(if s.out.is_empty() { -1 } else { s.fd }, POLLOUT)];
        f.extend(path.fds());
        poll_until(&mut f, (now + 20_000).min(end));
        path.receive(&mut l, now);
    }
    unsafe {
        tcsetattr(0, TCSADRAIN, &tio);
    }
    if let Some(f) = &o.stats {
        let _ = std::fs::write(f, format!("{{\"srtt_ms\":{:.2},\"echo_ms\":{:.2},\"loss\":{:.4},\"sent\":{},\"packets\":{},\"retransmits\":{},\"predicted\":{},\"correct\":{},\"wrong\":{},\"relay\":{}}}\n", l.srtt / 1e3, p.echo_us / 1e3, l.loss, l.sent_bytes, l.sent_packets, l.retransmits, p.shown, p.correct, p.wrong, path.on_relay));
    }
    if let Err(e) = &mut code {
        *e = format!("{e} ({})", o.host);
    }
    if let Some(x) = side.as_mut() {
        // As with ssh, connections still open through a forwarding are not cut off.
        if !hangup {
            for s in [SIGHUP, SIGTERM] {
                unsafe { signal(s, SIG_DFL) };
            }
            x.drain();
        }
        x.bye();
    }
    code
}
