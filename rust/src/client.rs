use crate::codec::{Decoder, Encoder};
use crate::link::*;
use crate::predict::*;
use crate::sys::*;
use crate::vt::*;
use libc::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};

pub struct Opts {
    pub ssh: Vec<String>,
    pub host: String,
    pub command: Vec<String>,
    pub ports: String,
    pub predict: Mode,
    pub via: String,
    pub remote: String,
    pub attach: Option<String>,
    pub stats: Option<String>,
}

pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Keeps only characters no shell treats specially. (fish and POSIX shells disagree about
/// backslashes inside quotes, so nothing that needs nested quoting is ever sent.)
pub fn safe(s: &str) -> String {
    let t: String = s.chars().filter(|c| c.is_ascii_alphanumeric() || "._:@+-".contains(*c)).collect();
    if t.is_empty() { "-".into() } else { t }
}

/// The remote command line, wrapped so that any login shell can run it.
pub fn remote_cmd(remote: &str, args: &str) -> String {
    let script = format!("PATH=\"$HOME/.local/bin:$HOME/bin:/usr/local/bin:$PATH\"; export PATH; exec {remote} {args}");
    format!("exec sh -c {}", quote(&script))
}

pub fn ssh_cmd(o: &Opts, batch: bool, remote: &str) -> Command {
    let mut c = Command::new(&o.ssh[0]);
    c.args(&o.ssh[1..]).arg("-T");
    if batch {
        c.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]);
    }
    c.arg(&o.host).arg("--").arg(remote);
    c
}

struct Start {
    port: u16,
    key: [u8; 32],
    ip: String,
    others: u32,
}

fn bootstrap(o: &Opts, cols: usize, rows: usize) -> Result<Start, String> {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let mut a = match &o.attach {
        Some(n) => format!("server attach {}", safe(if n.is_empty() { "-" } else { n })),
        None => "server new".into(),
    };
    a += &format!(" --size {cols}x{rows} --ports {} --term {}", o.ports, safe(&env("TERM")));
    for (f, k) in [("--colorterm", "COLORTERM"), ("--term-program", "TERM_PROGRAM"), ("--term-version", "TERM_PROGRAM_VERSION"), ("--lang", "LANG")] {
        if !env(k).is_empty() {
            a += &format!(" {f} {}", safe(&env(k)));
        }
    }
    if !o.command.is_empty() {
        a += &format!(" -- {}", o.command.join(" ").bytes().map(|b| format!("{b:02x}")).collect::<String>());
    }
    let mut child = ssh_cmd(o, false, &remote_cmd(&o.remote, &a)).stdin(Stdio::null()).stdout(Stdio::piped()).spawn().map_err(|e| format!("cannot run {}: {e}", o.ssh[0]))?;
    let mut rd = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while rd.read_line(&mut line).unwrap_or(0) > 0 {
        if let Some(r) = line.trim().strip_prefix("MIRAGE1 ") {
            let f: Vec<&str> = r.split(' ').collect();
            if f.len() >= 4 && f[1].len() == 64 {
                let mut key = [0; 32];
                for i in 0..32 {
                    key[i] = u8::from_str_radix(&f[1][2 * i..2 * i + 2], 16).map_err(|_| "bad key from server")?;
                }
                // ssh exits by itself; reap it without making the user wait.
                std::thread::spawn(move || drop(child.wait()));
                return Ok(Start { port: f[0].parse().map_err(|_| "bad port from server")?, key, ip: f[2].into(), others: f[3].parse().unwrap_or(0) });
            }
        }
        line.clear();
    }
    match child.wait().ok().and_then(|s| s.code()) {
        Some(127) => Err(format!("mirage is not installed on {}. Install it with: mirage install {}", o.host, o.host)),
        Some(255) => Err("ssh could not connect".into()),
        _ => Err("the server did not start".into()),
    }
}

/// The address ssh would connect to, after ~/.ssh/config.
fn ssh_hostname(ssh: &[String], host: &str) -> String {
    let out = Command::new(&ssh[0]).args(&ssh[1..]).arg("-G").arg(host).stderr(Stdio::null()).output();
    let text = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    text.lines().find_map(|l| l.strip_prefix("hostname ")).unwrap_or(host.rsplit('@').next().unwrap()).into()
}

/// Datagrams carried over an ssh connection, for networks that block UDP.
struct Relay {
    child: Child,
    rfd: i32,
    wfd: i32,
    rbuf: Vec<u8>,
    wbuf: Vec<u8>,
    born: u64,
}
impl Relay {
    fn start(o: &Opts, port: u16, now: u64) -> Option<Relay> {
        use std::os::fd::AsRawFd;
        let child = ssh_cmd(o, true, &remote_cmd(&o.remote, &format!("relay {port}"))).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        let (r, w) = (child.stdout.as_ref()?.as_raw_fd(), child.stdin.as_ref()?.as_raw_fd());
        nonblock(r);
        nonblock(w);
        Some(Relay { child, rfd: r, wfd: w, rbuf: vec![], wbuf: vec![], born: now })
    }
    fn send(&mut self, d: &[u8]) {
        if self.wbuf.len() < 65536 {
            self.wbuf.extend_from_slice(&(d.len() as u16).to_le_bytes());
            self.wbuf.extend_from_slice(d);
        }
        self.flush();
    }
    fn flush(&mut self) {
        while !self.wbuf.is_empty() {
            match write_fd(self.wfd, &self.wbuf) {
                Io::N(n) => drop(self.wbuf.drain(..n)),
                _ => break,
            }
        }
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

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
        if let Some(at) = spot.filter(|_| !self.banner.is_empty()) {
            let o = ov.get_or_insert(Overlay { cells: vec![], cursor: (self.vt.row, self.vt.col) });
            let mut text: Vec<char> = format!(" {} ", self.banner).chars().collect();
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
    tilde: bool,
    quit: bool,
}

/// Queues input bytes, compressing anything as large as a paste.
fn send_bytes(l: &mut Link, enc: &mut Encoder, mut d: &[u8]) -> u64 {
    let mut idx = 0;
    while !d.is_empty() {
        if d.len() <= 40 {
            return l.push(K_RAW, d.to_vec());
        }
        let (n, body) = enc.encode(d, MAX_BODY);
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
            if self.tilde && raw == b"." {
                self.quit = true;
                return;
            }
            self.tilde = self.line_start && raw == b"~";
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

pub fn run(o: &Opts) -> Result<i32, String> {
    let Some(tio) = get_termios(0) else { return Err("standard input is not a terminal".into()) };
    let (cols, rows) = term_size(0);
    let direct = o.via != "ssh";
    let mut udp = Udp::bind(0, 0).ok_or("cannot open a UDP socket")?.0;
    // Look the host up while ssh connects. Some resolvers take seconds over a short name, so this
    // only ever adds addresses to try: the server reports its own.
    let (tx, looked_up) = std::sync::mpsc::channel();
    if direct {
        let (ssh, host, v6) = (o.ssh.clone(), o.host.clone(), udp.v6);
        std::thread::spawn(move || tx.send(Udp::lookup(v6, &ssh_hostname(&ssh, &host), 0)));
    }
    let begun = now();
    let st = bootstrap(o, cols, rows)?;
    if st.others > 0 && o.attach.is_none() {
        eprintln!("mirage: {} detached session{} on {}: mirage attach {}", st.others, if st.others == 1 { "" } else { "s" }, o.host, o.host);
    }
    let mut addrs: Vec<Addr> = if direct { st.ip.split(',').filter(|h| *h != "-").flat_map(|h| udp.resolve(h, st.port)).collect() } else { vec![] };
    let mut looking = direct;
    let add = |addrs: &mut Vec<Addr>, wait: u64| {
        match looked_up.recv_timeout(std::time::Duration::from_micros(wait)) {
            Ok(v) => {
                for mut a in v {
                    a.set_port(st.port);
                    if !addrs.iter().any(|x| x.same(&a)) {
                        addrs.push(a);
                    }
                }
                false
            }
            Err(e) => e == std::sync::mpsc::RecvTimeoutError::Timeout,
        }
    };
    if looking {
        let wait = if addrs.is_empty() { 8_000_000 } else { 0 };
        looking = add(&mut addrs, wait);
    }

    let sig = signals(&[SIGWINCH, SIGHUP, SIGTERM]);
    // A private descriptor for output, so that O_NONBLOCK does not leak into the parent shell.
    let tty = unsafe {
        let name = ttyname(1);
        if name.is_null() { -1 } else { open(name, O_WRONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC) }
    };
    set_raw(0, &tio);
    let mut now = now();
    let t0 = now;
    let mut s = Screen { vt: Vt::new(cols, rows, 0), fd: if tty < 0 { 1 } else { tty }, out: vec![], shown: None, batch: vec![], undo: vec![], batch_at: 0, banner: String::new(), cpr_ours: vec![] };
    let mut p = Predictor::new(o.predict);
    let mut l = Link::new(&st.key, false, now);
    let mut dec = Decoder::new();
    let mut inp = Input { enc: Encoder::new(), motion: None, motion_at: 0, paste: false, line_start: true, tilde: false, quit: false };
    let mut relay: Option<Relay> = None;
    let mut relay_next = if direct { t0 + ((t0 - begun) / 3).clamp(600_000, 2_500_000) } else { t0 };
    let mut on_relay = !direct;
    let mut connected = false;
    let mut rebind_at = 0;
    let mut ping_at = now + 20_000_000;
    let mut banner_at = u64::MAX;
    let mut waiting_from = None; // since when something of ours has been unanswered
    let mut code: Option<Result<i32, String>> = None;
    let mut size = vec![];
    put_varint(&mut size, cols as u64);
    put_varint(&mut size, rows as u64);
    l.push(K_SIZE, size);
    s.ask_cursor();
    s.flush();
    let mut buf = vec![0u8; 65536];
    let mut raw = vec![];
    let mut early: Vec<u8> = vec![]; // output is held until the cursor position is known
    let cpr_wait = now + 700_000;

    while code.is_none() {
        // ---- timers
        let mut wake = l.deadline(now).min(p.deadline(now)).min(ping_at).min(banner_at);
        if looking && !connected {
            looking = add(&mut addrs, 0);
            wake = wake.min(now + 50_000);
        }
        if inp.motion.is_some() {
            wake = wake.min(inp.motion_at);
        }
        if !s.batch.is_empty() {
            wake = wake.min(s.batch_at + 50_000);
        }
        if !connected || on_relay {
            wake = wake.min(relay_next);
        }
        if let Some(t) = waiting_from.filter(|_| banner_at == u64::MAX) {
            wake = wake.min(l.heard.max(t) + 3_001_000);
        }
        if !s.cpr_ours.is_empty() {
            wake = wake.min(now + 50_000);
        }
        let (rr, rw) = relay.as_ref().map_or((-1, -1), |r| (r.rfd, if r.wbuf.is_empty() { -1 } else { r.wfd }));
        let mut f = [pfd(0, POLLIN), pfd(udp.fd, POLLIN), pfd(sig, POLLIN), pfd(if s.out.is_empty() { -1 } else { s.fd }, POLLOUT), pfd(rr, POLLIN), pfd(rw, POLLOUT)];
        poll_until(&mut f, wake);
        now = crate::sys::now();

        // ---- signals
        if f[2].revents != 0 {
            let mut b = [0; 16];
            if let Io::N(n) = read_fd(sig, &mut b) {
                for &x in &b[..n] {
                    if x as i32 == SIGWINCH {
                        let (c, r) = term_size(0);
                        s.undo_overlay();
                        s.vt.resize(c, r);
                        let mut z = vec![];
                        put_varint(&mut z, c as u64);
                        put_varint(&mut z, r as u64);
                        let idx = l.push(K_SIZE, z);
                        p.key(Kind::Barrier, idx, now, &s.vt);
                        s.ask_cursor();
                    } else {
                        // The terminal is gone. The server keeps the session only if it is busy.
                        l.push(K_HANGUP, vec![]);
                        code = Some(Ok(129));
                    }
                }
            }
        }

        // ---- network
        let mut got: Vec<(Vec<u8>, Option<Addr>)> = vec![];
        if f[1].revents != 0 {
            while got.len() < 256 {
                let Some((n, a)) = udp.recv(&mut buf) else { break };
                got.push((buf[..n].to_vec(), Some(a)));
            }
        }
        if let Some(r) = relay.as_mut().filter(|_| f[4].revents != 0) {
            match read_fd(r.rfd, &mut buf) {
                Io::N(n) => r.rbuf.extend_from_slice(&buf[..n]),
                Io::Again => {}
                Io::Closed => {
                    relay = None;
                    relay_next = now + 2_000_000;
                }
            }
        }
        if let Some(r) = relay.as_mut() {
            while r.rbuf.len() >= 2 {
                let n = u16::from_le_bytes([r.rbuf[0], r.rbuf[1]]) as usize;
                if r.rbuf.len() < n + 2 {
                    break;
                }
                got.push((r.rbuf[2..n + 2].to_vec(), None));
                r.rbuf.drain(..n + 2);
            }
            r.flush();
        }
        for (mut d, from) in got {
            if l.receive(&mut d, now) == Some(true) {
                connected = true;
                on_relay = from.is_none();
                if let Some(a) = from {
                    // Keep to the path that answered.
                    addrs.retain(|x| !x.same(&a));
                    addrs.insert(0, a);
                }
            }
        }
        let mut output = false;
        while s.out.len() < 1 << 19 {
            let Some((k, body)) = l.pop() else { break };
            match k {
                K_OUT | K_RAW => {
                    raw.clear();
                    if k == K_RAW {
                        raw.extend_from_slice(&body);
                    } else if dec.decode(&body, &mut raw).is_none() {
                        code = Some(Err("corrupt stream".into()));
                        break;
                    }
                    if !s.cpr_ours.is_empty() && !connected_screen(&s, now, cpr_wait) {
                        early.extend_from_slice(&raw);
                    } else {
                        early.append(&mut raw);
                        s.feed(&early, now);
                        early.clear();
                        s.paint(&mut p, now);
                        output = true;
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
                Io::N(n) => inp.handle(&buf[..n], &mut l, &mut p, &mut s, now),
                Io::Again => {}
                Io::Closed => {
                    l.push(K_HANGUP, vec![]);
                    code = Some(Ok(129));
                }
            }
            if inp.quit {
                l.push(K_HANGUP, vec![]);
                code = Some(Err("disconnected".into()));
            }
        }
        if inp.motion.is_some() && now >= inp.motion_at {
            let m = inp.motion.take().unwrap();
            send_bytes(&mut l, &mut inp.enc, &m);
        }
        if !early.is_empty() && connected_screen(&s, now, cpr_wait) {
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
        if l.idle() && now >= ping_at {
            l.ping = true;
        }
        if l.sent_packets > 0 && now < ping_at.saturating_sub(20_000_000) {
            ping_at = now + 20_000_000;
        }
        waiting_from = if l.waiting() { waiting_from.or(Some(now)) } else { None };
        let quiet = waiting_from.map_or(0, |t| now - l.heard.max(t));
        let stuck = quiet > 3_000_000;
        s.banner = if !stuck {
            String::new()
        } else if !connected {
            format!("mirage: no reply over UDP{}. Enter ~ . quits", if o.via == "udp" { "" } else { ", connecting through ssh" })
        } else {
            format!("mirage: no contact for {} s, reconnecting. Typed keys are kept. Enter ~ . quits", quiet / 1_000_000)
        };
        banner_at = if stuck { now + 1_000_000 - quiet % 1_000_000 } else { u64::MAX };
        if stuck && now > rebind_at {
            // A new local port gets past dead NAT entries and changed networks.
            if let Some((u, _)) = Udp::bind(0, 0) {
                udp = u;
            }
            rebind_at = now + 5_000_000;
        }
        let want_relay = o.via != "udp" && (on_relay || !connected || quiet > 10_000_000);
        if want_relay && relay.is_none() && now >= relay_next && (!connected || on_relay || stuck) {
            relay = Relay::start(o, st.port, now);
            relay_next = now + 15_000_000;
        } else if relay.as_ref().map_or(false, |r| connected && !on_relay && now - r.born > 5_000_000) {
            relay = None;
        }

        p.update(&s.vt, l.una, now, output);
        s.paint(&mut p, now);
        s.flush();
        l.hold_back(s.out.len() > 1 << 18);
        pump(&mut l, &udp, &addrs, connected && !stuck, &mut relay, on_relay, now);
        if !connected && now - t0 > 25_000_000 {
            code = Some(Err(format!("no reply from the server. UDP port {} may be blocked{}", st.port, if o.via == "udp" { "; without --via udp it would use ssh" } else { ", and the ssh fallback failed too" })));
        }
        if l.sent_packets > 0 && l.idle() && ping_at < now {
            ping_at = now + 20_000_000;
        }
    }

    // ---- leave the terminal as it was found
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
    let hangup = !matches!(code, Ok(c) if c != 129);
    loop {
        now = crate::sys::now();
        s.flush();
        pump(&mut l, &udp, &addrs, connected, &mut relay, on_relay, now);
        if now > end || (s.out.is_empty() && (!hangup || l.idle())) {
            break;
        }
        poll_until(&mut [pfd(udp.fd, POLLIN), pfd(if s.out.is_empty() { -1 } else { s.fd }, POLLOUT)], (now + 20_000).min(end));
        while let Some((n, _)) = udp.recv(&mut buf) {
            l.receive(&mut buf[..n], now);
        }
    }
    unsafe {
        tcsetattr(0, TCSADRAIN, &tio);
    }
    if let Some(f) = &o.stats {
        let _ = std::fs::write(f, format!("{{\"srtt_ms\":{:.2},\"echo_ms\":{:.2},\"loss\":{:.4},\"sent\":{},\"packets\":{},\"retransmits\":{},\"predicted\":{},\"correct\":{},\"wrong\":{},\"relay\":{}}}\n", l.srtt / 1e3, p.echo_us / 1e3, l.loss, l.sent_bytes, l.sent_packets, l.retransmits, p.shown, p.correct, p.wrong, on_relay));
    }
    if let Err(e) = &mut code {
        *e = format!("{e} ({})", o.host);
    }
    code
}

fn connected_screen(s: &Screen, now: u64, limit: u64) -> bool {
    s.cpr_ours.is_empty() || now > limit
}

fn pump(l: &mut Link, udp: &Udp, addrs: &[Addr], settled: bool, relay: &mut Option<Relay>, on_relay: bool, now: u64) {
    while let Some(d) = l.poll(now) {
        if let Some(r) = relay.as_mut().filter(|_| on_relay || !settled) {
            r.send(&d);
        }
        if !on_relay || !settled {
            // Until one path has proved itself, try them all.
            for a in addrs.iter().take(if settled { 1 } else { 6 }) {
                udp.send(a, &d);
            }
        }
    }
}

/// `mirage ls|kill host`, `mirage install host`.
pub fn simple(o: &Opts, args: &str) -> i32 {
    ssh_cmd(o, false, &remote_cmd(&o.remote, args)).status().ok().and_then(|s| s.code()).unwrap_or(1)
}

pub fn install(o: &Opts) -> Result<i32, String> {
    let out = ssh_cmd(o, false, "uname -sm").stdin(Stdio::null()).stderr(Stdio::inherit()).output().map_err(|e| e.to_string())?;
    let sys = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let target = match sys.as_str() {
        "Linux x86_64" => "x86_64-linux",
        "Linux aarch64" | "Linux arm64" => "aarch64-linux",
        "Darwin arm64" => "aarch64-macos",
        "Darwin x86_64" => "x86_64-macos",
        "" => return Err("could not run a command on the host".into()),
        _ => return Err(format!("no build for {sys}")),
    };
    let home = std::env::var("HOME").unwrap_or_default();
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut tries = vec![me.with_file_name(format!("mirage-{target}")), format!("{home}/.local/share/mirage/mirage-{target}").into()];
    if target == format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS) {
        tries.push(me);
    }
    let path = tries.iter().find(|p| p.exists()).ok_or(format!("no mirage-{target} binary found next to this one or in ~/.local/share/mirage"))?;
    let mut data = vec![];
    std::fs::File::open(path).and_then(|mut f| f.read_to_end(&mut data)).map_err(|e| e.to_string())?;
    let script = "mkdir -p ~/.local/bin && cat > ~/.local/bin/.mirage.new && chmod 755 ~/.local/bin/.mirage.new && mv -f ~/.local/bin/.mirage.new ~/.local/bin/mirage && ~/.local/bin/mirage version";
    let mut c = ssh_cmd(o, false, &format!("exec sh -c {}", quote(script))).stdin(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    c.stdin.take().unwrap().write_all(&data).map_err(|e| e.to_string())?;
    let ok = c.wait().map(|s| s.success()).unwrap_or(false);
    if !ok {
        return Err("installation failed".into());
    }
    eprintln!("installed {} on {} in ~/.local/bin/mirage", path.display(), o.host);
    Ok(0)
}
