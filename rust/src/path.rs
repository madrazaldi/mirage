//! How datagrams reach the server: UDP to any of its addresses, or through ssh where UDP is blocked.
use crate::cli::{self, Opts};
use crate::link::*;
use crate::sys::*;
use libc::*;
use std::cell::RefCell;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};

pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The remote command line, wrapped so that any login shell can run it.
pub fn remote_cmd(remote: &str, args: &str) -> String {
    let script = format!("MIRAGE_PATH=\"$PATH\"; PATH=\"$HOME/.local/bin:$HOME/bin:/usr/local/bin:$PATH\"; export PATH MIRAGE_PATH; exec {remote} {args}");
    format!("exec sh -c {}", quote(&script))
}

pub fn ssh_cmd(o: &Opts, batch: bool, remote: &str) -> Command {
    let mut c = Command::new(&o.ssh[0]);
    c.args(&o.ssh[1..]);
    if batch {
        c.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]);
    }
    c.args(&o.login).arg("--").arg(&o.host).arg(remote);
    c
}

/// Sends everything that is due to one address, in batches where the kernel can take them.
pub fn transmit(l: &mut Link, udp: &Udp, to: &Addr, out: &mut Vec<u8>, now: u64) {
    out.clear();
    let (mut start, mut size) = (0, 0);
    loop {
        let at = out.len();
        if !l.poll(now, out) {
            break;
        }
        let n = out.len() - at;
        if size != 0 && n > size {
            udp.send_batch(to, &out[start..at], size);
            (start, size) = (at, 0);
        }
        if size == 0 {
            size = n;
        }
        if n < size || out.len() - start + n > 60_000 || (out.len() - start) / size >= 60 {
            udp.send_batch(to, &out[start..], size);
            (start, size) = (out.len(), 0);
        }
    }
    if size != 0 {
        udp.send_batch(to, &out[start..], size);
    }
}

// ---- logging in -------------------------------------------------------------------------------

pub struct Start {
    /// A port and key for each link asked for: the terminal, then everything else.
    pub lanes: Vec<(u16, [u8; 32])>,
    pub aes: bool,
    ips: String,
    pub others: u32,
    /// The cookie of the display the server made, if X11 is forwarded.
    pub cookie: Option<Vec<u8>>,
    relay: Relay,
}
pub enum Fail {
    /// The host cannot do this with mrg, so ssh has to. True if it has no mrg at all.
    Plain(bool),
    Exit(i32, String),
}

/// What ssh says while logging in is shown after a moment, unless it turns out not to matter.
#[derive(Clone, Copy, PartialEq)]
enum Say {
    Wait,
    All,
    Nothing,
}

/// Logs in with ssh and starts a server there.
pub fn login(o: &Opts, args: &str) -> Result<Start, Fail> {
    use std::os::fd::AsRawFd;
    let fail = |m: String| Fail::Exit(255, m);
    let mut c = ssh_cmd(o, false, &remote_cmd(&o.remote, args));
    c.stdin(Stdio::piped()).stdout(Stdio::piped());
    if !o.verbose {
        c.stderr(Stdio::piped());
    }
    let mut child = c.spawn().map_err(|e| fail(format!("cannot run {}: {e}", o.ssh[0])))?;
    let say = Arc::new(Mutex::new(Say::Wait));
    let talk = child.stderr.take().map(|e| {
        let say = say.clone();
        std::thread::spawn(move || {
            let (mut held, mut since, mut buf) = (vec![], 0, [0u8; 4096]);
            loop {
                poll_until(&mut [pfd(e.as_raw_fd(), POLLIN)], now() + 50_000);
                let mut f = [pfd(e.as_raw_fd(), POLLIN)];
                poll_until(&mut f, 0);
                let mut end = false;
                if f[0].revents != 0 {
                    match read_fd(e.as_raw_fd(), &mut buf) {
                        Io::N(n) => {
                            if held.is_empty() {
                                since = now();
                            }
                            held.extend_from_slice(&buf[..n]);
                        }
                        Io::Again => {}
                        Io::Closed => end = true,
                    }
                }
                let how = *say.lock().unwrap();
                if how == Say::Nothing {
                    held.clear();
                } else if !held.is_empty() && (how == Say::All || now() - since > 500_000) {
                    write_fd(2, &held);
                    held.clear();
                }
                if end && how != Say::Wait {
                    return;
                }
            }
        })
    });
    let settle = |how: Say, wait: bool| {
        *say.lock().unwrap() = how;
        if let Some(t) = talk.filter(|_| wait) {
            let _ = t.join();
        }
    };
    let (rfd, wfd) = (child.stdout.as_ref().unwrap().as_raw_fd(), child.stdin.as_ref().unwrap().as_raw_fd());
    let (mut got, mut buf) = (vec![], [0u8; 4096]);
    loop {
        // The line we look for may follow whatever the login prints.
        while let Some(p) = got.iter().position(|b| *b == b'\n') {
            let line = String::from_utf8_lossy(&got[..p]).trim().to_string();
            got.drain(..p + 1);
            let Some(r) = line.strip_prefix("MRG2 ") else { continue };
            let f: Vec<&str> = r.split(' ').collect();
            let lanes: Option<Vec<_>> = f.get(3..).filter(|l| !l.is_empty()).map(|l| l.iter().filter_map(|x| lane(x)).collect());
            let Some(lanes) = lanes else { continue };
            let cookie = f.iter().find_map(|x| x.strip_prefix("x11:")).map(crate::unhex).filter(|c| c.len() == 16);
            for fd in [rfd, wfd] {
                nonblock(fd);
            }
            settle(Say::Wait, false);
            // Warnings such as a newly added host key get their half second; later noise is dropped.
            let say = say.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(600));
                *say.lock().unwrap() = Say::Nothing;
            });
            cli::set_plain(o, false);
            let relay = Relay { child, rfd, wfd, rbuf: got, wbuf: Queue::default(), inbox: Default::default(), dead: false, leaving: false };
            return Ok(Start { lanes, aes: f[0] == "1", ips: f[1].into(), others: f[2].parse().unwrap_or(0), cookie, relay });
        }
        match read_fd(rfd, &mut buf) {
            Io::N(n) => got.extend_from_slice(&buf[..n]),
            Io::Again => {}
            Io::Closed => break,
        }
    }
    drop(child.stdin.take());
    match child.wait().ok().and_then(|s| s.code()) {
        // Either ssh or our server has said what is wrong.
        Some(255) => {
            settle(Say::All, true);
            Err(Fail::Exit(255, String::new()))
        }
        None => {
            settle(Say::All, true);
            Err(fail("ssh was interrupted".into()))
        }
        Some(c) => {
            settle(Say::Nothing, true);
            Err(Fail::Plain(c != 3))
        }
    }
}

/// `port:key`
fn lane(s: &str) -> Option<(u16, [u8; 32])> {
    let (p, k) = s.split_once(':')?;
    let mut key = [0; 32];
    if k.len() != 64 {
        return None;
    }
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(k.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some((p.parse().ok()?, key))
}

// ---- the relay -----------------------------------------------------------------------------------

/// Datagrams carried over an ssh connection, each as length:u16le, lane:u8, bytes.
struct Relay {
    child: Child,
    rfd: i32,
    wfd: i32,
    rbuf: Vec<u8>,
    wbuf: Queue,
    inbox: [Vec<Vec<u8>>; 2],
    dead: bool,
    /// Ends by itself, so there is no need to stop it.
    leaving: bool,
}
impl Relay {
    /// Lets ssh deliver what it was given, after which both of its ends close.
    fn leave(&mut self) {
        let end = now() + 500_000;
        while !self.wbuf.is_empty() && now() < end && self.wbuf.write_to(self.wfd) {
            poll_until(&mut [pfd(self.wfd, POLLOUT)], end);
        }
        self.child.stdin = None;
        self.wfd = -1;
        self.leaving = true;
    }
    fn start(o: &Opts, ports: &str) -> Option<Relay> {
        use std::os::fd::AsRawFd;
        let child = ssh_cmd(o, true, &remote_cmd(&o.remote, &format!("relay {ports}"))).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        let (rfd, wfd) = (child.stdout.as_ref()?.as_raw_fd(), child.stdin.as_ref()?.as_raw_fd());
        nonblock(rfd);
        nonblock(wfd);
        Some(Relay { child, rfd, wfd, rbuf: vec![], wbuf: Queue::default(), inbox: Default::default(), dead: false, leaving: false })
    }
    fn send(&mut self, lane: u8, d: &[u8]) {
        if self.wbuf.len() < 1 << 17 {
            let n = (d.len() as u16).to_le_bytes();
            self.wbuf.push(&[n[0], n[1], lane]);
            self.wbuf.push(d);
        }
    }
    fn read(&mut self, buf: &mut [u8]) {
        for _ in 0..16 {
            match read_fd(self.rfd, buf) {
                Io::N(n) => self.rbuf.extend_from_slice(&buf[..n]),
                Io::Again => break,
                Io::Closed => {
                    self.dead = true;
                    break;
                }
            }
        }
        let mut at = 0;
        while let Some(h) = self.rbuf.get(at..at + 3) {
            let (n, lane) = (u16::from_le_bytes([h[0], h[1]]) as usize, h[2] as usize & 1);
            let Some(d) = self.rbuf.get(at + 3..at + 3 + n) else { break };
            // Nobody may be left to read one of the two.
            if self.inbox[lane].len() < 4096 {
                self.inbox[lane].push(d.to_vec());
            }
            at += 3 + n;
        }
        self.rbuf.drain(..at);
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        if self.leaving {
            return;
        }
        // Asked politely, ssh closes its connection; a shared connection stays for its other users.
        let pid = self.child.id() as i32;
        unsafe { kill(pid, SIGTERM) };
        let _ = std::thread::Builder::new().spawn(move || unsafe { waitpid(pid, std::ptr::null_mut(), 0) });
    }
}

/// What the links to one host have in common.
pub struct Host {
    o: Rc<Opts>,
    ports: String,
    relay: Option<Relay>,
    relay_next: u64,
    wanted: [bool; 2],
    unwanted_since: u64,
    lookup: Option<Receiver<Vec<Addr>>>,
    addrs: Vec<Addr>,
}
impl Host {
    pub fn new(o: Rc<Opts>, s: Start, now: u64) -> Rc<RefCell<Host>> {
        let direct = o.via != "ssh";
        let v6 = Udp::bind(0, 0).map_or(false, |u| u.0.v6);
        let addrs = if direct { s.ips.split(',').filter(|h| *h != "-").flat_map(|h| Udp::lookup(v6, h, 0)).collect() } else { vec![] };
        // Some resolvers take seconds over a short name, so this only ever adds addresses to try:
        // the server reports its own.
        let lookup = direct.then(|| {
            let (tx, rx) = std::sync::mpsc::channel();
            let name = o.conf.get("hostname").to_string();
            let name = if name.is_empty() { o.host.rsplit('@').next().unwrap().to_string() } else { name };
            std::thread::spawn(move || tx.send(Udp::lookup(v6, &name, 0)));
            rx
        });
        let ports = s.lanes.iter().map(|l| l.0.to_string()).collect::<Vec<_>>().join(" ");
        let relay = Some(s.relay).filter(|_| o.via != "udp");
        Rc::new(RefCell::new(Host { ports, relay, relay_next: now, wanted: [false; 2], unwanted_since: now, lookup, addrs, o }))
    }
}

/// One link's way to the server.
pub struct Path {
    host: Rc<RefCell<Host>>,
    lane: usize,
    port: u16,
    udp: Udp,
    addrs: Vec<Addr>,
    known: usize,
    direct: bool,
    relayed: bool,
    pub connected: bool,
    pub on_relay: bool,
    born: u64,
    probe_at: u64,
    probes: u32,
    rebind_at: u64,
    ping_at: u64,
    pub ping_every: u64,
    since: Option<u64>, // since when something of ours has been unanswered
    /// How long the server has left us without an answer.
    pub quiet: u64,
    seen_heard: u64,
    buf: Vec<u8>,
    out: Vec<u8>,
}

impl Path {
    pub fn new(host: &Rc<RefCell<Host>>, lane: usize, port: u16, now: u64) -> Result<Path, String> {
        let h = host.borrow();
        let udp = Udp::bind(0, 0).ok_or("cannot open a UDP socket")?.0;
        let (direct, relayed) = (h.o.via != "ssh", h.o.via != "udp");
        drop(h);
        Ok(Path { host: host.clone(), lane, port, udp, addrs: vec![], known: 0, direct, relayed, connected: false, on_relay: !direct, born: now, probe_at: now, probes: 0, rebind_at: 0, ping_at: now + 20_000_000, ping_every: 20_000_000, since: None, quiet: 0, seen_heard: now, buf: vec![0; 65536], out: vec![] })
    }

    pub fn stuck(&self) -> bool {
        self.quiet > 3_000_000
    }

    pub fn fds(&self) -> [pollfd; 3] {
        let h = self.host.borrow();
        let (r, w) = h.relay.as_ref().map_or((-1, -1), |r| (r.rfd, if r.wbuf.is_empty() { -1 } else { r.wfd }));
        [pfd(self.udp.fd, POLLIN), pfd(r, POLLIN), pfd(w, POLLOUT)]
    }

    pub fn deadline(&self, l: &Link, now: u64) -> u64 {
        let h = self.host.borrow();
        let mut d = l.deadline(now).min(self.ping_at);
        if h.lookup.is_some() && !self.connected {
            d = d.min(now + 50_000);
        }
        if self.known != h.addrs.len() {
            d = now;
        }
        if self.probing() {
            d = d.min(self.probe_at);
        }
        if h.relay.is_some() && !h.wanted.contains(&true) {
            d = d.min(h.unwanted_since + 1_000_000);
        }
        if self.relayed && h.relay.is_none() && (!self.connected || self.on_relay) {
            d = d.min(h.relay_next.max(now + 10_000));
        }
        if let Some(t) = self.since {
            let next = l.heard.max(t) + 3_001_000;
            d = d.min(if next > now { next } else { now + 1_000_000 - self.quiet % 1_000_000 });
        }
        d
    }

    /// Whether to look for a direct way while ssh carries the traffic.
    fn probing(&self) -> bool {
        self.on_relay && self.direct && self.connected
    }

    pub fn receive(&mut self, l: &mut Link, now: u64) {
        let mut from = None;
        for _ in 0..64 {
            let Some((n, a, size)) = self.udp.recv(&mut self.buf) else { break };
            for d in self.buf[..n].chunks_mut(size) {
                if l.receive(d, now) == Some(true) {
                    from = Some(a);
                }
            }
        }
        if let Some(a) = from {
            self.connected = true;
            self.on_relay = false;
            self.probes = 0;
            if !self.addrs.first().map_or(false, |x| x.same(&a)) {
                // Keep to the path that answered.
                self.addrs.retain(|x| !x.same(&a));
                self.addrs.insert(0, a);
            }
        }
        let mut h = self.host.borrow_mut();
        let Some(r) = h.relay.as_mut() else { return };
        r.read(&mut self.buf);
        for mut d in std::mem::take(&mut r.inbox[self.lane]) {
            if l.receive(&mut d, now) == Some(true) {
                self.connected = true;
                self.on_relay = true;
            }
        }
        if r.dead {
            h.relay = None;
            h.relay_next = now + 2_000_000;
        }
    }

    /// Looks after the connection: answers silence with new sockets, other addresses and ssh.
    pub fn tend(&mut self, l: &mut Link, now: u64) -> Result<(), String> {
        let mut h = self.host.borrow_mut();
        let h = &mut *h;
        match h.lookup.as_ref().map(|x| x.try_recv()) {
            Some(Ok(v)) => {
                for a in v {
                    if !h.addrs.iter().any(|x| x.same(&a)) {
                        h.addrs.push(a);
                    }
                }
                h.lookup = None;
            }
            Some(Err(TryRecvError::Disconnected)) => h.lookup = None,
            _ => {}
        }
        for a in &h.addrs[self.known..] {
            let mut a = *a;
            a.set_port(self.port);
            let family = h.o.conf.get("addressfamily");
            if !(family == "inet" && !a.v4() || family == "inet6" && a.v4()) && !self.addrs.iter().any(|x| x.same(&a)) {
                self.addrs.push(a);
            }
        }
        self.known = h.addrs.len();

        if l.heard != self.seen_heard {
            self.seen_heard = l.heard;
            self.ping_at = now + self.ping_every;
        }
        if now >= self.ping_at {
            if l.idle() {
                l.ping = true;
            }
            self.ping_at = now + self.ping_every;
        }
        self.since = if l.waiting() { self.since.or(Some(now)) } else { None };
        self.quiet = self.since.map_or(0, |t| now.saturating_sub(l.heard.max(t)));
        if self.stuck() && now > self.rebind_at {
            // A new local port gets past dead NAT entries and changed networks.
            if let Some((u, _)) = Udp::bind(0, 0) {
                self.udp = u;
            }
            self.rebind_at = now + 5_000_000;
        }

        if self.relayed {
            let want = !self.connected || self.on_relay || self.quiet > 10_000_000;
            if want != h.wanted[self.lane] {
                h.wanted[self.lane] = want;
                h.unwanted_since = now;
            }
            if want && h.relay.is_none() && now >= h.relay_next && (!self.connected || self.on_relay || self.stuck()) {
                h.relay = Relay::start(&h.o, &h.ports);
                h.relay_next = now + 15_000_000;
            } else if !h.wanted.contains(&true) && now >= h.unwanted_since + 1_000_000 {
                h.relay = None;
            }
        }
        if !self.connected && now - self.born > 25_000_000 {
            return Err(format!("no reply from the server. UDP port {} may be blocked{}", self.port, if self.relayed { ", and going through ssh failed too" } else { "; without --via udp it would use ssh" }));
        }
        Ok(())
    }

    /// Says goodbye in every way there is, and more than once: nobody waits for an answer, and a
    /// server that misses it would stay for hours.
    pub fn bye(&mut self, l: &mut Link) {
        for _ in 0..3 {
            l.bye = Some(0);
            self.send(l, now());
        }
        // An ssh whose connection is dead would linger, so that one is stopped.
        if let Some(r) = self.host.borrow_mut().relay.as_mut().filter(|_| !self.stuck()) {
            r.leave();
        }
    }

    pub fn send(&mut self, l: &mut Link, now: u64) {
        let leaving = l.bye.is_some();
        let settled = self.connected && !self.stuck();
        if settled && !self.on_relay {
            return transmit(l, &self.udp, &self.addrs[0], &mut self.out, now);
        }
        let mut h = self.host.borrow_mut();
        loop {
            self.out.clear();
            if !l.poll(now, &mut self.out) {
                break;
            }
            // Until one path has proved itself, try them all.
            if self.direct && (leaving || !(settled && self.on_relay)) {
                for a in self.addrs.iter().take(6) {
                    self.udp.send(a, &self.out);
                }
            }
            if let Some(r) = h.relay.as_mut() {
                r.send(self.lane as u8, &self.out);
            }
        }
        if self.probing() && now >= self.probe_at {
            self.probes += 1;
            self.probe_at = now + if self.probes < 12 { 150_000 } else { 15_000_000 };
            self.out.clear();
            l.probe(now, &mut self.out);
            for a in self.addrs.iter().take(6) {
                self.udp.send(a, &self.out);
            }
        }
        if let Some(r) = h.relay.as_mut() {
            if !r.wbuf.write_to(r.wfd) {
                h.relay = None;
                h.relay_next = now + 2_000_000;
            }
        }
    }
}
