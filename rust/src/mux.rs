//! Everything besides the interactive terminal: commands with separate streams, file copies, and
//! port, socket, agent and X11 forwarding. Any number of byte streams share one link, which is
//! not the terminal's, so that a large copy never delays a keystroke.
use crate::cli::End;
use crate::codec::{Decoder, Encoder};
use crate::link::*;
use crate::sys::*;
use libc::*;
use std::collections::{BTreeMap, HashMap};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{FromRawFd, IntoRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::rc::Rc;
use std::sync::mpsc::{channel, Receiver, Sender};

/// How much one stream may have on its way to a reader that has not taken it yet.
const WINDOW: usize = 16 << 20;
/// How much is read ahead of what the link takes.
const AHEAD: usize = 1 << 20;
/// How many connections may be in the making at once. Each takes a thread.
const CONNECTING: usize = 512;

// Kinds of frame. The first three hold a message that may span frames: more:u8, bytes.
const M_OPEN: u8 = 1; // id, then what to open
const M_CLOSE: u8 = 2; // id, reason: the stream could not be opened
const M_CTL: u8 = 3;
// The rest start with a stream's id.
const M_DATA: u8 = 4;
const M_PACKED: u8 = 5; // compressed data
const M_EOF: u8 = 6;
const M_ROOM: u8 = 7; // bytes: 0 = send no more, else that many more may be sent

// What to open. A server may only ask for the last three, and only if the user wants them.
const O_EXEC: u8 = 0;
const O_TCP: u8 = 1;
const O_UNIX: u8 = 2;
const O_FORWARDED: u8 = 3;
const O_AGENT: u8 = 4;
const O_X11: u8 = 5;

const C_LISTEN: u8 = 0;
const C_LISTENING: u8 = 1;
const C_EXIT: u8 = 2;
const C_SIZE: u8 = 3;

fn put_str(o: &mut Vec<u8>, s: &str) {
    put_varint(o, s.len() as u64);
    o.extend_from_slice(s.as_bytes());
}
fn get_str(b: &[u8], at: &mut usize) -> Option<String> {
    let n = get_varint(b, at)? as usize;
    let s = b.get(*at..at.checked_add(n)?)?;
    *at += n;
    Some(String::from_utf8_lossy(s).into_owned())
}
fn get_u16(b: &[u8], at: &mut usize) -> Option<u16> {
    get_varint(b, at)?.try_into().ok()
}

/// What a stream is waiting for before its bytes simply pass through.
enum Wait {
    No,
    /// Our own first stream, until its request is sent. Nothing may go ahead of that.
    Request,
    /// A connection being made by a thread.
    Connect,
    /// The program at our end says where to connect (ssh -D). True once it has been greeted.
    Socks(bool),
    /// The program at the other end does (ssh -R with only a port).
    PeerSocks(bool),
    /// An X11 client's cookie, to be swapped for the real one.
    Cookie,
}

struct Chan {
    r: i32,
    w: i32,
    /// Whether to close the descriptors afterwards; our own standard streams stay open.
    own: bool,
    wait: Wait,
    out: Queue,
    credit: usize,
    read_done: bool,
    eof_sent: bool,
    inq: Queue,
    in_eof: bool,
    write_done: bool,
    /// Whether the other end knows that `write_done`, and whether it is as far itself. A stream is
    /// over once nobody writes any more: until then, what one of us sent may still be on its way.
    told_done: bool,
    peer_done: bool,
    eaten: usize,
    /// Whether `r` and `w` are the same socket, so that closing one says nothing to the other end.
    joint: bool,
    /// The flags that `w` had when we got it. They count for all copies of a descriptor, so the last
    /// stream that uses one puts them back.
    flags: Option<Rc<i32>>,
    /// Bytes to send as they are because compressing them did not help lately.
    plain: usize,
    dull: u32,
    forward: bool,
}
impl Chan {
    fn new(r: i32, w: i32, wait: Wait) -> Chan {
        Chan { r, w, own: true, wait, out: Queue::default(), credit: WINDOW, read_done: false, eof_sent: false, inq: Queue::default(), in_eof: false, write_done: false, told_done: false, peer_done: false, eaten: 0, joint: false, flags: None, plain: 0, dull: 0, forward: true }
    }
    fn restore(&mut self) {
        if let Some(f) = self.flags.take().and_then(|f| Rc::try_unwrap(f).ok()) {
            unsafe { fcntl(self.w, F_SETFL, f) };
        }
    }
    fn finish_write(&mut self) {
        if !self.write_done {
            self.write_done = true;
            self.inq.clear();
            self.restore();
            if self.joint {
                unsafe { shutdown(self.w, SHUT_WR) };
            }
            if self.own && self.w >= 0 {
                if self.w == self.r {
                    unsafe { shutdown(self.w, SHUT_WR) };
                } else {
                    unsafe { close(self.w) };
                    self.w = -1;
                }
            }
        }
    }
    fn finish_read(&mut self) {
        if !self.read_done {
            self.read_done = true;
            if self.own && self.r >= 0 {
                if self.w == self.r {
                    unsafe { shutdown(self.r, SHUT_RD) };
                } else {
                    unsafe { close(self.r) };
                    self.r = -1;
                }
            }
        }
    }
}
impl Drop for Chan {
    fn drop(&mut self) {
        self.restore();
        if self.own {
            for fd in [self.r, if self.w == self.r { -1 } else { self.w }] {
                if fd >= 0 {
                    unsafe { close(fd) };
                }
            }
        }
    }
}

#[derive(Clone)]
enum Accept {
    To(End),     // client: connect there from the server
    Forward(u64), // server: tell the client which of its requests this is for
    Agent,
    X11,
}
pub struct Listener {
    fds: Vec<i32>,
    /// Which file a socket is, so that only our own is ever removed.
    file: Option<(u64, u64)>,
    on: End,
    to: Accept,
    wide: bool,
    unlink: bool,
    mask: u32,
    /// Closed while the client is out of reach, so that nothing waits in vain.
    away: bool,
}
impl Listener {
    fn new(on: End, to: Accept, wide: bool, unlink: bool, mask: u32) -> Result<Listener, String> {
        let mut l = Listener { fds: vec![], file: None, on, to, wide, unlink, mask, away: false };
        l.open()?;
        Ok(l)
    }
    fn open(&mut self) -> Result<(), String> {
        let (fds, port) = listen_on(&self.on, self.wide, self.unlink, self.mask)?;
        self.fds = fds;
        match &mut self.on {
            End::Unix(p) => self.file = file_id(p),
            End::Tcp(_, p) => *p = port, // the same one next time
            End::Socks => {}
        }
        Ok(())
    }
    fn close(&mut self) {
        for fd in self.fds.drain(..) {
            unsafe { close(fd) };
        }
        if let End::Unix(p) = &self.on {
            if self.file.is_some() && file_id(p) == self.file {
                let _ = std::fs::remove_file(p);
            }
            self.file = None;
        }
    }
}
pub fn fd_id(fd: i32) -> (u64, u64) {
    let mut st: stat = unsafe { std::mem::zeroed() };
    unsafe { fstat(fd, &mut st) };
    (st.st_dev as u64, st.st_ino as u64)
}
fn file_id(p: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p).ok().map(|m| (m.dev(), m.ino()))
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.close();
    }
}

/// Listens like ssh does: on the loopback interface unless told otherwise. Returns the port.
fn listen_on(on: &End, wide: bool, unlink: bool, mask: u32) -> Result<(Vec<i32>, u16), String> {
    let e = |e: std::io::Error| e.to_string();
    let mut v = vec![];
    let mut got = 0;
    match on {
        End::Unix(p) => {
            if unlink {
                let _ = std::fs::remove_file(p);
            }
            let old = unsafe { umask(mask as mode_t) };
            let l = UnixListener::bind(p);
            unsafe { umask(old) };
            v.push(l.map_err(e)?.into_raw_fd());
        }
        End::Tcp(host, port) => {
            got = *port;
            let host = host.as_deref();
            let names: Vec<&str> = match host {
                None if wide => vec!["::", "0.0.0.0"],
                Some("*") | Some("") => vec!["::", "0.0.0.0"],
                None | Some("localhost") => vec!["127.0.0.1", "::1"],
                Some(h) => vec![h],
            };
            let mut err = String::new();
            for n in &names {
                match TcpListener::bind((*n, got)) {
                    Ok(l) => {
                        got = l.local_addr().map_err(e)?.port();
                        v.push(l.into_raw_fd());
                        if *n == "::" {
                            break; // takes IPv4 as well
                        }
                    }
                    // Taken on one loopback address means taken; without IPv6 one is enough.
                    Err(x) if x.kind() == std::io::ErrorKind::AddrInUse => {
                        v.drain(..).for_each(|fd| {
                            unsafe { close(fd) };
                        });
                        return Err(e(x));
                    }
                    Err(x) => err = e(x),
                }
            }
            if v.is_empty() {
                return Err(err);
            }
        }
        End::Socks => return Err("nothing to listen on".into()),
    }
    v.iter().for_each(|fd| nonblock(*fd));
    Ok((v, got))
}

/// Opens the local listeners of ssh -L and -D. Also returns what went wrong.
pub fn listen_here(wanted: Vec<(End, End)>, wide: bool, unlink: bool, mask: u32) -> (Vec<Listener>, Vec<String>) {
    let (mut v, mut bad) = (vec![], vec![]);
    for (on, to) in wanted {
        let name = on.to_string();
        match Listener::new(on, Accept::To(to), wide, unlink, mask) {
            Ok(l) => v.push(l),
            Err(e) => bad.push(format!("cannot listen on {name}: {e}")),
        }
    }
    (v, bad)
}

/// Tells an agent that what follows comes from another machine, just as ssh does. It then refuses to
/// load anything for that machine, and to use keys that were limited to certain hosts. Those limits
/// can't be checked here: the agent would need the server's host key to sign for this connection.
fn bind_agent(s: &mut UnixStream) -> std::io::Result<()> {
    use ed25519_dalek::{Signer, SigningKey};
    use std::io::{Read, Write};
    let (mut seed, mut session) = ([0; 32], [0; 32]);
    random(&mut seed);
    random(&mut session);
    let key = SigningKey::from_bytes(&seed);
    let put = |o: &mut Vec<u8>, b: &[u8]| {
        o.extend((b.len() as u32).to_be_bytes());
        o.extend(b);
    };
    let typed = |b: &[u8]| {
        let mut o = vec![];
        put(&mut o, b"ssh-ed25519");
        put(&mut o, b);
        o
    };
    let mut m = vec![27]; // SSH_AGENTC_EXTENSION
    put(&mut m, b"session-bind@openssh.com");
    put(&mut m, &typed(key.verifying_key().as_bytes()));
    put(&mut m, &session);
    put(&mut m, &typed(&key.sign(&session).to_bytes()));
    m.push(1); // the connection is forwarded
    let mut all = vec![];
    put(&mut all, &m);
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    s.write_all(&all)?;
    let mut n = [0; 4];
    s.read_exact(&mut n)?;
    // Agents without such limits answer that they don't know this, which is fine.
    std::io::copy(&mut s.take(u32::from_be_bytes(n) as u64), &mut std::io::sink())?;
    Ok(())
}

/// Whether PermitRemoteOpen lets a program on the server have us connect there.
fn permitted(list: &str, to: &End) -> bool {
    let End::Tcp(Some(host), port) = to else { return false };
    let fits = |w: &str| {
        let Some((h, p)) = w.rsplit_once(':') else { return false };
        let h = h.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(h);
        (h == "*" || h == host) && (p == "*" || p == port.to_string())
    };
    matches!(list, "" | "any") || list.split_whitespace().any(fits)
}

fn connect(to: &End, agent: bool) -> Result<i32, String> {
    let e = |e: std::io::Error| e.to_string();
    let fd = match to {
        End::Unix(p) => {
            let mut s = UnixStream::connect(p).map_err(e)?;
            if agent {
                bind_agent(&mut s).map_err(e)?;
            }
            s.into_raw_fd()
        }
        End::Tcp(h, p) => {
            let s = TcpStream::connect((h.as_deref().unwrap_or("localhost"), *p)).map_err(e)?;
            let _ = s.set_nodelay(true);
            s.into_raw_fd()
        }
        End::Socks => return Err("no address".into()),
    };
    nonblock(fd);
    Ok(fd)
}

enum Socks {
    More,
    Reply(usize, Vec<u8>),
    Go(usize, Vec<u8>, End),
    Bad(Vec<u8>),
}
/// Reads the next step of a SOCKS 4, 4a or 5 request.
fn socks(b: &[u8], greeted: bool) -> Socks {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let port = |b: &[u8]| u16::from_be_bytes([b[0], b[1]]);
    match b {
        [] => Socks::More,
        [4, ..] => {
            let nul = |from: usize| b.get(from..).and_then(|r| r.iter().position(|c| *c == 0)).map(|p| from + p);
            if b.len() > 1024 || b.get(1).map_or(false, |c| *c != 1) {
                return Socks::Bad(vec![0, 91, 0, 0, 0, 0, 0, 0]);
            }
            let Some(user) = nul(8) else { return Socks::More };
            let (host, end) = if b[4..7] == [0; 3] && b[7] != 0 {
                let Some(e) = nul(user + 1) else { return Socks::More };
                (text(&b[user + 1..e]), e)
            } else {
                (std::net::Ipv4Addr::new(b[4], b[5], b[6], b[7]).to_string(), user)
            };
            Socks::Go(end + 1, vec![0, 90, 0, 0, 0, 0, 0, 0], End::Tcp(Some(host), port(&b[2..])))
        }
        [5, ..] if !greeted => {
            let Some(m) = b.get(1).and_then(|n| b.get(2..2 + *n as usize)) else { return Socks::More };
            if m.contains(&0) { Socks::Reply(2 + m.len(), vec![5, 0]) } else { Socks::Bad(vec![5, 255]) }
        }
        [5, ..] => {
            if b.len() < 5 {
                return Socks::More;
            }
            let (at, n) = match b[3] {
                1 => (4, 4),
                3 => (5, b[4] as usize),
                4 => (4, 16),
                _ => return Socks::Bad(vec![5, 8, 0, 1, 0, 0, 0, 0, 0, 0]),
            };
            if b[1] != 1 {
                return Socks::Bad(vec![5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
            }
            if b.len() < at + n + 2 {
                return Socks::More;
            }
            let h = &b[at..at + n];
            let host = match n {
                4 if b[3] == 1 => std::net::Ipv4Addr::new(h[0], h[1], h[2], h[3]).to_string(),
                16 if b[3] == 4 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(h).unwrap()).to_string(),
                _ => text(h),
            };
            Socks::Go(at + n + 2, vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0], End::Tcp(Some(host), port(&b[at + n..])))
        }
        _ => Socks::Bad(vec![]),
    }
}

/// The user's display and the cookies that open it.
pub struct X11 {
    pub display: End,
    pub real: Vec<u8>,
    pub fake: Vec<u8>,
    pub until: u64,
}
/// Finds the cookie in an X11 client's first message. None while incomplete.
fn cookie_at(b: &[u8]) -> Option<Result<std::ops::Range<usize>, ()>> {
    let h = b.get(..12)?;
    let n = |i: usize| if h[0] == b'B' { u16::from_be_bytes([h[i], h[i + 1]]) } else { u16::from_le_bytes([h[i], h[i + 1]]) } as usize;
    if h[0] != b'B' && h[0] != b'l' {
        return Some(Err(()));
    }
    let (name, data) = (n(6), n(8));
    let at = 12 + (name + 3) / 4 * 4;
    let all = b.get(..at + data)?;
    Some(if &all[12..12 + name] == b"MIT-MAGIC-COOKIE-1" { Ok(at..at + data) } else { Err(()) })
}

/// A remote forwarding (-R) as asked for.
struct Remote {
    on: End,
    to: End,
}

/// How to start a program for a command: with the shell, or as a subsystem such as sftp.
pub struct Exec<'a> {
    pub command: Option<&'a str>,
    pub subsystem: bool,
    /// Terminal size, for a command that gets a terminal although ours is redirected.
    pub pty: Option<(usize, usize)>,
}

impl Exec<'_> {
    /// The message that opens it as the first stream (0, with errors on 2).
    pub fn request(&self) -> Vec<u8> {
        let mut m = vec![0, O_EXEC, self.subsystem as u8 | (self.command.is_some() as u8) << 1 | (self.pty.is_some() as u8) << 2, 2];
        let (cols, rows) = self.pty.unwrap_or((0, 0));
        put_varint(&mut m, cols as u64);
        put_varint(&mut m, rows as u64);
        put_str(&mut m, self.command.unwrap_or(""));
        m
    }
}
/// The message that opens a connection as the first stream (ssh -W).
pub fn connect_request(to: &End) -> Vec<u8> {
    let mut m = vec![0];
    m.extend(end_request(to));
    m
}
fn end_request(to: &End) -> Vec<u8> {
    let mut m = vec![];
    match to {
        End::Unix(p) => {
            m.push(O_UNIX);
            put_str(&mut m, p);
        }
        End::Tcp(h, p) => {
            m.push(O_TCP);
            put_varint(&mut m, *p as u64);
            put_str(&mut m, h.as_deref().unwrap_or("localhost"));
        }
        End::Socks => {}
    }
    m
}

pub struct Mux {
    pub link: Link,
    enc: Encoder,
    dec: Decoder,
    server: bool,
    chans: BTreeMap<u64, Chan>,
    next_id: u64,
    turn: u64,
    partial: Vec<u8>,
    listeners: Vec<Listener>,
    done: Receiver<(u64, Result<i32, String>)>,
    tell: Sender<(u64, Result<i32, String>)>,
    wake: [i32; 2],
    // what `fds` asked about: from where, how many listeners, which streams for reading
    base: usize,
    accepting: usize,
    polled: Vec<(u64, bool)>,
    buf: Vec<u8>,
    raw: Vec<u8>,
    // client
    remotes: Vec<Remote>,
    asked: usize,
    connecting: usize,
    /// PermitRemoteOpen.
    pub permit: String,
    pub agent: Option<String>,
    pub x11: Option<X11>,
    main: Vec<u64>,
    /// The command's exit status.
    pub exit: Option<i32>,
    /// Why the forwardings or the main stream could not be set up.
    pub fatal: Option<String>,
    pub strict: bool,
    /// Things to tell the user.
    pub log: Vec<String>,
    // server
    pub wide: Option<bool>, // GatewayPorts yes or no, unless the client may choose
    pub term: String,
    procs: HashMap<i32, (u64, bool)>,
    exited: bool,
}

impl Mux {
    pub fn new(link: Link, server: bool) -> Mux {
        let (tell, done) = channel();
        let mut wake = [0; 2];
        unsafe { pipe(wake.as_mut_ptr()) };
        for fd in wake {
            nonblock(fd);
            cloexec(fd);
        }
        Mux {
            link,
            enc: Encoder::new(),
            dec: Decoder::new(),
            server,
            chans: BTreeMap::new(),
            next_id: server as u64,
            turn: 0,
            partial: vec![],
            listeners: vec![],
            done,
            tell,
            wake,
            base: 0,
            accepting: 0,
            polled: vec![],
            buf: vec![0; 1 << 17],
            raw: vec![],
            remotes: vec![],
            asked: 0,
            connecting: 0,
            permit: String::new(),
            agent: None,
            x11: None,
            main: vec![],
            exit: None,
            fatal: None,
            strict: false,
            log: vec![],
            wide: Some(false),
            term: String::new(),
            procs: HashMap::new(),
            exited: false,
        }
    }

    fn message(&mut self, kind: u8, m: &[u8]) {
        let mut v = m.chunks(MAX_BODY - 1).peekable();
        while let Some(c) = v.next() {
            let mut b = vec![v.peek().is_some() as u8];
            b.extend_from_slice(c);
            self.link.push(kind, b);
        }
    }
    fn short(&mut self, kind: u8, id: u64, n: Option<usize>) {
        let mut b = vec![];
        put_varint(&mut b, id);
        if let Some(n) = n {
            put_varint(&mut b, n as u64);
        }
        self.link.push(kind, b);
    }
    fn refuse(&mut self, id: u64, why: &str) {
        let mut m = vec![];
        put_varint(&mut m, id);
        put_str(&mut m, why);
        self.message(M_CLOSE, &m);
        self.chans.remove(&id);
    }
    fn add(&mut self, c: Chan) -> u64 {
        let id = self.next_id;
        self.next_id += 2;
        self.chans.insert(id, c);
        id
    }
    fn open(&mut self, id: u64, what: &[u8]) {
        let mut m = vec![];
        put_varint(&mut m, id);
        m.extend_from_slice(what);
        self.message(M_OPEN, &m);
    }
    fn connect(&mut self, id: u64, to: End, agent: bool) {
        let (tell, wake) = (self.tell.clone(), self.wake[1]);
        let work = move || {
            let r = connect(&to, agent);
            if tell.send((id, r)).is_ok() {
                write_fd(wake, &[1]);
            }
        };
        if self.connecting < CONNECTING && std::thread::Builder::new().spawn(work).is_ok() {
            self.connecting += 1;
        } else {
            self.refuse(id, "too many connections at once");
        }
    }

    // ---- the client's requests ---------------------------------------------------------------

    /// Joins the command that `Exec::request` asks for with our standard streams, which are closed at
    /// the end if `own`. Comes before any other stream, since the request has settled the ids.
    pub fn exec(&mut self, input: i32, output: i32, error: i32, own: bool) {
        let mut c = Chan::new(input, output, Wait::No);
        (c.own, c.forward) = (own, false);
        let id = self.add(c);
        let mut e = Chan::new(-1, error, Wait::No);
        (e.own, e.forward, e.read_done) = (own, false, true);
        let err = self.add(e);
        self.main = vec![id, err];
    }
    /// Puts these flags back when the outputs given to `exec` or `stdio` are done.
    pub fn restore(&mut self, outputs: &[i32], flags: i32) {
        let f = Rc::new(flags);
        self.chans.values_mut().filter(|c| outputs.contains(&c.w)).for_each(|c| c.flags = Some(f.clone()));
    }
    /// Leaves the main stream alone until `request`.
    pub fn hold(&mut self) {
        self.wait_main(|| Wait::Request);
    }
    fn wait_main(&mut self, w: impl Fn() -> Wait) {
        for id in &self.main {
            self.chans.get_mut(id).map(|c| c.wait = w());
        }
    }
    /// Sends a request that did not go along with the login.
    pub fn request(&mut self, m: &[u8]) {
        self.wait_main(|| Wait::No);
        self.message(M_OPEN, m);
    }
    /// Acts on the request that came with the login.
    pub fn requested(&mut self, m: &[u8], now: u64) {
        self.on_open(m, now);
    }
    /// Joins `input` and `output`, which are closed at the end, to the address that `connect_request`
    /// asks for.
    pub fn stdio(&mut self, input: i32, output: i32) {
        let mut c = Chan::new(input, output, Wait::No);
        c.forward = false;
        c.joint = fd_id(input) == fd_id(output);
        self.main = vec![self.add(c)];
    }
    /// Input for the command that comes from us rather than from a descriptor.
    pub fn type_in(&mut self, b: &[u8]) {
        if let Some(c) = self.typed() {
            c.out.push(b);
        }
    }
    /// Whether to go on with `type_in`.
    pub fn hungry(&mut self) -> bool {
        self.typed().map_or(false, |c| c.out.len() < AHEAD && !matches!(c.wait, Wait::Request))
    }
    pub fn end_input(&mut self) {
        if let Some(c) = self.typed() {
            c.read_done = true;
        }
    }
    fn typed(&mut self) -> Option<&mut Chan> {
        self.chans.get_mut(self.main.first()?).filter(|c| !c.read_done)
    }
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let mut m = vec![C_SIZE];
        for x in [self.main.first().map_or(0, |x| *x), cols as u64, rows as u64] {
            put_varint(&mut m, x);
        }
        self.message(M_CTL, &m);
    }
    /// ssh -L and -D, from `listen_here`.
    pub fn listen(&mut self, mut l: Vec<Listener>) {
        self.listeners.append(&mut l);
    }
    /// ssh -R.
    pub fn listen_there(&mut self, on: &End, to: &End, unlink: bool, mask: u32) {
        let mut m = vec![C_LISTEN];
        put_varint(&mut m, self.remotes.len() as u64);
        let (kind, port, name) = match on {
            End::Unix(p) => (2, 0, p.as_str()),
            End::Tcp(Some(h), p) => (1, *p, h.as_str()),
            End::Tcp(None, p) => (0, *p, ""),
            End::Socks => return,
        };
        m.extend([kind, unlink as u8]);
        put_varint(&mut m, mask as u64);
        put_varint(&mut m, port as u64);
        put_str(&mut m, name);
        self.message(M_CTL, &m);
        self.remotes.push(Remote { on: on.clone(), to: to.clone() });
        self.asked += 1;
    }
    /// Whether the server has answered every request for a forwarding.
    pub fn ready(&self) -> bool {
        self.asked == 0
    }
    pub fn forwards(&self) -> usize {
        self.chans.values().filter(|c| c.forward).count()
    }
    /// Whether the command is over and all it wrote has been passed on. For the connection of -W,
    /// whether that is over in both directions.
    pub fn over(&self) -> bool {
        match self.main[..] {
            [] => false,
            [id] => !self.chans.contains_key(&id),
            _ => self.exit.is_some() && self.main.iter().all(|id| self.chans.get(id).map_or(true, |c| c.write_done)),
        }
    }

    // ---- the server's side -------------------------------------------------------------------

    pub fn listen_agent(&mut self, path: &str) -> Result<(), String> {
        let on = End::Unix(path.into());
        self.listeners.push(Listener::new(on, Accept::Agent, false, true, 0o177)?);
        Ok(())
    }
    /// Listens for X11 clients on the first free display; returns its number.
    pub fn listen_x11(&mut self) -> Option<u16> {
        for n in 10..1000 {
            let on = End::Tcp(None, 6000 + n);
            if let Ok(l) = Listener::new(on, Accept::X11, false, false, 0) {
                self.listeners.push(l);
                return Some(n);
            }
        }
        None
    }
    /// Stops listening while the client is out of reach, and starts again when it is back.
    pub fn away(&mut self, away: bool) {
        for l in self.listeners.iter_mut().filter(|l| matches!(l.to, Accept::Forward(_))) {
            if away && !l.away {
                l.close();
                l.away = true;
            } else if !away && l.away {
                l.away = l.open().is_err();
            }
        }
    }
    /// Whether the server's work is done: its command has ended and nothing is left open.
    pub fn finished(&self) -> bool {
        self.exited && self.procs.is_empty() && self.chans.is_empty() && self.listeners.iter().all(|l| !matches!(l.to, Accept::Forward(_)))
    }
    pub fn child_ended(&mut self, pid: i32, status: i32) {
        let Some((id, pty)) = self.procs.remove(&pid) else { return };
        let (code, sig) = if WIFEXITED(status) { (WEXITSTATUS(status), 0) } else { (255, WTERMSIG(status)) };
        let mut m = vec![C_EXIT];
        for x in [id, code as u64, sig as u64] {
            put_varint(&mut m, x);
        }
        self.message(M_CTL, &m);
        self.exited = true;
        if let Some(c) = self.chans.get_mut(&id) {
            if pty {
                // Children in the background may keep the terminal; its session is over all the same.
                while let Io::N(n) = read_fd(c.r, &mut self.buf) {
                    c.out.push(&self.buf[..n]);
                }
                c.read_done = true;
            }
            c.finish_write();
        }
    }

    fn start(&mut self, id: u64, m: &[u8]) -> Option<()> {
        let flags = *m.first()?;
        let mut at = 1;
        let err = get_varint(m, &mut at)?;
        let (cols, rows) = (get_varint(m, &mut at)? as usize, get_varint(m, &mut at)? as usize);
        let text = get_str(m, &mut at)?;
        let shell = crate::server::shell();
        let base = shell.rsplit('/').next().unwrap_or("sh").to_string();
        let command = if flags & 1 != 0 { crate::server::subsystem(&text)? } else { text };
        let argv = if flags & 3 != 0 { vec![base, "-c".into(), command] } else { vec![format!("-{base}")] };
        if flags & 4 != 0 {
            let env = [("TERM".to_string(), self.term.clone())];
            let (pid, fd) = spawn_pty(cols.clamp(2, 2000), rows.clamp(2, 1000), &shell, &argv, &env, None)?;
            let mut c = Chan::new(fd, fd, Wait::No);
            c.forward = false;
            self.chans.insert(id, c);
            self.short(M_EOF, err, None);
            self.short(M_ROOM, err, Some(0));
            self.procs.insert(pid, (id, true));
            return Some(());
        }
        // Socket pairs, as sshd uses: some shells look for one to tell that they were started remotely.
        let (pid, io, e) = spawn_piped(&shell, &argv)?;
        for (id, fd) in [(id, io), (err, e)] {
            nonblock(fd);
            let mut c = Chan::new(fd, fd, Wait::No);
            c.forward = false;
            if id == err {
                c.in_eof = true;
                c.finish_write();
            }
            self.chans.insert(id, c);
        }
        self.procs.insert(pid, (id, false));
        Some(())
    }

    // ---- frames ------------------------------------------------------------------------------

    /// Acts on everything that has arrived. False if the stream makes no sense.
    pub fn receive(&mut self, now: u64) -> bool {
        while let Some((k, b)) = self.link.pop() {
            if self.frame(k, &b, now).is_none() {
                return false;
            }
        }
        true
    }

    fn frame(&mut self, k: u8, b: &[u8], now: u64) -> Option<()> {
        if k <= M_CTL {
            self.partial.extend_from_slice(b.get(1..)?);
            if b[0] != 0 {
                return (self.partial.len() < 1 << 24).then_some(());
            }
            let m = std::mem::take(&mut self.partial);
            return match k {
                M_OPEN => self.on_open(&m, now),
                M_CLOSE => self.on_close(&m),
                _ => self.on_ctl(&m),
            };
        }
        let mut at = 0;
        let id = get_varint(b, &mut at)?;
        match k {
            M_DATA | M_PACKED => {
                let data = if k == M_DATA {
                    &b[at..]
                } else {
                    // Decoded even if nobody wants it: later data may refer to it.
                    self.raw.clear();
                    self.dec.decode(&b[at..], &mut self.raw)?;
                    &self.raw[..]
                };
                if let Some(c) = self.chans.get_mut(&id).filter(|c| !c.write_done) {
                    if c.inq.len() + data.len() > WINDOW + AHEAD {
                        return None;
                    }
                    c.inq.push(data);
                }
            }
            M_EOF => {
                if let Some(c) = self.chans.get_mut(&id) {
                    c.in_eof = true;
                }
            }
            _ => {
                let n = get_varint(b, &mut at)? as usize;
                if let Some(c) = self.chans.get_mut(&id) {
                    if n == 0 {
                        c.peer_done = true;
                        c.finish_read();
                        c.out.clear();
                    } else {
                        c.credit = c.credit.saturating_add(n);
                    }
                }
            }
        }
        Some(())
    }

    fn on_open(&mut self, m: &[u8], now: u64) -> Option<()> {
        let mut at = 0;
        let id = get_varint(m, &mut at)?;
        let what = *m.get(at)?;
        at += 1;
        if id & 1 == self.server as u64 || self.chans.contains_key(&id) {
            return None;
        }
        if self.server != (what <= O_UNIX) {
            return None;
        }
        let (to, wait) = match what {
            O_EXEC => {
                if self.start(id, &m[at..]).is_none() {
                    self.refuse(id, "cannot start the program");
                }
                return Some(());
            }
            O_TCP => {
                let p = get_u16(m, &mut at)?;
                (Some(End::Tcp(Some(get_str(m, &mut at)?), p)), Wait::Connect)
            }
            O_UNIX => (Some(End::Unix(get_str(m, &mut at)?)), Wait::Connect),
            O_FORWARDED => match &self.remotes.get(get_varint(m, &mut at)? as usize)?.to {
                End::Socks => (None, Wait::PeerSocks(false)),
                t => (Some(t.clone()), Wait::Connect),
            },
            O_AGENT => match &self.agent {
                Some(p) => (Some(End::Unix(p.clone())), Wait::Connect),
                None => (None, Wait::No),
            },
            O_X11 => match &self.x11 {
                Some(x) if now < x.until => (None, Wait::Cookie),
                _ => (None, Wait::No),
            },
            _ => return None,
        };
        if to.is_none() && matches!(wait, Wait::No) {
            self.refuse(id, "not allowed");
            return Some(());
        }
        self.chans.insert(id, Chan::new(-1, -1, wait));
        if let Some(t) = to {
            self.connect(id, t, what == O_AGENT);
        }
        Some(())
    }

    fn on_close(&mut self, m: &[u8]) -> Option<()> {
        let mut at = 0;
        let id = get_varint(m, &mut at)?;
        let why = get_str(m, &mut at)?;
        self.chans.remove(&id);
        if self.main.contains(&id) {
            self.fatal = Some(why);
        } else if !self.server {
            self.log.push(format!("open failed: {why}"));
        }
        Some(())
    }

    fn on_ctl(&mut self, m: &[u8]) -> Option<()> {
        let mut at = 1;
        match (*m.first()?, self.server) {
            (C_LISTEN, true) => {
                let req = get_varint(m, &mut at)?;
                let (kind, unlink) = (*m.get(at)?, *m.get(at + 1)? != 0);
                at += 2;
                let mask = get_varint(m, &mut at)? as u32;
                let port = get_u16(m, &mut at)?;
                let name = get_str(m, &mut at)?;
                // The administrator's GatewayPorts setting decides who can reach the port.
                let host = Some(name.clone()).filter(|_| kind == 1 && self.wide.is_none());
                let on = if kind == 2 { End::Unix(name) } else { End::Tcp(host, port) };
                let wide = self.wide == Some(true);
                let r = Listener::new(on, Accept::Forward(req), wide, unlink, mask);
                let mut a = vec![C_LISTENING];
                put_varint(&mut a, req);
                match r {
                    Ok(l) => {
                        a.push(1);
                        put_varint(&mut a, if let End::Tcp(_, got) = l.on { got as u64 } else { 0 });
                        self.listeners.push(l);
                    }
                    Err(e) => {
                        a.push(0);
                        put_str(&mut a, &e);
                    }
                }
                self.message(M_CTL, &a);
            }
            (C_LISTENING, false) => {
                let r = self.remotes.get(get_varint(m, &mut at)? as usize)?;
                self.asked = self.asked.checked_sub(1)?;
                let ok = *m.get(at)? == 1;
                at += 1;
                if !ok {
                    let e = get_str(m, &mut at)?;
                    self.log.push(format!("remote port forwarding failed for {}: {e}", r.on));
                    if self.strict {
                        self.fatal = Some("Could not request remote forwarding.".into());
                    }
                } else if matches!(r.on, End::Tcp(_, 0)) {
                    self.log.push(format!("Allocated port {} for remote forward to {}", get_varint(m, &mut at)?, r.to));
                }
            }
            (C_EXIT, false) => {
                get_varint(m, &mut at)?;
                self.exit = Some(get_varint(m, &mut at)? as i32);
            }
            (C_SIZE, true) => {
                let id = get_varint(m, &mut at)?;
                let (c, r) = (get_varint(m, &mut at)? as usize, get_varint(m, &mut at)? as usize);
                if let Some(x) = self.chans.get(&id).filter(|x| x.r >= 0) {
                    set_term_size(x.r, c.clamp(2, 2000), r.clamp(2, 1000));
                }
            }
            _ => return None,
        }
        Some(())
    }

    // ---- descriptors -------------------------------------------------------------------------

    /// Adds what to poll for. The same slice, from the same place, goes to `transfer`.
    pub fn fds(&mut self, f: &mut Vec<pollfd>) {
        self.base = f.len();
        f.push(pfd(self.wake[0], POLLIN));
        for l in &self.listeners {
            f.extend(l.fds.iter().map(|fd| pfd(*fd, POLLIN)));
        }
        self.accepting = f.len() - self.base - 1;
        self.polled.clear();
        for (id, c) in &self.chans {
            if c.r >= 0 && !c.read_done && c.out.len() < AHEAD && !matches!(c.wait, Wait::Request) {
                f.push(pfd(c.r, POLLIN));
                self.polled.push((*id, true));
            }
            if c.w >= 0 && !c.write_done && !c.inq.is_empty() && matches!(c.wait, Wait::No | Wait::Socks(_)) {
                f.push(pfd(c.w, POLLOUT));
                self.polled.push((*id, false));
            }
        }
    }

    /// Accepts connections and moves bytes between the descriptors and our buffers.
    pub fn transfer(&mut self, f: &[pollfd], now: u64) {
        let f = &f[self.base..];
        if f[0].revents != 0 {
            while let Io::N(_) = read_fd(self.wake[0], &mut [0; 64]) {}
        }
        while let Ok((id, r)) = self.done.try_recv() {
            self.connecting -= 1;
            match (r, self.chans.get_mut(&id)) {
                (Ok(fd), Some(c)) => {
                    cloexec(fd);
                    (c.r, c.w, c.wait) = (fd, fd, Wait::No);
                }
                (Ok(fd), None) => {
                    unsafe { close(fd) };
                }
                (Err(e), Some(_)) => self.refuse(id, &format!("connect failed: {e}")),
                _ => {}
            }
        }
        let mut new = vec![];
        // Listeners added since `fds` come last and wait for the next round.
        let all = self.listeners.iter().flat_map(|l| l.fds.iter().map(move |fd| (*fd, &l.to)));
        for ((fd, to), _) in all.zip(&f[1..=self.accepting]).filter(|x| x.1.revents != 0) {
            for _ in 0..64 {
                let c = unsafe { accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
                if c < 0 {
                    break;
                }
                new.push((c, to.clone()));
            }
        }
        for (fd, to) in new {
            self.accepted(fd, to);
        }
        for (k, (id, read)) in std::mem::take(&mut self.polled).into_iter().enumerate() {
            if !read || f.get(1 + self.accepting + k).map_or(true, |p| p.revents == 0) {
                continue;
            }
            let Some(c) = self.chans.get_mut(&id) else { continue };
            match read_fd(c.r, &mut self.buf) {
                Io::N(n) => c.out.push(&self.buf[..n]),
                Io::Again => {}
                Io::Closed => c.read_done = true,
            }
        }
        let ids: Vec<u64> = self.chans.keys().copied().collect();
        for id in ids {
            self.advance(id, now);
        }
    }

    fn accepted(&mut self, fd: i32, to: Accept) {
        nonblock(fd);
        cloexec(fd);
        let on: c_int = 1;
        unsafe { setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on as *const _ as *const c_void, 4) };
        let wait = if matches!(to, Accept::To(End::Socks)) { Wait::Socks(false) } else { Wait::No };
        let id = self.add(Chan::new(fd, fd, wait));
        match to {
            Accept::To(End::Socks) => {}
            Accept::To(e) => self.open(id, &end_request(&e)),
            Accept::Forward(req) => {
                let mut m = vec![O_FORWARDED];
                put_varint(&mut m, req);
                self.open(id, &m);
            }
            Accept::Agent => self.open(id, &[O_AGENT]),
            Accept::X11 => self.open(id, &[O_X11]),
        }
    }

    /// Takes one stream as far as it can go without the link.
    fn advance(&mut self, id: u64, now: u64) {
        let Some(c) = self.chans.get_mut(&id) else { return };
        if let Wait::Socks(greeted) | Wait::PeerSocks(greeted) = c.wait {
            let ours = matches!(c.wait, Wait::Socks(_));
            let (from, to) = if ours { (&mut c.out, &mut c.inq) } else { (&mut c.inq, &mut c.out) };
            match socks(from.data(), greeted) {
                Socks::More => {
                    if if ours { c.read_done } else { c.in_eof } {
                        self.refuse(id, "incomplete request");
                    }
                }
                Socks::Reply(n, a) => {
                    from.eat(n);
                    to.push(&a);
                    c.eaten += if ours { 0 } else { n };
                    c.wait = if ours { Wait::Socks(true) } else { Wait::PeerSocks(true) };
                    return self.advance(id, now);
                }
                Socks::Go(_, _, end) if !ours && !permitted(&self.permit, &end) => {
                    self.log.push(format!("refused a connection to {end}: not in PermitRemoteOpen"));
                    return self.refuse(id, "not allowed");
                }
                Socks::Go(n, a, end) => {
                    from.eat(n);
                    to.push(&a);
                    if ours {
                        c.wait = Wait::No;
                        self.open(id, &end_request(&end));
                    } else {
                        c.eaten += n;
                        c.wait = Wait::Connect;
                        self.connect(id, end, false);
                    }
                }
                Socks::Bad(a) => {
                    if ours {
                        write_fd(c.w, &a);
                        self.chans.remove(&id);
                    } else {
                        self.refuse(id, "bad SOCKS request");
                    }
                    return;
                }
            }
        }
        let Some(c) = self.chans.get_mut(&id) else { return };
        if let (Wait::Cookie, Some(x)) = (&c.wait, &self.x11) {
            match cookie_at(c.inq.data()) {
                None if !c.in_eof => {}
                Some(Ok(at)) if c.inq.data()[at.clone()] == x.fake[..] && now < x.until => {
                    // Same length, so only these bytes change.
                    let mut all = c.inq.data().to_vec();
                    all[at].copy_from_slice(&x.real);
                    c.inq.clear();
                    c.inq.push(&all);
                    c.wait = Wait::Connect;
                    let d = x.display.clone();
                    self.connect(id, d, false);
                }
                _ => {
                    self.log.push("refused an X11 connection with the wrong cookie".into());
                    return self.refuse(id, "wrong cookie");
                }
            }
        }
        let Some(c) = self.chans.get_mut(&id) else { return };
        if c.w >= 0 && !c.write_done && !c.inq.is_empty() {
            let before = c.inq.len();
            let ok = c.inq.write_to(c.w);
            c.eaten += before - c.inq.len();
            if !ok {
                c.finish_write();
            }
        }
        let Some(c) = self.chans.get_mut(&id) else { return };
        if c.in_eof && c.inq.is_empty() && c.w >= 0 && !c.write_done {
            if unsafe { isatty(c.w) } == 0 || !self.server {
                c.finish_write();
            }
        }
        if c.eaten > WINDOW / 4 {
            let n = std::mem::take(&mut c.eaten);
            self.short(M_ROOM, id, Some(n));
        }
    }

    fn ready_after(&self, turn: u64) -> Option<u64> {
        let can = |c: &Chan| !c.out.is_empty() && c.credit > 0 && !matches!(c.wait, Wait::Socks(_));
        self.chans.range(turn + 1..).chain(self.chans.range(..=turn)).find(|(_, c)| can(c)).map(|x| *x.0)
    }

    /// Hands the link what it takes, each stream in turn. `send` puts it on the wire.
    pub fn fill(&mut self, now: u64, mut send: impl FnMut(&mut Link, u64)) {
        while let Some(id) = self.ready_after(self.turn) {
            if !self.link.open() {
                send(&mut self.link, now);
                if !self.link.open() {
                    break;
                }
            }
            self.turn = id;
            let fast = self.link.quick();
            let c = self.chans.get_mut(&id).unwrap();
            let mut b = Vec::with_capacity(MAX_BODY);
            put_varint(&mut b, id);
            let n = c.out.len().min(c.credit);
            let (kind, m) = if c.plain > 0 || n < 24 {
                let m = n.min(MAX_BODY - b.len());
                b.extend_from_slice(&c.out.data()[..m]);
                c.plain = c.plain.saturating_sub(m);
                (M_DATA, m)
            } else {
                let (m, z) = self.enc.encode(&c.out.data()[..n], MAX_BODY - b.len(), fast);
                b.extend_from_slice(&z);
                if z.len() * 20 > m * 19 && n >= 1024 {
                    c.dull += 1;
                    if c.dull >= 4 {
                        (c.dull, c.plain) = (3, 1 << 18);
                    }
                } else {
                    c.dull = 0;
                }
                (M_PACKED, m)
            };
            c.out.eat(m);
            c.credit -= m;
            self.link.push(kind, b);
        }
        let (mut ended, mut done) = (vec![], vec![]);
        for (id, c) in &mut self.chans {
            if c.read_done && c.out.is_empty() && !c.eof_sent && !matches!(c.wait, Wait::Socks(_)) {
                c.eof_sent = true;
                ended.push(*id);
            }
            if c.write_done && !c.told_done {
                c.told_done = true;
                done.push(*id);
            }
        }
        for id in ended {
            self.short(M_EOF, id, None);
        }
        for id in done {
            self.short(M_ROOM, id, Some(0));
        }
        self.chans.retain(|_, c| !(c.eof_sent && c.told_done && c.peer_done));
        send(&mut self.link, now);
    }
}
impl Drop for Mux {
    fn drop(&mut self) {
        // The other end of the pipe may still be held by a thread, for which it must stay valid.
        unsafe { close(self.wake[0]) };
    }
}

/// Starts argv with one socket for input and output and one for errors: (pid, io, errors).
fn spawn_piped(prog: &str, argv: &[String]) -> Option<(i32, i32, i32)> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let pair = || UnixStream::pair().ok();
    let ((io, theirs), (e, their_e)) = (pair()?, pair()?);
    let fd = |s: &UnixStream| s.try_clone().ok().map(|s| unsafe { Stdio::from_raw_fd(s.into_raw_fd()) });
    let mut c = Command::new(prog);
    c.arg0(&argv[0]).args(&argv[1..]).stdin(fd(&theirs)?).stdout(fd(&theirs)?).stderr(fd(&their_e)?);
    unsafe {
        c.pre_exec(|| {
            setsid();
            for s in [SIGPIPE, SIGHUP, SIGCHLD, SIGTERM, SIGINT] {
                signal(s, SIG_DFL);
            }
            Ok(())
        });
    }
    let child = c.spawn().ok()?;
    Some((child.id() as i32, io.into_raw_fd(), e.into_raw_fd()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permitted_addresses() {
        let to = |h: &str, p| End::Tcp(Some(h.into()), p);
        let list = "a:1 [::1]:* *:5";
        assert!(permitted(list, &to("a", 1)) && permitted(list, &to("::1", 9)) && permitted(list, &to("x", 5)));
        assert!(!permitted(list, &to("a", 2)) && !permitted(list, &to("b", 1)));
        assert!(permitted("any", &to("a", 2)) && !permitted("none", &to("a", 2)));
    }
    #[test]
    fn socks_requests() {
        let go = |b: &[u8], g| match socks(b, g) {
            Socks::Go(n, _, e) => Some((n, e.to_string())),
            _ => None,
        };
        assert_eq!(go(b"\x04\x01\x00\x50\x01\x02\x03\x04me\0", false), Some((11, "1.2.3.4:80".into())));
        assert_eq!(go(b"\x04\x01\x00\x50\0\0\0\x01me\0a.b\0x", false), Some((15, "a.b:80".into())));
        assert_eq!(go(b"\x05\x01\0\x03\x03a.b\x01\xbb", true), Some((10, "a.b:443".into())));
        assert_eq!(go(b"\x05\x01\0\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\x50", true), Some((22, "[::1]:80".into())));
        assert!(matches!(socks(b"\x05\x01\0", false), Socks::Reply(3, _)));
        assert!(matches!(socks(b"\x05\x01\x02", false), Socks::Bad(_)));
        assert!(matches!(socks(b"GET / HTTP/1.1", false), Socks::Bad(_)));
        for whole in [&b"\x04\x01\x00\x50\0\0\0\x01me\0a.b\0"[..], b"\x05\x02\0\x01"] {
            assert!((0..whole.len()).all(|n| matches!(socks(&whole[..n], false), Socks::More)));
        }
        let whole = b"\x05\x01\0\x03\x03a.b\x01\xbb";
        assert!((0..whole.len()).all(|n| matches!(socks(&whole[..n], true), Socks::More)));
    }
    #[test]
    fn x11_cookie() {
        let mut m = b"l\0\x0b\0\0\0\x12\0\x10\0\0\0MIT-MAGIC-COOKIE-1\0\0".to_vec();
        m.extend([7; 16]);
        assert_eq!(cookie_at(&m), Some(Ok(32..48)));
        assert_eq!(cookie_at(&m[..47]), None);
        m[14] = b'X';
        assert_eq!(cookie_at(&m), Some(Err(())));
    }
}
