use crate::codec::{Decoder, Encoder};
use crate::link::*;
use crate::mux::Mux;
use crate::path::transmit;
use crate::sys::proc_name; // libc has its own proc_name on macOS
use crate::sys::*;
use crate::vt::Vt;
use libc::*;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

#[derive(Default)]
pub struct Args {
    pub size: (usize, usize),
    pub ports: (u16, u16),
    pub term: String,
    pub env: Vec<(String, String)>,
    pub command: Option<String>,
    /// Which links to serve.
    pub terminal: bool,
    pub mux: bool,
    pub aes: bool,
    pub agent: bool,
    /// Whether the program waits until the client has its forwardings.
    pub hold: bool,
    /// The screen number of the client's display.
    pub x11: Option<String>,
    pub subsystem: Option<String>,
    /// The first stream to open, as `Exec::request` puts it.
    pub open: Vec<u8>,
}

const ORPHAN_LIMIT: u64 = 7 * 24 * 3600 * 1_000_000;
/// How long commands and forwardings wait for a client that is out of reach.
const STREAMS_LIMIT: u64 = 12 * 3600 * 1_000_000;
/// Output the terminal model may lag behind by. Most of a long listing is then never drawn at all.
const LAG: usize = 4 << 20;

/// A directory only this user can use, holding one control socket per session.
fn dir() -> Result<PathBuf, String> {
    let uid = unsafe { getuid() };
    let d = match std::env::var("XDG_RUNTIME_DIR") {
        // systemd deletes /run/user/N when the user's last login ends, but sessions go on.
        Ok(d) if !d.is_empty() && !d.starts_with("/run/user/") && std::path::Path::new(&d).is_dir() => PathBuf::from(d).join("mirage"),
        _ => PathBuf::from(format!("/tmp/mirage-{uid}")),
    };
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let _ = std::fs::DirBuilder::new().mode(0o700).create(&d);
    let m = std::fs::symlink_metadata(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err(format!("{} is not private to this user", d.display()));
    }
    Ok(d)
}

fn ask(path: &PathBuf, msg: &str) -> Option<String> {
    let mut s = UnixStream::connect(path).ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(3))).ok()?;
    s.write_all(msg.as_bytes()).ok()?;
    s.shutdown(std::net::Shutdown::Write).ok()?;
    let mut r = String::new();
    s.read_to_string(&mut r).ok()?;
    (!r.is_empty()).then_some(r)
}

/// (name, attached, idle seconds, program) for each live session.
fn sessions() -> Vec<(String, bool, u64, String)> {
    let mut v = vec![];
    let Ok(d) = dir() else { return v };
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        match ask(&e.path(), "info") {
            Some(r) => {
                let mut f = r.trim().splitn(3, ' ');
                v.push((name, f.next() == Some("1"), f.next().and_then(|x| x.parse().ok()).unwrap_or(0), f.next().unwrap_or("").into()));
            }
            None if UnixStream::connect(e.path()).is_err() => drop(std::fs::remove_file(e.path())),
            None => {}
        }
    }
    v.sort();
    v
}

pub fn list() -> i32 {
    let v = sessions();
    if v.is_empty() {
        println!("no sessions");
    }
    for (n, a, idle, prog) in v {
        println!("{n:<8} {:<9} {:>6}s since contact  {prog}", if a { "attached" } else { "detached" }, idle);
    }
    0
}

pub fn kill_session(name: &str) -> i32 {
    match dir().ok().and_then(|d| ask(&d.join(name.replace('/', "")), "kill")) {
        Some(_) => 0,
        None => {
            eprintln!("mrg: no session named {name}");
            1
        }
    }
}

/// Where the client can try to reach us: the address ssh came in on, then our Tailscale ones, which
/// often work when a firewall drops UDP to the public address.
fn server_ip() -> String {
    let mut v = vec![std::env::var("SSH_CONNECTION").ok().and_then(|c| c.split(' ').nth(2).map(String::from)).unwrap_or("-".into())];
    for a in tailnet_ips() {
        if !v.contains(&a) {
            v.push(a);
        }
    }
    v.join(",")
}

// ---- the host's own settings ------------------------------------------------------------------

/// The value sshd uses for a setting, as far as this user may read its configuration.
fn sshd_setting(key: &str, first: &str) -> Option<String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir("/etc/ssh/sshd_config.d").into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().map_or(false, |e| e == "conf")).collect();
    files.sort();
    files.push("/etc/ssh/sshd_config".into());
    for f in files {
        for l in std::fs::read_to_string(f).unwrap_or_default().lines() {
            let mut w = l.split(|c: char| c.is_whitespace() || c == '=').filter(|w| !w.is_empty());
            let k = w.next().unwrap_or("").to_lowercase();
            if k == "match" {
                break;
            }
            if k == key && (first.is_empty() || w.next() == Some(first)) {
                return Some(w.collect::<Vec<_>>().join(" ").trim_matches('"').to_string());
            }
        }
    }
    None
}

pub fn shell() -> String {
    std::env::var("SHELL").ok().filter(|s| !s.is_empty()).unwrap_or("/bin/sh".into())
}

/// The command behind a subsystem such as sftp.
pub fn subsystem(name: &str) -> Option<String> {
    if let Some(c) = sshd_setting("subsystem", name).filter(|c| !c.starts_with("internal-")) {
        return Some(c);
    }
    let dirs = ["/usr/lib/openssh", "/usr/lib/ssh", "/usr/libexec/openssh", "/usr/libexec", "/usr/lib/misc", "/usr/libexec/ssh", "/usr/local/libexec"];
    dirs.iter().map(|d| format!("{d}/sftp-server")).find(|p| name == "sftp" && std::path::Path::new(p).exists())
}

/// Undoes what starting us changed, so that commands find the environment ssh would give them.
fn restore_env(path: bool) {
    if let Ok(p) = std::env::var("MIRAGE_PATH") {
        if path {
            std::env::set_var("PATH", p);
        }
    }
    for k in ["MIRAGE_PATH", "SHLVL", "_", "OLDPWD"] {
        std::env::remove_var(k);
    }
    // A forwarded agent dies with the ssh connection that carried it.
    if std::env::var("SSH_AUTH_SOCK").map_or(false, |s| s.starts_with("/tmp/ssh-") || s.contains("/.ssh/agent/")) {
        std::env::remove_var("SSH_AUTH_SOCK");
    }
    if let Ok(h) = std::env::var("HOME") {
        let _ = std::env::set_current_dir(h);
    }
}

/// Points programs at a display of ours. Returns its cookie, which the client swaps for the real one.
/// (It is made here so that it never appears on a command line, where other users could read it.)
fn start_x11(m: &mut Mux, screen: &str) -> Result<String, String> {
    let mut cookie = [0; 16];
    random(&mut cookie);
    let cookie = hex(&cookie);
    let n = m.listen_x11().ok_or("no free display")?;
    let path = std::env::var("PATH").unwrap_or_default() + ":/usr/bin:/opt/X11/bin:/usr/X11R6/bin";
    let mut c = std::process::Command::new("xauth");
    c.args(["-q", "-"]).env("PATH", path).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null());
    let mut c = c.spawn().map_err(|_| "xauth is not installed on the host")?;
    let _ = write!(c.stdin.take().unwrap(), "remove unix:{n}.{screen}\nadd unix:{n}.{screen} MIT-MAGIC-COOKIE-1 {cookie}\n");
    let _ = c.wait();
    std::env::set_var("DISPLAY", format!("localhost:{n}.{screen}"));
    Ok(cookie)
}

// ---- starting -----------------------------------------------------------------------------------

/// Forks a process that outlives the ssh connection. Returns 0 in it.
fn detach() -> Result<i32, String> {
    unsafe {
        let _ = std::io::stdout().flush();
        let pid = fork();
        if pid < 0 {
            return Err("cannot fork".into());
        }
        if pid == 0 {
            setsid();
            let null = open(c"/dev/null".as_ptr(), O_RDWR);
            for i in 0..3 {
                dup2(null, i);
            }
            if null > 2 {
                close(null);
            }
        }
        Ok(pid)
    }
}

/// Serves a client that has just logged in with ssh: a new terminal, an existing session (`attach`),
/// other streams, or a terminal and other streams.
pub fn start(a: Args, attach: Option<&str>) -> Result<i32, String> {
    let d = dir()?;
    let aes = a.aes && fast_aes();
    if let Some(s) = &a.subsystem {
        if subsystem(s).is_none() {
            return Ok(3); // ssh may still know how
        }
    }
    let fresh = || {
        let (udp, port) = Udp::bind(a.ports.0, a.ports.1).ok_or("no free UDP port in the range")?;
        let mut key = [0; 32];
        random(&mut key);
        Ok::<_, String>((udp, port, key))
    };
    // The relay's sockets exist from the start, so that the first output need not wait for the
    // client to say where it is: it goes back with the login.
    let mut relays = vec![];
    let mut relay = || {
        let (udp, port) = Udp::bind(0, 0).ok_or("cannot open a UDP socket")?;
        relays.push(udp);
        Ok::<_, String>(port)
    };
    let others = if a.terminal && attach.is_none() { sessions().iter().filter(|s| !s.1).count() } else { 0 };
    restore_env(a.command.is_none() || !a.terminal);
    let term = if have_terminfo(&a.term) { a.term.clone() } else { "xterm-256color".into() };
    let mut lanes = vec![];
    let mut mux = None;
    let mut cookie = None;
    if a.mux {
        let (udp, port, key) = fresh()?;
        let mut m = Mux::new(Link::new(&key, aes, true, now()), true);
        m.term = term.clone();
        m.wide = match sshd_setting("gatewayports", "").as_deref() {
            Some("yes") => Some(true),
            Some("clientspecified") => None,
            _ => Some(false),
        };
        match a.x11.as_ref().map(|x| start_x11(&mut m, x)) {
            Some(Ok(c)) => cookie = Some(format!("x11:{c}")),
            Some(Err(e)) => eprintln!("mrg: X11 forwarding does not work: {e}"),
            None => {}
        }
        mux = Some((udp, port, key, m));
    }
    let mut owner = None;
    if let Some(name) = attach {
        let (name, r) = attach_to(&d, name, &format!("attach {} {} {} {}", a.size.0, a.size.1, aes as u8, relay()?))?;
        lanes.push(r.trim().to_string());
        owner = Some(name);
    } else if a.terminal {
        let (udp, port, key) = fresh()?;
        let peer = loopback(&udp, relay()?);
        let pid = detach()?;
        if pid == 0 {
            drop((mux, relays));
            return session(a, &term, &d, (udp, port, peer), Link::new(&key, aes, true, now()));
        }
        lanes.push(format!("{port}:{}", hex(&key)));
        owner = Some(pid.to_string());
    }
    if let Some((udp, port, key, mut m)) = mux {
        let peer = loopback(&udp, relay()?);
        if detach()? == 0 {
            drop(relays);
            if a.agent {
                let p = agent_path(&d, &owner.unwrap_or_else(|| std::process::id().to_string()));
                if m.listen_agent(&p).is_ok() {
                    std::env::set_var("SSH_AUTH_SOCK", &p);
                }
            }
            return streams(m, udp, peer, &a.open);
        }
        lanes.push(format!("{port}:{}", hex(&key)));
    }
    let ports = lanes.clone();
    lanes.extend(cookie);
    println!("MRG2 {} {} {others} {}", aes as u8, server_ip(), lanes.join(" "));
    let _ = std::io::stdout().flush();
    // Until the client has found a direct way, the ssh connection carries its datagrams.
    let ports = ports.iter().filter_map(|l| l.split(':').next()?.parse().ok());
    relay_between(relays.into_iter().zip(ports).collect())
}

fn loopback(udp: &Udp, port: u16) -> Option<Addr> {
    udp.resolve("127.0.0.1", port).first().copied()
}

/// The agent socket belongs to the session, so that it works again after `mrg attach -A`.
fn agent_path(d: &std::path::Path, owner: &str) -> String {
    d.join(format!(".agent-{owner}")).to_string_lossy().into_owned()
}

fn attach_to(d: &std::path::Path, name: &str, msg: &str) -> Result<(String, String), String> {
    let name = if name == "-" {
        let v: Vec<_> = sessions().into_iter().filter(|s| !s.1).collect();
        match v.len() {
            0 => return Err("no detached sessions".into()),
            1 => v[0].0.clone(),
            _ => {
                let l: Vec<String> = v.iter().map(|s| format!("  {} {}", s.0, s.3)).collect();
                return Err(format!("several sessions are detached; name one:\n{}", l.join("\n")));
            }
        }
    } else {
        name.replace('/', "")
    };
    let r = ask(&d.join(&name), msg).filter(|r| r.contains(':')).ok_or(format!("no session named {name}"))?;
    Ok((name, r))
}

/// Serves commands and forwardings until the client is done with them.
fn streams(mut m: Mux, udp: Udp, mut peer: Option<Addr>, open: &[u8]) -> Result<i32, String> {
    let sig = signals(&[SIGCHLD, SIGTERM]);
    unsafe {
        signal(SIGHUP, SIG_IGN);
    }
    let (mut buf, mut out) = (vec![0u8; 65536], vec![]);
    let mut now = now();
    let born = m.link.heard;
    if !open.is_empty() {
        m.requested(open, now);
    }
    loop {
        let mut f = vec![pfd(udp.fd, POLLIN), pfd(sig, POLLIN)];
        m.fds(&mut f);
        let wake = if peer.is_some() { m.link.deadline(now) } else { u64::MAX };
        poll_until(&mut f, wake.min(now + 10_000_000));
        now = crate::sys::now();
        if f[0].revents != 0 {
            for _ in 0..64 {
                let Some((n, from, size)) = udp.recv(&mut buf) else { break };
                for d in buf[..n].chunks_mut(size) {
                    if m.link.receive(d, now) == Some(true) {
                        peer = Some(from);
                    }
                }
            }
            if !m.receive(now) {
                break;
            }
        }
        if f[1].revents != 0 {
            let mut b = [0; 16];
            if let Io::N(n) = read_fd(sig, &mut b) {
                if b[..n].contains(&(SIGTERM as u8)) {
                    break;
                }
            }
            let mut st = 0;
            loop {
                let pid = unsafe { waitpid(-1, &mut st, WNOHANG) };
                if pid <= 0 {
                    break;
                }
                m.child_ended(pid, st);
            }
        }
        m.transfer(&f, now);
        if let Some(p) = &peer {
            m.fill(now, |l, now| transmit(l, &udp, p, &mut out, now));
        }
        // A client checks in every 20 s even when there is nothing to do.
        let quiet = now - m.link.heard;
        m.away(quiet > 90_000_000);
        if m.link.peer_bye.is_some() || quiet > STREAMS_LIMIT || (m.link.heard == born && now - born > 60_000_000) || (m.finished() && m.link.idle() && quiet > 30_000_000) {
            break;
        }
    }
    Ok(0)
}

fn have_terminfo(t: &str) -> bool {
    if t.is_empty() || t.contains('/') {
        return false;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let first = t.as_bytes()[0];
    [format!("{home}/.terminfo"), std::env::var("TERMINFO").unwrap_or_default(), "/etc/terminfo".into(), "/lib/terminfo".into(), "/usr/share/terminfo".into(), "/usr/lib/terminfo".into(), "/usr/local/share/terminfo".into()]
        .iter()
        .any(|d| !d.is_empty() && [format!("{d}/{}/{t}", first as char), format!("{d}/{first:x}/{t}")].iter().any(|p| std::path::Path::new(p).exists()))
}

fn hex(k: &[u8]) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

struct Server {
    udp: Udp,
    port: u16,
    pty: i32,
    pid: i32,
    /// Where to say that the program may start, until that is done.
    gate: Option<i32>,
    link: Link,
    peer: Option<Addr>,
    enc: Encoder,
    dec: Decoder,
    vt: Vt,
    /// Output the terminal model has not seen yet.
    lag: Vec<u8>,
    lag_at: u64,
    pending: Queue,
    pending_at: u64,
    input: Queue,
    out: Vec<u8>,
    typed_at: u64,
    flushed_at: u64,
    state: (u8, u64),
    state_at: u64,
    orphan: bool,
}

impl Server {
    /// Line-mode and echo flags, plus the foreground process group.
    fn tty_state(&self) -> (u8, u64) {
        let f = get_termios(self.pty).map_or(0, |t| (t.c_lflag & ICANON != 0) as u8 | ((t.c_lflag & ECHO != 0) as u8) << 1);
        let g = unsafe { tcgetpgrp(self.pty) };
        (f, g.max(0) as u64)
    }
    fn send_state(&mut self) {
        let s = self.tty_state();
        if s != self.state {
            self.state = s;
            let mut b = vec![s.0];
            put_varint(&mut b, s.1);
            self.link.push(K_STATE, b);
        }
    }
    /// How long to gather output before sending it. Replies to typing leave almost at once;
    /// animations are grouped, in proportion to how late they will arrive anyway.
    fn hold(&self, now: u64) -> u64 {
        let r = self.link.srtt;
        if now - self.typed_at < 250_000 {
            (r / 16.0).min(6_000.0) as u64
        } else if now - self.flushed_at > 200_000 {
            (r / 16.0).min(8_000.0) as u64
        } else {
            (r / 4.0).min(33_000.0) as u64
        }
    }
    fn resize(&mut self, c: usize, r: usize) {
        let (c, r) = (c.clamp(2, 2000), r.clamp(2, 1000));
        self.catch_up();
        set_term_size(self.pty, c, r);
        self.vt.resize(c, r);
    }
    /// Shows the terminal model everything that has been written so far.
    fn catch_up(&mut self) {
        self.vt.feed(&self.lag);
        self.lag.clear();
        self.lag_at = u64::MAX;
    }
    fn repaint(&mut self) {
        self.catch_up();
        self.pending.clear();
        self.pending.push(&self.vt.repaint());
    }
    /// Lets the program start if it was held back.
    fn go(&mut self) {
        if let Some(fd) = self.gate.take() {
            write_fd(fd, &[1]);
            unsafe { close(fd) };
        }
    }
    /// Switches to a fresh key and stream for a newly attached client.
    fn rekey(&mut self, aes: bool, now: u64) -> [u8; 32] {
        self.link.bye = Some(1);
        self.pump(now);
        let mut key = [0; 32];
        random(&mut key);
        self.link = Link::new(&key, aes, true, now);
        self.enc = Encoder::new();
        self.dec = Decoder::new();
        self.peer = None;
        self.state = (255, 0);
        self.repaint();
        self.orphan = false;
        key
    }
    fn pump(&mut self, now: u64) {
        let Some(p) = self.peer else { return };
        transmit(&mut self.link, &self.udp, &p, &mut self.out, now);
    }
    fn flush_output(&mut self, now: u64, force: bool) {
        if self.pending.is_empty() || !(force || now >= self.pending_at) {
            return;
        }
        self.send_state();
        while !self.pending.is_empty() {
            if !self.link.open() {
                self.pump(now);
                if !self.link.open() {
                    return;
                }
            }
            let fast = self.link.quick();
            let (n, body) = self.enc.encode(self.pending.data(), MAX_BODY, fast);
            self.link.push_raw(K_OUT, body, n);
            self.pending.eat(n);
            self.flushed_at = now;
        }
        self.pump(now);
    }
    /// Whether anything but a shell waiting at its prompt is in the foreground. A prompt reads
    /// keys in raw mode; a shell that is running a script does not.
    fn busy(&self) -> bool {
        let (f, g) = self.tty_state();
        let shell = ["sh", "bash", "zsh", "fish", "dash", "ksh", "nu", "elvish"].contains(&proc_name(g as i32).as_str());
        g != self.pid as u64 && !(shell && f & 1 == 0)
    }
}

/// One interactive session: a shell or a program on a pseudo-terminal.
fn session(a: Args, term: &str, d: &std::path::Path, (udp, port, peer): (Udp, u16, Option<Addr>), link: Link) -> Result<i32, String> {
    let sig = signals(&[SIGCHLD, SIGTERM]);
    unsafe {
        signal(SIGHUP, SIG_IGN);
    }
    let shell = shell();
    let base = shell.rsplit('/').next().unwrap().to_string();
    let argv = match &a.command {
        Some(c) => vec![base, "-l".into(), "-c".into(), c.clone()],
        None => vec![format!("-{base}")],
    };
    let me = std::process::id().to_string();
    let mut env = a.env.clone();
    env.extend([("TERM".into(), term.into()), ("MIRAGE".into(), me.clone())]);
    if a.agent {
        env.push(("SSH_AUTH_SOCK".into(), agent_path(d, &me)));
    }
    let gate = a.hold.then(|| {
        let mut p = [0; 2];
        unsafe { pipe(p.as_mut_ptr()) };
        p.iter().for_each(|f| cloexec(*f));
        p
    });
    let (pid, pty) = spawn_pty(a.size.0, a.size.1, &shell, &argv, &env, gate).ok_or("cannot open a pseudo-terminal")?;
    if let Some([r, _]) = gate {
        unsafe { close(r) };
    }
    let sock = d.join(&me);
    let mut ctl: Option<UnixListener> = None;

    let mut now = now();
    let mut s = Server {
        udp,
        port,
        pty,
        pid,
        gate: gate.map(|g| g[1]),
        link,
        peer,
        enc: Encoder::new(),
        dec: Decoder::new(),
        vt: Vt::new(a.size.0, a.size.1, 2000),
        lag: vec![],
        lag_at: u64::MAX,
        pending: Queue::default(),
        pending_at: 0,
        input: Queue::default(),
        out: vec![],
        typed_at: 0,
        flushed_at: 0,
        state: (255, 0),
        state_at: 0,
        orphan: false,
    };
    let born = s.link.heard;
    let mut buf = vec![0u8; 65536];
    let mut exit: Option<(u8, u64)> = None;
    let mut exit_sent = false;
    let mut pty_open = true;

    loop {
        // Until the program may start, nobody else can find this session.
        if ctl.is_none() && s.gate.is_none() {
            let _ = std::fs::remove_file(&sock);
            let l = UnixListener::bind(&sock).map_err(|e| e.to_string())?;
            let _ = l.set_nonblocking(true);
            ctl = Some(l);
        }
        let mut wake = s.link.deadline(now);
        if s.peer.is_none() {
            wake = u64::MAX;
        }
        if !s.pending.is_empty() && s.peer.is_some() && s.link.open() {
            wake = wake.min(s.pending_at);
        }
        if s.state_at != 0 {
            wake = wake.min(s.state_at);
        }
        wake = wake.min(s.lag_at).min(now + 60_000_000);
        if exit.is_some() {
            wake = wake.min(now + 200_000);
        }
        let want_pty = pty_open && s.pending.len() < 1 << 18;
        let mut f = [
            pfd(s.udp.fd, POLLIN),
            pfd(if want_pty || !s.input.is_empty() { s.pty } else { -1 }, if want_pty { POLLIN } else { 0 } | if s.input.is_empty() { 0 } else { POLLOUT }),
            pfd(sig, POLLIN),
            pfd(ctl.as_ref().map_or(-1, |c| c.as_raw_fd()), POLLIN),
        ];
        poll_until(&mut f, wake);
        now = crate::sys::now();

        if f[0].revents != 0 {
            for _ in 0..64 {
                let Some((n, from, size)) = s.udp.recv(&mut buf) else { break };
                for d in buf[..n].chunks_mut(size) {
                    if s.link.receive(d, now) == Some(true) {
                        s.peer = Some(from); // roaming: answer wherever the newest packet came from
                        s.orphan = false;
                    }
                }
            }
            // While the program is held back, what lets it start may be behind any amount of typing.
            while s.input.len() < 1 << 16 || s.gate.is_some() {
                let Some((k, body)) = s.link.pop() else { break };
                match k {
                    K_RAW => s.input.push(&body),
                    K_OUT => {
                        let mut raw = vec![];
                        if s.dec.decode(&body, &mut raw).is_none() {
                            break;
                        }
                        s.input.push(&raw);
                    }
                    K_SIZE => {
                        let mut at = 0;
                        if let (Some(c), Some(r)) = (get_varint(&body, &mut at), get_varint(&body, &mut at)) {
                            s.resize(c as usize, r as usize);
                        }
                    }
                    K_REDRAW => s.repaint(),
                    K_GO => s.go(),
                    K_FILLER => s.link.uniform = true,
                    K_HANGUP => {
                        // Like ssh, closing the window ends an idle shell; running work is kept.
                        s.orphan = true;
                        if !s.busy() {
                            unsafe {
                                kill(-s.pid, SIGHUP);
                                kill(-s.pid, SIGCONT);
                            }
                        }
                    }
                    _ => {}
                }
                if k == K_RAW || k == K_OUT {
                    s.typed_at = now;
                    s.state_at = now + 5_000;
                }
            }
        }
        s.input.write_to(s.pty);
        s.link.hold_back(s.input.len() > 1 << 15 && s.gate.is_none());
        if f[1].revents & !POLLOUT != 0 && want_pty {
            if s.pending.is_empty() {
                s.pending_at = now + s.hold(now);
            }
            while s.pending.len() < 1 << 18 {
                match read_fd(s.pty, &mut buf) {
                    Io::N(n) => {
                        s.lag.extend_from_slice(&buf[..n]);
                        s.pending.push(&buf[..n]);
                    }
                    Io::Again => break,
                    Io::Closed => {
                        pty_open = false;
                        break;
                    }
                }
            }
        }
        if s.lag.len() > LAG || now >= s.lag_at {
            let quiet = s.lag.len() <= LAG;
            s.catch_up();
            if quiet {
                s.lag = vec![];
            }
        } else if !s.lag.is_empty() && s.lag_at == u64::MAX {
            s.lag_at = now + 1_000_000;
        }
        if s.state_at != 0 && now >= s.state_at {
            // Password prompts must be known before the next key is typed.
            s.state_at = if now - s.typed_at < 60_000 { now + 25_000 } else { 0 };
            if s.tty_state() != s.state && (s.tty_state().0 & 3 == 1 || s.state_at == 0) {
                s.send_state();
            }
        }
        if s.peer.is_some() {
            let full = s.pending.len() >= 16384;
            s.flush_output(now, full || !pty_open);
        }

        if f[2].revents != 0 {
            let mut b = [0; 16];
            if let Io::N(n) = read_fd(sig, &mut b) {
                if b[..n].contains(&(SIGTERM as u8)) {
                    unsafe {
                        kill(-s.pid, SIGHUP);
                    }
                }
            }
            let mut st = 0;
            unsafe {
                while waitpid(-1, &mut st, WNOHANG) == s.pid {
                    let c = if WIFEXITED(st) { WEXITSTATUS(st) } else { 128 + WTERMSIG(st) };
                    exit = Some((c as u8, now));
                }
            }
        }
        if let Some((c, at)) = exit {
            // Drain what the shell wrote last, then report its status.
            if !exit_sent && s.pending.is_empty() && (!pty_open || now - at > 100_000) && s.peer.is_some() {
                s.link.push(K_EXIT, vec![c]);
                exit_sent = true;
            }
            if (exit_sent && s.link.idle()) || now - at > 10_000_000 || s.orphan {
                break;
            }
        }

        if f[3].revents != 0 {
            if let Some(Ok((mut c, _))) = ctl.as_ref().map(|c| c.accept()) {
                let _ = c.set_nonblocking(false);
                let _ = c.set_read_timeout(Some(std::time::Duration::from_millis(300)));
                let mut m = String::new();
                let _ = c.read_to_string(&mut m);
                let w: Vec<&str> = m.split_whitespace().collect();
                let quiet = now - s.link.heard;
                match w.first().copied() {
                    Some("info") => {
                        let prog = proc_name(s.tty_state().1 as i32);
                        // Clients check in at least every 20 s. One that is still connecting counts too.
                        let att = !s.orphan && quiet < 45_000_000;
                        let _ = writeln!(c, "{} {} {}", att as u8, quiet / 1_000_000, prog);
                    }
                    Some("attach") => {
                        let z = |i: usize| w.get(i).and_then(|x| x.parse().ok()).unwrap_or(80);
                        s.resize(z(1), z(2));
                        let k = s.rekey(w.get(3) == Some(&"1"), now);
                        s.peer = w.get(4).and_then(|p| loopback(&s.udp, p.parse().ok()?));
                        let _ = writeln!(c, "{}:{}", s.port, hex(&k));
                    }
                    Some("kill") => {
                        let _ = writeln!(c, "ok");
                        s.link.bye = Some(2);
                        unsafe {
                            kill(-s.pid, SIGHUP);
                            kill(s.pid, SIGKILL);
                        }
                    }
                    _ => {}
                }
            }
        }
        s.pump(now);
        if (now - born > 60_000_000 && s.link.heard == born) || (s.gate.is_some() && now - s.link.heard > 60_000_000) || now - s.link.heard > ORPHAN_LIMIT {
            unsafe {
                kill(-s.pid, SIGHUP);
            }
            break;
        }
    }
    let _ = std::fs::remove_file(&sock);
    Ok(0)
}

/// Carries datagrams between an ssh connection and the UDP ports of up to two links: on standard
/// input and output, each is length:u16le, link:u8, bytes.
pub fn relay_to(ports: &[u16]) -> Result<i32, String> {
    relay_between(ports.iter().take(2).filter_map(|p| Some((Udp::bind(0, 0)?.0, *p))).collect())
}
fn relay_between(lanes: Vec<(Udp, u16)>) -> Result<i32, String> {
    let lanes: Vec<(Udp, Addr)> = lanes.into_iter().filter_map(|(u, p)| loopback(&u, p).map(|a| (u, a))).collect();
    let (mut rb, mut wb) = (Queue::default(), Queue::default());
    let mut buf = vec![0u8; 65536];
    nonblock(0);
    nonblock(1);
    loop {
        let mut f = vec![pfd(0, POLLIN), pfd(if wb.is_empty() { -1 } else { 1 }, POLLOUT)];
        f.extend(lanes.iter().map(|l| pfd(l.0.fd, POLLIN)));
        poll_until(&mut f, now() + 60_000_000);
        if f[0].revents != 0 {
            match read_fd(0, &mut buf) {
                Io::N(n) => rb.push(&buf[..n]),
                Io::Again => {}
                Io::Closed => return Ok(0),
            }
            while let [a, b, lane, rest @ ..] = rb.data() {
                let n = u16::from_le_bytes([*a, *b]) as usize;
                let Some(d) = rest.get(..n) else { break };
                if let Some((udp, to)) = lanes.get(*lane as usize) {
                    udp.send(to, d);
                }
                rb.eat(n + 3);
            }
        }
        for (i, (udp, _)) in lanes.iter().enumerate() {
            if f[i + 2].revents == 0 {
                continue;
            }
            while let Some((n, _, size)) = udp.recv(&mut buf) {
                for d in buf[..n].chunks(size) {
                    if wb.len() < 1 << 18 {
                        let l = (d.len() as u16).to_le_bytes();
                        wb.push(&[l[0], l[1], i as u8]);
                        wb.push(d);
                    }
                }
            }
        }
        if !wb.write_to(1) {
            return Ok(0);
        }
    }
}
