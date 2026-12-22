use crate::codec::{Decoder, Encoder};
use crate::link::*;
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
}

const ORPHAN_LIMIT: u64 = 7 * 24 * 3600 * 1_000_000;

/// A directory only this user can use, holding one control socket per session.
fn dir() -> Result<PathBuf, String> {
    let uid = unsafe { getuid() };
    let d = match std::env::var("XDG_RUNTIME_DIR") {
        Ok(d) if !d.is_empty() && std::path::Path::new(&d).is_dir() => PathBuf::from(d).join("mirage"),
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
            eprintln!("mirage: no session named {name}");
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

pub fn attach(name: &str, a: &Args) -> Result<i32, String> {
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
    let r = ask(&dir()?.join(&name), &format!("attach {} {}", a.size.0, a.size.1)).ok_or(format!("no session named {name}"))?;
    println!("MIRAGE1 {} {} 0", r.trim(), server_ip());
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
    link: Link,
    peer: Option<Addr>,
    enc: Encoder,
    dec: Decoder,
    vt: Vt,
    pending: Vec<u8>,
    pending_at: u64,
    input: Vec<u8>,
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
        set_term_size(self.pty, c, r);
        self.vt.resize(c, r);
    }
    /// Switches to a fresh key and stream for a newly attached client.
    fn rekey(&mut self, now: u64) -> [u8; 32] {
        self.link.bye = Some(1);
        self.pump(now);
        let mut key = [0; 32];
        random(&mut key);
        self.link = Link::new(&key, true, now);
        self.enc = Encoder::new();
        self.dec = Decoder::new();
        self.peer = None;
        self.state = (255, 0);
        self.pending = self.vt.repaint();
        self.orphan = false;
        key
    }
    fn pump(&mut self, now: u64) {
        let Some(p) = self.peer else { return };
        while let Some(d) = self.link.poll(now) {
            self.udp.send(&p, &d);
        }
    }
    fn flush_output(&mut self, now: u64, force: bool) {
        while !self.pending.is_empty() && self.link.open() && (force || now >= self.pending_at) {
            self.send_state();
            let (n, body) = self.enc.encode(&self.pending, MAX_BODY);
            self.link.push_raw(K_OUT, body, n);
            self.pending.drain(..n);
            self.flushed_at = now;
            self.pump(now);
        }
    }
    /// Whether anything but a shell waiting at its prompt is in the foreground. A prompt reads
    /// keys in raw mode; a shell that is running a script does not.
    fn busy(&self) -> bool {
        let (f, g) = self.tty_state();
        let shell = ["sh", "bash", "zsh", "fish", "dash", "ksh", "nu", "elvish"].contains(&proc_name(g as i32).as_str());
        g != self.pid as u64 && !(shell && f & 1 == 0)
    }
}

pub fn new(a: Args) -> Result<i32, String> {
    let d = dir()?;
    let others = sessions().iter().filter(|s| !s.1).count();
    let (udp, port) = Udp::bind(a.ports.0, a.ports.1).ok_or("no free UDP port in the range")?;
    let mut key = [0; 32];
    random(&mut key);

    // Detach from ssh: the session outlives the connection that started it.
    unsafe {
        let _ = std::io::stdout().flush();
        let pid = fork();
        if pid < 0 {
            return Err("cannot fork".into());
        }
        if pid > 0 {
            println!("MIRAGE1 {port} {} {} {others}", hex(&key), server_ip());
            return Ok(0);
        }
        setsid();
        let null = open(c"/dev/null".as_ptr(), O_RDWR);
        for i in 0..3 {
            dup2(null, i);
        }
        if null > 2 {
            close(null);
        }
    }

    let sig = signals(&[SIGCHLD, SIGTERM]);
    unsafe {
        signal(SIGHUP, SIG_IGN);
    }
    let shell = std::env::var("SHELL").ok().filter(|s| !s.is_empty()).unwrap_or("/bin/sh".into());
    let base = shell.rsplit('/').next().unwrap().to_string();
    let argv = match &a.command {
        Some(c) => vec![base, "-l".into(), "-c".into(), c.clone()],
        None => vec![format!("-{base}")],
    };
    let mut env = a.env.clone();
    env.push(("TERM".into(), if have_terminfo(&a.term) { a.term.clone() } else { "xterm-256color".into() }));
    env.push(("MIRAGE".into(), std::process::id().to_string()));
    // A forwarded agent dies with the ssh connection that carried it.
    let agent = std::env::var("SSH_AUTH_SOCK").map_or(false, |s| s.starts_with("/tmp/ssh-") || s.contains("/.ssh/agent/"));
    if let Ok(h) = std::env::var("HOME") {
        let _ = std::env::set_current_dir(h);
    }
    let (pid, pty) = spawn_pty(a.size.0, a.size.1, &shell, &argv, &env, if agent { &["SSH_AUTH_SOCK"] } else { &[] }).ok_or("cannot open a pseudo-terminal")?;
    let sock = d.join(std::process::id().to_string());
    let _ = std::fs::remove_file(&sock);
    let ctl = UnixListener::bind(&sock).map_err(|e| e.to_string())?;
    let _ = ctl.set_nonblocking(true);

    let mut now = now();
    let mut s = Server {
        udp,
        port,
        pty,
        pid,
        link: Link::new(&key, true, now),
        peer: None,
        enc: Encoder::new(),
        dec: Decoder::new(),
        vt: Vt::new(a.size.0, a.size.1, 2000),
        pending: vec![],
        pending_at: 0,
        input: vec![],
        typed_at: 0,
        flushed_at: 0,
        state: (255, 0),
        state_at: 0,
        orphan: false,
    };
    let born = now;
    let mut buf = vec![0u8; 65536];
    let mut exit: Option<(u8, u64)> = None;
    let mut exit_sent = false;
    let mut pty_open = true;

    loop {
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
        wake = wake.min(now + 60_000_000);
        if exit.is_some() {
            wake = wake.min(now + 200_000);
        }
        let want_pty = pty_open && s.pending.len() < 65536;
        let mut f = [
            pfd(s.udp.fd, POLLIN),
            pfd(if want_pty || !s.input.is_empty() { s.pty } else { -1 }, if want_pty { POLLIN } else { 0 } | if s.input.is_empty() { 0 } else { POLLOUT }),
            pfd(sig, POLLIN),
            pfd(ctl.as_raw_fd(), POLLIN),
        ];
        poll_until(&mut f, wake);
        now = crate::sys::now();

        if f[0].revents != 0 {
            for _ in 0..256 {
                let Some((n, from)) = s.udp.recv(&mut buf) else { break };
                if s.link.receive(&mut buf[..n], now) == Some(true) {
                    s.peer = Some(from); // roaming: answer wherever the newest packet came from
                    s.orphan = false;
                }
            }
            while s.input.len() < 1 << 16 {
                let Some((k, body)) = s.link.pop() else { break };
                match k {
                    K_RAW => s.input.extend_from_slice(&body),
                    K_OUT => {
                        if s.dec.decode(&body, &mut s.input).is_none() {
                            break;
                        }
                    }
                    K_SIZE => {
                        let mut at = 0;
                        if let (Some(c), Some(r)) = (get_varint(&body, &mut at), get_varint(&body, &mut at)) {
                            s.resize(c as usize, r as usize);
                        }
                    }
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
        while !s.input.is_empty() {
            match write_fd(s.pty, &s.input) {
                Io::N(n) => drop(s.input.drain(..n)),
                _ => break,
            }
        }
        s.link.hold_back(s.input.len() > 1 << 15);
        if f[1].revents & !POLLOUT != 0 && want_pty {
            if s.pending.is_empty() {
                s.pending_at = now + s.hold(now);
            }
            while s.pending.len() < 65536 {
                match read_fd(s.pty, &mut buf) {
                    Io::N(n) => {
                        s.vt.feed(&buf[..n]);
                        s.pending.extend_from_slice(&buf[..n]);
                    }
                    Io::Again => break,
                    Io::Closed => {
                        pty_open = false;
                        break;
                    }
                }
            }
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
            if let Ok((mut c, _)) = ctl.accept() {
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
                        let k = s.rekey(now);
                        let _ = writeln!(c, "{} {}", s.port, hex(&k));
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
        if (s.peer.is_none() && now - born > 60_000_000 && s.link.heard == born) || now - s.link.heard > ORPHAN_LIMIT {
            unsafe {
                kill(-s.pid, SIGHUP);
            }
            break;
        }
    }
    let _ = std::fs::remove_file(&sock);
    Ok(0)
}

/// Bridges length-prefixed datagrams on stdin/stdout to a session's UDP port.
pub fn relay(port: u16) -> Result<i32, String> {
    let udp = Udp::bind(0, 0).ok_or("cannot open a UDP socket")?.0;
    let to = *udp.resolve("127.0.0.1", port).first().ok_or("no loopback")?;
    let (mut rb, mut wb) = (vec![], vec![]);
    let mut buf = vec![0u8; 65536];
    nonblock(0);
    nonblock(1);
    loop {
        let mut f = [pfd(0, POLLIN), pfd(udp.fd, POLLIN), pfd(if wb.is_empty() { -1 } else { 1 }, POLLOUT)];
        poll_until(&mut f, now() + 60_000_000);
        if f[0].revents != 0 {
            match read_fd(0, &mut buf) {
                Io::N(n) => rb.extend_from_slice(&buf[..n]),
                Io::Again => {}
                Io::Closed => return Ok(0),
            }
            while rb.len() >= 2 {
                let n = u16::from_le_bytes([rb[0], rb[1]]) as usize;
                if rb.len() < n + 2 {
                    break;
                }
                udp.send(&to, &rb[2..n + 2]);
                rb.drain(..n + 2);
            }
        }
        if f[1].revents != 0 {
            while let Some((n, _)) = udp.recv(&mut buf) {
                if wb.len() < 1 << 18 {
                    wb.extend_from_slice(&(n as u16).to_le_bytes());
                    wb.extend_from_slice(&buf[..n]);
                }
            }
        }
        while !wb.is_empty() {
            match write_fd(1, &wb) {
                Io::N(n) => drop(wb.drain(..n)),
                Io::Again => break,
                Io::Closed => return Ok(0),
            }
        }
    }
}
