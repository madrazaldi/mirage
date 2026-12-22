//! Our end of everything that is not the terminal: commands, copies and forwardings.
use crate::cli::{self, End, Kind, Opts};
use crate::client;
use crate::link::*;
use crate::mux::{connect_request, fd_id, listen_here, Exec, Listener, Mux, X11};
use crate::path::*;
use crate::sys::*;
use libc::*;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::rc::Rc;

/// The link for streams, and its way to the server.
pub struct Side {
    pub mux: Mux,
    path: Path,
    at: usize,
}
impl Side {
    /// Adds what to poll for; returns when to be called next even if nothing happens.
    pub fn watch(&mut self, f: &mut Vec<pollfd>, now: u64) -> u64 {
        f.extend(self.path.fds());
        self.at = f.len();
        self.mux.fds(f);
        self.path.deadline(&self.mux.link, now)
    }
    pub fn step(&mut self, f: &[pollfd], now: u64) -> Result<(), String> {
        self.path.receive(&mut self.mux.link, now);
        if !self.mux.receive(now) {
            return Err("corrupt stream".into());
        }
        if self.mux.link.peer_bye.is_some() {
            return Err("the server has ended the connection".into());
        }
        self.mux.transfer(f, now);
        self.path.tend(&mut self.mux.link, now)?;
        let path = &mut self.path;
        self.mux.fill(now, |l, now| path.send(l, now));
        Ok(())
    }
    fn turn(&mut self, extra: i32) -> Result<bool, String> {
        let mut f = vec![pfd(extra, POLLIN)];
        let wake = self.watch(&mut f, now());
        poll_until(&mut f, wake);
        self.step(&f, now())?;
        Ok(f[0].revents != 0)
    }
    /// Keeps going until no forwarded connection is open.
    pub fn drain(&mut self) {
        while self.mux.forwards() > 0 && self.turn(-1).is_ok() {}
    }
    /// Says goodbye, more than once because nobody waits for an answer.
    pub fn bye(&mut self) {
        for _ in 0..3 {
            self.mux.link.bye = Some(0);
            self.path.send(&mut self.mux.link, now());
        }
    }
}

// ---- X11 -------------------------------------------------------------------------------------------

/// Where the user's display listens, and its screen number.
fn display(d: &str) -> Option<(End, String)> {
    let (host, rest) = d.rsplit_once(':')?;
    let (n, screen) = rest.split_once('.').unwrap_or((rest, "0"));
    let n: u16 = n.parse().ok()?;
    let to = if d.starts_with('/') {
        End::Unix(if std::path::Path::new(d).exists() { d.into() } else { format!("{host}:{n}") })
    } else if host.is_empty() || host == "unix" {
        End::Unix(format!("/tmp/.X11-unix/X{n}"))
    } else {
        End::Tcp(Some(host.into()), 6000u16.checked_add(n)?)
    };
    Some((to, screen.chars().filter(|c| c.is_ascii_digit()).collect()))
}

/// The display's cookie; for -X a new one with fewer rights that expires.
fn x11(o: &Opts) -> Result<(X11, String), String> {
    let d = std::env::var("DISPLAY").ok().filter(|d| !d.is_empty()).ok_or("DISPLAY is not set")?;
    let (to, screen) = display(&d).ok_or("cannot understand DISPLAY")?;
    let xauth = Some(o.conf.get("xauthlocation")).filter(|p| std::path::Path::new(p).exists()).unwrap_or("xauth");
    let run = |args: &[&str]| Command::new(xauth).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    // xauth knows local displays by this name.
    let name = if d.starts_with("localhost:") { format!("unix:{}", d.rsplit(':').next().unwrap()) } else { d.clone() };
    let cookie = |list: String| -> Option<Vec<u8>> {
        let h = list.lines().find(|l| l.contains("MIT-MAGIC-COOKIE-1"))?.split_whitespace().last()?.to_string();
        (0..h.len() / 2).map(|i| u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()).collect::<Option<Vec<u8>>>().filter(|v| v.len() == 16)
    };
    let mut until = u64::MAX;
    let real = if o.conf.on("forwardx11trusted") {
        cookie(run(&["list", &name]))
    } else {
        let limit = o.conf.number("forwardx11timeout");
        let mut r = [0; 8];
        random(&mut r);
        let dir = std::env::temp_dir().join(format!("mrg-{:016x}", u64::from_le_bytes(r)));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|e| e.to_string())?;
        let file = dir.join("xauth").to_string_lossy().into_owned();
        let mut args = vec!["-f", &file, "generate", &d, "MIT-MAGIC-COOKIE-1", "untrusted"];
        let secs = (limit + 60).to_string();
        if limit > 0 {
            args.extend(["timeout", &secs]);
            until = now() + limit * 1_000_000;
        }
        run(&args);
        let c = cookie(run(&["-f", &file, "list", &d]));
        let _ = std::fs::remove_dir_all(&dir);
        if c.is_none() {
            // As ssh does: without rights of its own, a program must not get the full ones.
            return Err("the display does not hand out restricted access; -Y gives full access".into());
        }
        c
    };
    // A display that needs no cookie accepts any.
    let real = real.unwrap_or_else(|| vec![0; 16]);
    Ok((X11 { display: to, real, fake: vec![], until }, screen))
}

// ---- connecting --------------------------------------------------------------------------------------

/// A forked child that goes on in the background (-f) once everything is set up.
struct Background(i32);
impl Background {
    /// Returns in the child only. The parent waits for `ready`, or ends as the child did.
    fn fork() -> Background {
        unsafe {
            let mut p = [0; 2];
            pipe(p.as_mut_ptr());
            let pid = fork();
            if pid != 0 {
                close(p[1]);
                let mut b = [0u8];
                if pid > 0 && read(p[0], b.as_mut_ptr() as *mut c_void, 1) == 1 {
                    _exit(0);
                }
                let mut st = 0;
                waitpid(pid, &mut st, 0);
                _exit(if WIFEXITED(st) { WEXITSTATUS(st) } else { 255 });
            }
            close(p[0]);
            cloexec(p[1]);
            Background(p[1])
        }
    }
    fn ready(&mut self) {
        if self.0 >= 0 {
            unsafe {
                setsid();
                // Whoever waits for our output to end should not wait for the forwardings.
                let null = open(c"/dev/null".as_ptr(), O_RDWR | O_CLOEXEC);
                for fd in 0..3 {
                    dup2(null, fd);
                }
            }
            write_fd(self.0, &[1]);
            unsafe { close(self.0) };
            self.0 = -1;
        }
    }
}

/// A descriptor for the same pipe or terminal that can be made nonblocking without the other
/// programs that use it noticing. Where there is no such thing, the flag is put back at the end.
fn private(fd: i32, flags: i32) -> (i32, Option<(i32, i32)>) {
    unsafe {
        let mut st: stat = std::mem::zeroed();
        if fstat(fd, &mut st) != 0 || !matches!(st.st_mode & S_IFMT, S_IFIFO | S_IFSOCK | S_IFCHR) {
            return (fd, None); // files never make us wait
        }
        if st.st_mode & S_IFMT != S_IFSOCK && cfg!(target_os = "linux") {
            let p = std::ffi::CString::new(format!("/proc/self/fd/{fd}")).unwrap();
            let n = open(p.as_ptr(), flags | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
            if n >= 0 {
                return (n, None);
            }
        }
        let old = fcntl(fd, F_GETFL);
        if old & O_NONBLOCK != 0 {
            return (fd, None);
        }
        nonblock(fd);
        (fd, Some((fd, old)))
    }
}

/// The settings for forwardings: (wide, unlink, mask).
fn manner(o: &Opts) -> (bool, bool, u32) {
    let mask = u32::from_str_radix(o.conf.get("streamlocalbindmask"), 8).unwrap_or(0o177);
    (o.conf.on("gatewayports"), o.conf.on("streamlocalbindunlink"), mask)
}
/// Everything a connection was asked to forward. Local listeners were opened before.
fn forwardings(o: &Opts, m: &mut Mux, local: Vec<Listener>, bad: Vec<String>) {
    let (_, unlink, mask) = manner(o);
    m.strict = o.conf.on("exitonforwardfailure");
    m.permit = o.conf.get("permitremoteopen").into();
    m.listen(local);
    m.log.extend(bad);
    for (on, to) in o.conf.forwards("remoteforward") {
        m.listen_there(&on, &to, unlink, mask);
    }
}
/// The agent to forward, chosen as ssh does.
fn agent(o: &Opts) -> Option<String> {
    let env = |k: &str| std::env::var(k).ok().filter(|s| !s.is_empty());
    let named = |s: &str| match s.strip_prefix('$') {
        Some(k) => env(k.trim_matches(|c| c == '{' || c == '}')),
        None => Some(s.into()),
    };
    match o.conf.get("forwardagent") {
        "" | "no" => None,
        "yes" => match o.conf.get("identityagent") {
            "" | "SSH_AUTH_SOCK" => env("SSH_AUTH_SOCK"),
            "none" => None,
            s => named(s),
        },
        s => named(s),
    }
}

pub fn run(o: Opts, attach: bool) -> Result<i32, String> {
    if cli::known_plain(&o) && !attach {
        cli::use_plain(&o);
    }
    let mut back = o.background.then(Background::fork);
    let o = Rc::new(o);
    let terminal = o.kind == Kind::Terminal;
    let (cols, rows) = term_size(0);
    // Before anything starts on the other side, since this may be reason enough not to.
    let (wide, unlink, mask) = manner(&o);
    let (local, bad) = listen_here(["localforward", "dynamicforward"].iter().flat_map(|k| o.conf.forwards(k)).collect(), wide, unlink, mask);
    let strict = o.conf.on("exitonforwardfailure");
    if strict && !bad.is_empty() {
        bad.iter().for_each(|e| eprintln!("mrg: {e}"));
        return Err("Could not request local forwarding.".into());
    }
    // The shell or command at a terminal starts with the login too, unless it has to wait for these.
    let held = terminal && !attach && strict && !o.conf.forwards("remoteforward").is_empty();
    let agent = agent(&o);
    let x = if o.conf.on("forwardx11") {
        x11(&o).map_err(|e| (!o.quiet).then(|| eprintln!("mrg: no X11 forwarding: {e}"))).ok()
    } else {
        None
    };
    let any = ["localforward", "dynamicforward", "remoteforward"].iter().any(|k| !o.conf.forwards(k).is_empty());
    let mux = !terminal || any || agent.is_some() || x.is_some();

    let mut a = String::from("server ");
    if attach {
        a += &format!("attach {}", client::safe(o.session.as_deref().unwrap_or("-")));
    } else {
        a += "start";
    }
    a += &client::describe(&o, cols, rows);
    for (on, f) in [(terminal, " --terminal"), (mux, " --streams"), (agent.is_some(), " --agent"), (held, " --hold")] {
        if on {
            a += f;
        }
    }
    if let Some((_, screen)) = &x {
        a += &format!(" --x11 {screen}");
    }
    if o.kind == Kind::Subsystem {
        a += &format!(" --subsystem {}", client::safe(o.command.as_deref().unwrap_or("")));
    }
    if let Some(c) = o.command.as_ref().filter(|_| terminal) {
        a += &format!(" -- {}", c.bytes().map(|b| format!("{b:02x}")).collect::<String>());
    }
    // What to run goes along with the login, which saves a round trip. A command that may count on
    // remote forwardings has to wait for those.
    let ask = match &o.kind {
        Kind::Terminal | Kind::Nothing => vec![],
        Kind::Connect(to) => connect_request(to),
        k => Exec { command: o.command.as_deref(), subsystem: *k == Kind::Subsystem, pty: (*k == Kind::PipedTerminal).then_some((cols, rows)) }.request(),
    };
    let early = !ask.is_empty() && ask.len() < 40_000 && o.conf.forwards("remoteforward").is_empty();
    if early {
        a += &format!(" --open {}", ask.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
    let start = match login(&o, &a) {
        Ok(s) => s,
        Err(Fail::Plain(absent)) => {
            drop(local); // ssh wants to listen there itself
            if attach {
                return Err(format!("mrg is not installed on {}. Install it with: mrg install {}", o.host, o.host));
            }
            if absent {
                cli::set_plain(&o, true);
            }
            cli::use_plain(&o)
        }
        Err(Fail::Exit(c, m)) => {
            drop(local);
            if !m.is_empty() {
                eprintln!("mrg: {m}");
            }
            std::process::exit(c)
        }
    };
    if start.lanes.len() != terminal as usize + mux as usize {
        return Err("the server gave an answer that makes no sense".into());
    }
    if start.others > 0 && !attach && !o.quiet {
        eprintln!("mrg: {} detached session{} on {}: mrg attach {}", start.others, if start.others == 1 { "" } else { "s" }, o.host, o.host);
    }
    let now = now();
    let (lanes, aes, cookie) = (start.lanes.clone(), start.aes, start.cookie.clone());
    let info = StartInfo { lanes: lanes.clone(), aes, held };
    let host = Host::new(o.clone(), start, now);
    let mut side = None;
    if mux {
        let n = terminal as usize;
        let mut m = Mux::new(Link::new(&lanes[n].1, aes, false, now), false);
        m.link.ping = true; // the server learns our address even if there is nothing to say yet
        m.agent = agent;
        m.x11 = x.zip(cookie).map(|((x, _), fake)| X11 { fake, ..x });
        side = Some(Side { mux: m, path: Path::new(&host, n, lanes[n].0, now)?, at: 0 });
    }
    if !terminal {
        let mut s = side.unwrap();
        forwardings(&o, &mut s.mux, local, bad);
        return pipes(&o, s, back.as_mut(), if early { vec![] } else { ask });
    }
    if let Some(s) = side.as_mut() {
        forwardings(&o, &mut s.mux, local, bad);
    }
    client::run(&o, &info, Path::new(&host, 0, lanes[0].0, now)?, side)
}

/// What the terminal needs to know of a `Start`.
pub struct StartInfo {
    pub lanes: Vec<(u16, [u8; 32])>,
    pub aes: bool,
    /// Whether the program waits for a K_GO.
    pub held: bool,
}

/// Watches for `~.` when the remote side has a terminal, so that it is possible to leave.
struct Escape {
    key: Option<u8>,
    line: bool,
    held: bool,
}
impl Escape {
    /// Returns what to send on, or None to quit.
    fn filter(&mut self, b: &[u8]) -> Option<Vec<u8>> {
        let mut v = Vec::with_capacity(b.len() + 1);
        for &c in b {
            if std::mem::take(&mut self.held) {
                if c == b'.' {
                    return None;
                }
                if Some(c) != self.key {
                    v.extend(self.key);
                }
            } else if self.line && Some(c) == self.key {
                (self.held, self.line) = (true, false);
                continue;
            }
            self.line = c == b'\r' || c == b'\n';
            v.push(c);
        }
        Some(v)
    }
}

/// Commands without a terminal here, -N and -W.
fn pipes(o: &Opts, mut s: Side, mut back: Option<&mut Background>, mut ask: Vec<u8>) -> Result<i32, String> {
    let sig = signals(&[SIGINT, SIGTERM, SIGHUP, SIGWINCH, SIGQUIT]);
    let mut tio = None;
    let null = || unsafe { open(c"/dev/null".as_ptr(), O_RDWR | O_CLOEXEC) };
    let mut keys = None;
    if o.kind != Kind::Nothing {
        let mut input = if o.no_input { null() } else { 0 };
        // In the background, the command keeps our output and we let go of it. With -W, whoever uses
        // us must see the end of what comes, although we may go on sending.
        let joined = matches!(o.kind, Kind::Connect(_));
        let own = back.is_some() || joined;
        let std = |fd| {
            let d = if own { unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 3) } } else { fd };
            let p = private(d, O_WRONLY);
            if own && p.0 != d {
                unsafe { close(d) };
            }
            p
        };
        let (output, old) = std(1);
        if joined {
            unsafe {
                input = fcntl(input, F_DUPFD_CLOEXEC, 3);
                let n = null();
                dup2(n, 0);
                dup2(n, 1);
                close(n);
            }
            s.mux.stdio(input, output);
        }
        if o.kind == Kind::PipedTerminal && !o.no_input {
            tio = get_termios(0);
            if let Some(t) = &tio {
                set_raw(0, t);
                input = -1; // comes from here, through the filter
                keys = Some(Escape { key: o.escape, line: true, held: false });
            }
        }
        let mut outputs = vec![output];
        if !joined {
            let (error, old_e) = std(2);
            s.mux.exec(input, output, error, own);
            match old_e {
                Some((_, flags)) => s.mux.restore(&[error], flags),
                // The same thing as the output, so that made it nonblocking already.
                None if fd_id(output) == fd_id(error) => outputs.push(error),
                None => {}
            }
        }
        if let Some((_, flags)) = old {
            s.mux.restore(&outputs, flags);
        }
    }
    let every = o.conf.number("serveraliveinterval") * 1_000_000;
    let limit = if every > 0 { every * o.conf.number("serveralivecountmax").max(1) } else { u64::MAX };
    if every > 0 {
        s.path.ping_every = every;
    }
    if !ask.is_empty() {
        s.mux.hold();
    }
    let (mut told, mut stopped) = (false, false);
    let code = loop {
        // With ExitOnForwardFailure, nothing may run before all forwardings are there.
        if !ask.is_empty() && (s.mux.ready() || !s.mux.strict) {
            s.mux.request(&std::mem::take(&mut ask));
        }
        let mut f = vec![pfd(sig, POLLIN), pfd(if keys.is_some() && s.mux.hungry() { 0 } else { -1 }, POLLIN)];
        let wake = s.watch(&mut f, now());
        poll_until(&mut f, wake);
        if f[0].revents != 0 {
            let mut b = [0; 16];
            let Io::N(n) = read_fd(sig, &mut b) else { continue };
            if b[..n].iter().any(|x| *x as i32 != SIGWINCH) {
                stopped = true;
                break Ok(255);
            }
            if tio.is_some() {
                let (c, r) = term_size(0);
                s.mux.resize(c, r);
            }
        }
        if f[1].revents != 0 {
            let mut b = [0; 4096];
            let esc: &mut Escape = keys.as_mut().unwrap();
            match read_fd(0, &mut b) {
                Io::N(n) => match esc.filter(&b[..n]) {
                    Some(v) => s.mux.type_in(&v),
                    None => break Err("disconnected".into()),
                },
                Io::Again => {}
                Io::Closed => {
                    s.mux.end_input();
                    keys = None;
                }
            }
        }
        if let Err(e) = s.step(&f, now()) {
            break Err(e);
        }
        for l in s.mux.log.drain(..).filter(|_| !o.quiet) {
            eprintln!("{}{l}{}", if l.starts_with("Alloc") { "" } else { "mrg: " }, if tio.is_some() { "\r" } else { "" });
        }
        if let Some(e) = s.mux.fatal.take() {
            break Err(if matches!(o.kind, Kind::Connect(_)) { format!("stdio forwarding failed: {e}") } else { e });
        }
        if s.path.connected && s.mux.ready() {
            if let Some(b) = back.take() {
                b.ready();
            }
        }
        if s.mux.over() {
            break Ok(s.mux.exit.unwrap_or(0));
        }
        if s.path.quiet > limit {
            break Err(format!("Timeout, server {} not responding.", o.host));
        }
        if s.path.quiet > 10_000_000 && !told && !o.quiet && unsafe { isatty(2) } == 1 {
            told = true;
            eprintln!("mrg: no contact with {}, still trying{}", o.host, if tio.is_some() { "\r" } else { "" });
        }
        told &= s.path.stuck();
    };
    if let Some(t) = &tio {
        unsafe { tcsetattr(0, TCSADRAIN, t) };
    }
    if code.is_ok() && !stopped {
        for x in [SIGINT, SIGTERM, SIGHUP] {
            unsafe { signal(x, SIG_DFL) };
        }
        s.drain();
    }
    s.bye();
    code
}

// ---- managing hosts ------------------------------------------------------------------------------------

/// `mrg ls|kill host`.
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
    let mut tries = vec![me.with_file_name(format!("mrg-{target}")), format!("{home}/.local/share/mirage/mrg-{target}").into()];
    if target == format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS) {
        tries.push(me);
    }
    let path = tries.iter().find(|p| p.exists()).ok_or(format!("no mrg-{target} binary found next to this one or in ~/.local/share/mirage"))?;
    let mut data = vec![];
    std::fs::File::open(path).and_then(|mut f| f.read_to_end(&mut data)).map_err(|e| e.to_string())?;
    let script = "mkdir -p ~/.local/bin && cat > ~/.local/bin/.mrg.new && chmod 755 ~/.local/bin/.mrg.new && mv -f ~/.local/bin/.mrg.new ~/.local/bin/mrg && ~/.local/bin/mrg version";
    let mut c = ssh_cmd(o, false, &format!("exec sh -c {}", quote(script))).stdin(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    c.stdin.take().unwrap().write_all(&data).map_err(|e| e.to_string())?;
    let ok = c.wait().map(|s| s.success()).unwrap_or(false);
    if !ok {
        return Err("installation failed".into());
    }
    cli::set_plain(o, false);
    eprintln!("installed {} on {} in ~/.local/bin/mrg", path.display(), o.host);
    Ok(0)
}
