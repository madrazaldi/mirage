//! Thin wrappers over the POSIX calls both ends need.
use libc::*;
use std::ffi::CString;
use std::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicI32, Ordering};

pub fn put_varint(o: &mut Vec<u8>, mut v: u64) {
    while v >= 128 {
        o.push(v as u8 | 128);
        v >>= 7;
    }
    o.push(v as u8);
}
pub fn get_varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for s in (0..64).step_by(7) {
        let x = *b.get(*at)?;
        *at += 1;
        v |= ((x & 127) as u64) << s;
        if x < 128 {
            return Some(v);
        }
    }
    None
}

/// Bytes added at the end and taken from the front.
#[derive(Default)]
pub struct Queue {
    v: Vec<u8>,
    at: usize,
}
impl Queue {
    pub fn data(&self) -> &[u8] {
        &self.v[self.at..]
    }
    pub fn len(&self) -> usize {
        self.v.len() - self.at
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn push(&mut self, b: &[u8]) {
        if self.at > 1 << 16 && self.at > self.v.len() / 2 {
            self.v.drain(..self.at);
            self.at = 0;
        }
        self.v.extend_from_slice(b);
    }
    pub fn eat(&mut self, n: usize) {
        self.at += n;
        if self.at >= self.v.len() {
            self.clear();
        }
    }
    pub fn clear(&mut self) {
        self.v.clear();
        self.at = 0;
        if self.v.capacity() > 1 << 20 {
            self.v = vec![];
        }
    }
    /// Writes as much as `fd` takes. False once it is closed.
    pub fn write_to(&mut self, fd: i32) -> bool {
        while !self.is_empty() {
            match write_fd(fd, self.data()) {
                Io::N(n) => self.eat(n),
                Io::Again => break,
                Io::Closed => return false,
            }
        }
        true
    }
}

/// Monotonic microseconds.
pub fn now() -> u64 {
    unsafe {
        let mut t: timespec = zeroed();
        clock_gettime(CLOCK_MONOTONIC, &mut t);
        t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000
    }
}

pub fn random(buf: &mut [u8]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(buf)).expect("cannot read /dev/urandom");
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn nonblock(fd: i32) {
    unsafe {
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    }
}
pub fn cloexec(fd: i32) {
    unsafe {
        fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
}

pub enum Io {
    N(usize),
    Again,
    Closed,
}
pub fn read_fd(fd: i32, b: &mut [u8]) -> Io {
    let n = unsafe { read(fd, b.as_mut_ptr() as *mut c_void, b.len()) };
    io_result(n as isize)
}
pub fn write_fd(fd: i32, b: &[u8]) -> Io {
    let n = unsafe { write(fd, b.as_ptr() as *const c_void, b.len()) };
    if n == 0 {
        return Io::Again;
    }
    io_result(n as isize)
}
fn io_result(n: isize) -> Io {
    if n > 0 {
        return Io::N(n as usize);
    }
    if n < 0 && matches!(errno(), EAGAIN | EINTR) {
        return Io::Again;
    }
    Io::Closed
}

pub fn pfd(fd: i32, ev: i16) -> pollfd {
    pollfd { fd, events: ev, revents: 0 }
}
/// Polls until `deadline` (µs), rounding up so timers never spin.
pub fn poll_until(fds: &mut [pollfd], deadline: u64) {
    let t = now();
    let ms = if deadline <= t { 0 } else { ((deadline - t + 999) / 1000).min(60_000) as i32 };
    let n = unsafe { poll(fds.as_mut_ptr(), fds.len() as nfds_t, ms) };
    if n < 0 {
        fds.iter_mut().for_each(|f| f.revents = 0);
    }
}

static SIG_FD: AtomicI32 = AtomicI32::new(-1);
extern "C" fn on_signal(s: c_int) {
    let b = s as u8;
    unsafe {
        let e = errno();
        write(SIG_FD.load(Ordering::Relaxed), &b as *const u8 as *const c_void, 1);
        #[cfg(target_os = "linux")]
        {
            *__errno_location() = e;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = e;
    }
}
/// Delivers signals as bytes on the returned descriptor.
pub fn signals(list: &[i32]) -> i32 {
    unsafe {
        let mut p = [0; 2];
        pipe(p.as_mut_ptr());
        for f in p {
            nonblock(f);
            cloexec(f);
        }
        SIG_FD.store(p[1], Ordering::Relaxed);
        let mut sa: sigaction = zeroed();
        sa.sa_sigaction = on_signal as extern "C" fn(c_int) as usize;
        sa.sa_flags = SA_RESTART;
        for s in list {
            sigaction(*s, &sa, std::ptr::null_mut());
        }
        signal(SIGPIPE, SIG_IGN);
        p[0]
    }
}

pub fn term_size(fd: i32) -> (usize, usize) {
    unsafe {
        let mut w: winsize = zeroed();
        if ioctl(fd, TIOCGWINSZ, &mut w) != 0 || w.ws_col == 0 || w.ws_row == 0 {
            return (80, 24);
        }
        (w.ws_col as usize, w.ws_row as usize)
    }
}
pub fn set_term_size(fd: i32, cols: usize, rows: usize) {
    unsafe {
        let w = winsize { ws_row: rows as u16, ws_col: cols as u16, ws_xpixel: 0, ws_ypixel: 0 };
        ioctl(fd, TIOCSWINSZ, &w);
    }
}
pub fn get_termios(fd: i32) -> Option<termios> {
    unsafe {
        let mut t: termios = zeroed();
        (tcgetattr(fd, &mut t) == 0).then_some(t)
    }
}
pub fn set_raw(fd: i32, t: &termios) {
    unsafe {
        let mut r = *t;
        cfmakeraw(&mut r);
        tcsetattr(fd, TCSADRAIN, &r);
    }
}

/// Starts argv on a new pseudo-terminal; returns (pid, master).
/// Starts a program on a terminal of its own: (pid, terminal). With a `gate`, only once a byte comes
/// through that pipe, and never if it is closed before.
pub fn spawn_pty(cols: usize, rows: usize, prog: &str, argv: &[String], env: &[(String, String)], gate: Option<[i32; 2]>) -> Option<(i32, i32)> {
    let c = |s: &str| CString::new(s).unwrap_or_default();
    let prog = c(prog);
    let args: Vec<CString> = argv.iter().map(|a| c(a)).collect();
    let mut ptrs: Vec<*const c_char> = args.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    for (k, v) in env {
        std::env::set_var(k, v);
    }
    unsafe {
        let mut w = winsize { ws_row: rows as u16, ws_col: cols as u16, ws_xpixel: 0, ws_ypixel: 0 };
        let mut t: termios = zeroed();
        t.c_iflag = ICRNL | IXON | IUTF8;
        t.c_oflag = OPOST | ONLCR;
        t.c_cflag = CS8 | CREAD;
        t.c_lflag = ISIG | ICANON | IEXTEN | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE;
        for (i, v) in [(VINTR, 3), (VQUIT, 28), (VERASE, 127), (VKILL, 21), (VEOF, 4), (VSTART, 17), (VSTOP, 19), (VSUSP, 26), (VREPRINT, 18), (VWERASE, 23), (VLNEXT, 22), (VDISCARD, 15), (VMIN, 1), (VTIME, 0)] {
            t.c_cc[i as usize] = v;
        }
        cfsetspeed(&mut t, B38400);
        let mut master = -1;
        let pid = forkpty(&mut master, std::ptr::null_mut(), &mut t as *mut _ as *mut _, &mut w as *mut _ as *mut _);
        if pid < 0 {
            return None;
        }
        if pid == 0 {
            for s in [SIGPIPE, SIGHUP, SIGCHLD, SIGTERM, SIGINT] {
                signal(s, SIG_DFL);
            }
            if let Some([r, w]) = gate {
                close(w);
                if read(r, &mut [0u8] as *mut _ as *mut c_void, 1) != 1 {
                    _exit(255);
                }
            }
            execvp(prog.as_ptr(), ptrs.as_ptr());
            let m = b"mrg: cannot start the shell\r\n";
            write(2, m.as_ptr() as *const c_void, m.len());
            _exit(127);
        }
        nonblock(master);
        cloexec(master);
        Some((pid, master))
    }
}

pub fn proc_name(pid: i32) -> String {
    #[cfg(target_os = "macos")]
    unsafe {
        let mut b = [0u8; 256];
        let n = libc::proc_name(pid, b.as_mut_ptr() as *mut c_void, 256).max(0) as usize;
        String::from_utf8_lossy(&b[..n]).into_owned()
    }
    #[cfg(not(target_os = "macos"))]
    std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().into()
}

// ---- UDP -------------------------------------------------------------------------------

/// This machine's addresses on a Tailscale network.
pub fn tailnet_ips() -> Vec<String> {
    let mut v = vec![];
    unsafe {
        let mut list: *mut ifaddrs = std::ptr::null_mut();
        if getifaddrs(&mut list) != 0 {
            return v;
        }
        let mut i = list;
        while !i.is_null() {
            let a = (*i).ifa_addr;
            if !a.is_null() && (*a).sa_family as i32 == AF_INET {
                let b = (*(a as *const sockaddr_in)).sin_addr.s_addr.to_ne_bytes();
                if b[0] == 100 && b[1] & 0xC0 == 64 {
                    v.push(std::net::Ipv4Addr::from(b).to_string());
                }
            } else if !a.is_null() && (*a).sa_family as i32 == AF_INET6 {
                let b = (*(a as *const sockaddr_in6)).sin6_addr.s6_addr;
                if b[..6] == [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0] {
                    v.push(std::net::Ipv6Addr::from(b).to_string());
                }
            }
            i = (*i).ifa_next;
        }
        freeifaddrs(list);
    }
    v.truncate(3);
    v
}

#[derive(Clone, Copy)]
pub struct Addr {
    pub s: sockaddr_storage,
    pub len: socklen_t,
}
impl Addr {
    pub fn empty() -> Self {
        unsafe { Addr { s: zeroed(), len: 0 } }
    }
    pub fn set_port(&mut self, p: u16) {
        // sin_port and sin6_port sit at the same offset.
        unsafe { (*(&mut self.s as *mut _ as *mut sockaddr_in)).sin_port = p.to_be() }
    }
    pub fn same(&self, o: &Addr) -> bool {
        fn b(a: &Addr) -> &[u8] {
            unsafe { std::slice::from_raw_parts(a as *const _ as *const u8, a.len as usize) }
        }
        self.len == o.len && b(self) == b(o)
    }
    pub fn v4(&self) -> bool {
        unsafe { self.s.ss_family as i32 == AF_INET || (&*(&self.s as *const _ as *const sockaddr_in6)).sin6_addr.s6_addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255] }
    }
}

pub struct Udp {
    pub fd: i32,
    pub v6: bool,
    /// Whether the kernel splits a batch of datagrams for us.
    #[cfg(target_os = "linux")]
    batches: std::cell::Cell<bool>,
}
#[cfg(target_os = "linux")]
const UDP_SEGMENT: c_int = 103;
#[cfg(target_os = "linux")]
const UDP_GRO: c_int = 104;

impl Udp {
    /// Binds the first free port in lo..=hi (0..=0 lets the kernel choose). Dual-stack if possible.
    pub fn bind(lo: u16, hi: u16) -> Option<(Udp, u16)> {
        unsafe {
            for v6 in [true, false] {
                let fd = socket(if v6 { AF_INET6 } else { AF_INET }, SOCK_DGRAM, 0);
                if fd < 0 {
                    continue;
                }
                nonblock(fd);
                cloexec(fd);
                let big: c_int = 1 << 21;
                for o in [SO_RCVBUF, SO_SNDBUF] {
                    setsockopt(fd, SOL_SOCKET, o, &big as *const _ as *const c_void, 4);
                }
                #[cfg(target_os = "linux")]
                {
                    let on: c_int = 1;
                    setsockopt(fd, IPPROTO_UDP, UDP_GRO, &on as *const _ as *const c_void, 4);
                }
                if v6 {
                    let off: c_int = 0;
                    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off as *const _ as *const c_void, 4);
                }
                for port in lo..=hi {
                    let mut a = Addr::empty();
                    if v6 {
                        let s = &mut *(&mut a.s as *mut _ as *mut sockaddr_in6);
                        s.sin6_family = AF_INET6 as _;
                        s.sin6_port = port.to_be();
                        a.len = size_of::<sockaddr_in6>() as socklen_t;
                    } else {
                        let s = &mut *(&mut a.s as *mut _ as *mut sockaddr_in);
                        s.sin_family = AF_INET as _;
                        s.sin_port = port.to_be();
                        a.len = size_of::<sockaddr_in>() as socklen_t;
                    }
                    if bind(fd, &a.s as *const _ as *const sockaddr, a.len) == 0 {
                        // The port is at the same place for both families.
                        getsockname(fd, &mut a.s as *mut _ as *mut sockaddr, &mut a.len);
                        let port = u16::from_be((*(&a.s as *const _ as *const sockaddr_in)).sin_port);
                        let udp = Udp {
                            fd,
                            v6,
                            #[cfg(target_os = "linux")]
                            batches: true.into(),
                        };
                        return Some((udp, port));
                    }
                }
                close(fd);
            }
            None
        }
    }

    pub fn resolve(&self, host: &str, port: u16) -> Vec<Addr> {
        Udp::lookup(self.v6, host, port)
    }
    pub fn lookup(v6: bool, host: &str, port: u16) -> Vec<Addr> {
        let mut v = vec![];
        let (Ok(h), Ok(p)) = (CString::new(host), CString::new(port.to_string())) else { return v };
        unsafe {
            let mut hints: addrinfo = zeroed();
            hints.ai_socktype = SOCK_DGRAM;
            hints.ai_family = if v6 { AF_UNSPEC } else { AF_INET };
            let mut res = std::ptr::null_mut();
            if getaddrinfo(h.as_ptr(), p.as_ptr(), &hints, &mut res) != 0 {
                return v;
            }
            let mut r = res;
            while !r.is_null() {
                let ai = &*r;
                let mut a = Addr::empty();
                if ai.ai_family == AF_INET && v6 {
                    // Reach IPv4 through the dual-stack socket as ::ffff:a.b.c.d.
                    let s4 = &*(ai.ai_addr as *const sockaddr_in);
                    let s = &mut *(&mut a.s as *mut _ as *mut sockaddr_in6);
                    s.sin6_family = AF_INET6 as _;
                    s.sin6_port = s4.sin_port;
                    s.sin6_addr.s6_addr[10] = 0xff;
                    s.sin6_addr.s6_addr[11] = 0xff;
                    s.sin6_addr.s6_addr[12..].copy_from_slice(&s4.sin_addr.s_addr.to_ne_bytes());
                    a.len = size_of::<sockaddr_in6>() as socklen_t;
                } else {
                    std::ptr::copy_nonoverlapping(ai.ai_addr as *const u8, &mut a.s as *mut _ as *mut u8, ai.ai_addrlen as usize);
                    a.len = ai.ai_addrlen;
                }
                if !v.iter().any(|x: &Addr| x.same(&a)) {
                    v.push(a);
                }
                r = ai.ai_next;
            }
            freeaddrinfo(res);
        }
        v
    }

    pub fn send(&self, a: &Addr, d: &[u8]) {
        unsafe {
            sendto(self.fd, d.as_ptr() as *const c_void, d.len(), 0, &a.s as *const _ as *const sockaddr, a.len);
        }
    }
    /// Sends datagrams of `size` bytes each (the last may be shorter) that lie end to end in `d`.
    pub fn send_batch(&self, a: &Addr, d: &[u8], size: usize) {
        #[cfg(target_os = "linux")]
        if d.len() > size && self.batches.get() {
            unsafe {
                let mut iov = iovec { iov_base: d.as_ptr() as *mut c_void, iov_len: d.len() };
                let mut ctl = [0u64; 4];
                let mut m: msghdr = zeroed();
                m.msg_name = &a.s as *const _ as *mut c_void;
                m.msg_namelen = a.len;
                m.msg_iov = &mut iov;
                m.msg_iovlen = 1;
                m.msg_control = ctl.as_mut_ptr() as *mut c_void;
                m.msg_controllen = CMSG_SPACE(2) as _;
                let c = CMSG_FIRSTHDR(&m);
                (*c).cmsg_level = IPPROTO_UDP;
                (*c).cmsg_type = UDP_SEGMENT;
                (*c).cmsg_len = CMSG_LEN(2) as _;
                (CMSG_DATA(c) as *mut u16).write_unaligned(size as u16);
                if sendmsg(self.fd, &m, 0) >= 0 || !matches!(errno(), EINVAL | EIO | EMSGSIZE | ENOPROTOOPT | EOPNOTSUPP) {
                    return;
                }
                self.batches.set(false);
            }
        }
        for p in d.chunks(size) {
            self.send(a, p);
        }
    }
    /// Receives datagrams of the returned size (the last may be shorter), end to end.
    pub fn recv(&self, b: &mut [u8]) -> Option<(usize, Addr, usize)> {
        let mut a = Addr::empty();
        loop {
            a.len = size_of::<sockaddr_storage>() as socklen_t;
            #[cfg(target_os = "linux")]
            let (n, size) = unsafe {
                let mut iov = iovec { iov_base: b.as_mut_ptr() as *mut c_void, iov_len: b.len() };
                let mut ctl = [0u64; 8];
                let mut m: msghdr = zeroed();
                m.msg_name = &mut a.s as *mut _ as *mut c_void;
                m.msg_namelen = a.len;
                m.msg_iov = &mut iov;
                m.msg_iovlen = 1;
                m.msg_control = ctl.as_mut_ptr() as *mut c_void;
                m.msg_controllen = 64;
                let n = recvmsg(self.fd, &mut m, 0);
                let mut size = 0;
                if n >= 0 {
                    a.len = m.msg_namelen;
                    let c = CMSG_FIRSTHDR(&m);
                    if !c.is_null() && (*c).cmsg_level == IPPROTO_UDP && (*c).cmsg_type == UDP_GRO {
                        size = (CMSG_DATA(c) as *const c_int).read_unaligned() as usize;
                    }
                }
                (n, size)
            };
            #[cfg(not(target_os = "linux"))]
            let (n, size) = unsafe { (recvfrom(self.fd, b.as_mut_ptr() as *mut c_void, b.len(), 0, &mut a.s as *mut _ as *mut sockaddr, &mut a.len), 0) };
            if n >= 0 {
                return Some((n as usize, a, if size > 0 { size } else { (n as usize).max(1) }));
            }
            // An ICMP error from an earlier send surfaces here; it says nothing about the next datagram.
            if !matches!(errno(), ECONNREFUSED | EHOSTUNREACH | ENETUNREACH | EINTR) {
                return None;
            }
        }
    }
}
impl Drop for Udp {
    fn drop(&mut self) {
        unsafe {
            close(self.fd);
        }
    }
}
