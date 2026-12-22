//! Encrypted, roaming, reliable-ordered frame transport over datagrams.
//!
//! datagram  = seq:u32le ciphertext tag:16           nonce = dir, 0,0,0, seq:u64le
//! plaintext = ack:varint flags:u8 [n:varint (gap:varint len:varint)*n] [ts:u16] [echo:u16] [bye:u8] frame*
//! frame     = idx:varint (first absolute, then gap) (len<<3|kind):varint body
use crate::sys::{get_varint, put_varint};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::{aead::AeadInPlace, ChaCha20Poly1305, KeyInit};
use std::collections::{BTreeSet, VecDeque};

pub const DATAGRAM: usize = 1200; // fits Tailscale/WireGuard's 1280-byte MTU over IPv4 and IPv6
pub const MAX_BODY: usize = 1130;
/// Decompressed output allowed in flight. Bounds how much is left to draw after Ctrl-C.
const MAX_RAW: usize = 2 << 20;
/// Most bytes in flight: enough for a gigabit with a 100 ms round trip.
pub const MAX_WINDOW: usize = 16 << 20;
/// Most ranges of received frames reported at once.
const MAX_RANGES: usize = 24;
const F_SACK: u8 = 1;
const F_TS: u8 = 2;
const F_ECHO: u8 = 4;
const F_STOP: u8 = 8;
const F_PING: u8 = 16;
const F_BYE: u8 = 32;
const F_PAD: u8 = 64; // the last byte says how many bytes at the end are padding
/// Full datagrams on quick links are padded to one size, so that the kernel can take them in batches.
const PADDED: usize = 1176;
/// Size of all small datagrams while key presses are being hidden.
const UNIFORM: usize = 160;

pub const K_OUT: u8 = 0; // compressed bytes
pub const K_RAW: u8 = 1; // plain bytes
pub const K_SIZE: u8 = 2; // cols, rows
pub const K_STATE: u8 = 3; // tty flags, foreground process group
pub const K_EXIT: u8 = 4; // exit status
pub const K_HANGUP: u8 = 5; // the client's terminal went away
pub const K_REDRAW: u8 = 6; // the client needs the whole screen again
pub const K_FILLER: u8 = 7; // stands in for a key that was not pressed (--hide-typing)
/// From the client: the forwardings are there, so the program may start (--hold). There are only eight
/// kinds; the server alone sends a K_EXIT.
pub const K_GO: u8 = K_EXIT;

/// Whether this processor has instructions for AES-GCM, which make it the faster choice.
pub fn fast_aes() -> bool {
    #[cfg(target_arch = "x86_64")]
    return is_x86_feature_detected!("aes") && is_x86_feature_detected!("pclmulqdq");
    #[cfg(target_arch = "aarch64")]
    return cfg!(aes_armv8) && std::arch::is_aarch64_feature_detected!("aes") && std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    false
}

enum Cipher {
    ChaCha(ChaCha20Poly1305),
    Aes(Box<Aes256Gcm>),
}
impl Cipher {
    fn seal(&self, n: [u8; 12], d: &mut [u8]) -> [u8; 16] {
        match self {
            Cipher::ChaCha(c) => c.encrypt_in_place_detached(&n.into(), b"", d),
            Cipher::Aes(c) => c.encrypt_in_place_detached(&n.into(), b"", d),
        }
        .expect("encrypt")
        .into()
    }
    fn open(&self, n: [u8; 12], d: &mut [u8], tag: &[u8]) -> bool {
        match self {
            Cipher::ChaCha(c) => c.decrypt_in_place_detached(&n.into(), b"", d, tag.into()),
            Cipher::Aes(c) => c.decrypt_in_place_detached(&n.into(), b"", d, tag.into()),
        }
        .is_ok()
    }
}

/// A set of numbers kept as sorted, disjoint, half-open ranges.
#[derive(Default)]
struct Ranges(Vec<(u64, u64)>);
impl Ranges {
    /// Adds a..b, calling `new` for each part that was not in the set.
    fn insert(&mut self, a: u64, b: u64, mut new: impl FnMut(u64, u64)) {
        let i = self.0.partition_point(|r| r.1 < a);
        let mut j = i;
        let (mut lo, mut hi, mut at) = (a, b, a);
        while j < self.0.len() && self.0[j].0 <= b {
            let (x, y) = self.0[j];
            if at < x {
                new(at, x.min(b));
            }
            at = at.max(y);
            lo = lo.min(x);
            hi = hi.max(y);
            j += 1;
        }
        if at < b {
            new(at, b);
        }
        if j == i + 1 {
            self.0[i] = (lo, hi);
        } else {
            self.0.splice(i..j, [(lo, hi)]);
        }
    }
    fn drop_below(&mut self, x: u64) {
        let n = self.0.partition_point(|r| r.1 <= x);
        self.0.drain(..n);
        if let Some(r) = self.0.first_mut() {
            r.0 = r.0.max(x);
        }
    }
}

struct Frame {
    kind: u8,
    body: Vec<u8>,
    raw: usize,
    pn: u64,
    at: u64,
    sends: u32,
    flying: bool,
    acked: bool,
}

pub struct Link {
    aead: Cipher,
    dir: u8,
    seq: u64,
    top: u64, // highest seq received + 1
    seen: [u64; 16],
    // sending
    pub una: u64,
    q: VecDeque<Frame>,
    fresh: usize, // q index of the first never-sent frame
    lost: BTreeSet<u64>,
    /// (packet, frame, time) for each transmission, in order, until acknowledged or given up on.
    sent: VecDeque<(u64, u64, u64)>,
    have: Ranges, // frames past `una` the peer is known to have
    flying: usize,
    raw: usize,
    pto_at: u64,
    backoff: u32,
    dups: VecDeque<(u64, u64)>, // (due, frame)
    pick: Vec<u64>,
    pub ping: bool,
    /// Whether to make all small datagrams the same size.
    pub uniform: bool,
    // receiving
    next: u64,
    early: VecDeque<Option<(u8, Vec<u8>)>>, // frames after `next`
    got: Ranges,
    last_got: u64,
    ready: VecDeque<(u8, Vec<u8>)>,
    ack_at: u64, // 0 = none due
    ack_bytes: usize,
    pub ack_delay: u64,
    echo: Option<(u16, u64)>,
    stop: bool,
    peer_stop: bool,
    stop_probe: u64,
    pub bye: Option<u8>,
    pub peer_bye: Option<u8>,
    pub heard: u64,
    // timing and congestion
    pub srtt: f64,
    rttvar: f64,
    min_rtt: [f64; 2],
    min_at: u64,
    round_min: f64,
    round_at: u64,
    round_sent: u32,
    round_lost: u32,
    limited: bool,
    tight: u32, // round trips in a row in which the window held something up
    delivered: usize,
    rates: [f64; 8], // bytes per µs over recent busy round trips
    round: usize,
    full_rate: f64,
    flat: u32,
    slow_start: bool,
    pub cwnd: usize,
    credit: f64,
    credit_at: u64,
    pub loss: f64,
    pub sent_bytes: u64,
    pub sent_packets: u64,
    pub retransmits: u64,
}

fn ts(now: u64) -> u16 {
    (now / 125) as u16
}

impl Link {
    pub fn new(key: &[u8; 32], aes: bool, server: bool, now: u64) -> Self {
        Link {
            aead: if aes { Cipher::Aes(Box::new(Aes256Gcm::new(key.into()))) } else { Cipher::ChaCha(ChaCha20Poly1305::new(key.into())) },
            dir: server as u8,
            seq: 0,
            top: 0,
            seen: [0; 16],
            una: 0,
            q: VecDeque::new(),
            fresh: 0,
            lost: BTreeSet::new(),
            sent: VecDeque::new(),
            have: Ranges::default(),
            flying: 0,
            raw: 0,
            pto_at: 0,
            backoff: 0,
            dups: VecDeque::new(),
            pick: vec![],
            ping: false,
            uniform: false,
            next: 0,
            early: VecDeque::new(),
            got: Ranges::default(),
            last_got: 0,
            ready: VecDeque::new(),
            ack_at: 0,
            ack_bytes: 0,
            ack_delay: if server { 8_000 } else { 25_000 },
            echo: None,
            stop: false,
            peer_stop: false,
            stop_probe: 0,
            bye: None,
            peer_bye: None,
            heard: now,
            srtt: 0.0,
            rttvar: 0.0,
            min_rtt: [f64::MAX; 2],
            min_at: now,
            round_min: f64::MAX,
            round_at: now,
            round_sent: 0,
            round_lost: 0,
            limited: false,
            tight: 0,
            delivered: 0,
            rates: [0.0; 8],
            round: 0,
            full_rate: 0.0,
            flat: 0,
            slow_start: true,
            cwnd: 32 * DATAGRAM,
            credit: 0.0,
            credit_at: now,
            loss: 0.0,
            sent_bytes: 0,
            sent_packets: 0,
            retransmits: 0,
        }
    }

    fn nonce(dir: u8, seq: u64) -> [u8; 12] {
        let mut n = [0; 12];
        n[0] = dir;
        n[4..].copy_from_slice(&seq.to_le_bytes());
        n
    }

    // ---- sending -----------------------------------------------------------------------

    /// Queues a frame; returns its index, which is acknowledged once `una` passes it.
    pub fn push(&mut self, kind: u8, body: Vec<u8>) -> u64 {
        self.push_raw(kind, body, 0)
    }
    /// As `push`, for a body that stands for `raw` bytes of output.
    pub fn push_raw(&mut self, kind: u8, body: Vec<u8>, raw: usize) -> u64 {
        assert!(kind < 8);
        debug_assert!(body.len() <= MAX_BODY);
        self.raw += raw;
        self.q.push_back(Frame { kind, body, raw, pn: 0, at: 0, sends: 0, flying: false, acked: false });
        self.una + self.q.len() as u64 - 1
    }
    /// Frames queued but never sent.
    pub fn unsent(&self) -> usize {
        self.q.len() - self.fresh
    }
    pub fn idle(&self) -> bool {
        self.q.is_empty()
    }
    pub fn waiting(&self) -> bool {
        self.fresh > 0 || self.ping
    }
    /// Whether the path is so quick that compressing well would cost more than it saves.
    pub fn quick(&self) -> bool {
        let near = self.min_rtt[0].min(self.min_rtt[1]) < 5_000.0;
        self.srtt > 0.0 && (self.cwnd as f64 / self.srtt > 25.0 /* MB/s */ || (near && self.tight < 10))
    }
    /// Whether compressing more output now would let it leave immediately.
    pub fn open(&mut self) -> bool {
        let w = self.flying < self.cwnd;
        if !w {
            self.limited = true;
        }
        w && self.raw < MAX_RAW && !self.peer_stop && self.unsent() < if self.quick() { 48 } else { 4 }
    }

    fn pto(&self) -> u64 {
        let base = if self.srtt == 0.0 { 250_000.0 } else { self.srtt + (4.0 * self.rttvar).max(4_000.0) + 30_000.0 };
        ((base * 1.6f64.powi(self.backoff.min(12) as i32)) as u64).min(1_000_000.max(base as u64))
    }
    fn arm(&mut self, now: u64) {
        self.pto_at = if self.waiting() { now + self.pto() } else { 0 };
    }

    fn refill(&mut self, now: u64) {
        if self.srtt == 0.0 {
            self.credit = (10 * DATAGRAM) as f64;
            return;
        }
        let rate = 1.25 * self.cwnd as f64 / self.srtt.max(100.0); // bytes per µs
        let cap = (rate * 2_000.0).max((10 * DATAGRAM) as f64);
        self.credit = (self.credit + rate * (now - self.credit_at) as f64).min(cap);
        self.credit_at = now;
    }

    /// Appends a datagram that carries nothing but asks for an answer, to try out another path.
    pub fn probe(&mut self, now: u64, out: &mut Vec<u8>) {
        self.write(now, out, &[], self.fresh, true);
    }

    /// Appends the next datagram to transmit to `out`, if any is due.
    pub fn poll(&mut self, now: u64, out: &mut Vec<u8>) -> bool {
        self.refill(now);
        if self.peer_stop && !self.waiting() && now >= self.stop_probe {
            self.ping = true; // the "go on" may have been lost
            self.stop_probe = now + 300_000;
        }
        let mut probe = false;
        if self.pto_at != 0 && now >= self.pto_at {
            // Nothing came back: assume the oldest few frames were lost.
            self.backoff += 1;
            probe = true;
            let old: Vec<u64> = (0..self.fresh).filter(|&i| !self.q[i].acked).take(4).map(|i| self.una + i as u64).collect();
            for x in old {
                self.mark_lost(x);
            }
            self.arm(now);
        }
        let mut pick = std::mem::take(&mut self.pick);
        pick.clear();
        let mut room = DATAGRAM - 20 - 24;
        for &x in &self.lost {
            let l = self.q[(x - self.una) as usize].body.len();
            if l + 6 > room || (self.credit < l as f64 && !probe) {
                break;
            }
            room -= l + 6;
            self.credit -= l as f64;
            pick.push(x);
        }
        let mut dup = false;
        while pick.is_empty() || dup {
            let Some(&(_, x)) = self.dups.front().filter(|d| d.0 <= now) else { break };
            if x >= self.una {
                let f = &self.q[(x - self.una) as usize];
                if !f.acked {
                    if f.body.len() + 6 > room {
                        break;
                    }
                    room -= f.body.len() + 6;
                    pick.push(x);
                    dup = true;
                }
            }
            self.dups.pop_front();
        }
        let first_new = self.fresh;
        let mut i = first_new;
        while i < self.q.len() && (!self.peer_stop || self.q[i].kind != K_OUT) {
            let l = self.q[i].body.len();
            if l + 6 > room {
                break;
            }
            if self.flying + l > self.cwnd && self.flying > 0 {
                self.limited = true;
                break;
            }
            if self.credit < l as f64 {
                break;
            }
            room -= l + 6;
            self.credit -= l as f64;
            pick.push(self.una + i as u64);
            i += 1;
        }
        let has_new = i > first_new;
        let ack_due = self.ack_at != 0 && now >= self.ack_at;
        if pick.is_empty() && !ack_due && !(probe && self.waiting()) && self.bye.is_none() && !(self.ping && self.pto_at == 0) {
            self.pick = pick;
            return false;
        }
        // Repeat small unacknowledged frames in packets that are leaving anyway: a keystroke lost
        // on the way is then recovered by the next one instead of by a timeout.
        if has_new && first_new > 0 {
            let mut spare = room.min(if self.loss > 0.01 { 400 } else { 48 });
            for i in (0..first_new).rev().take(32) {
                let (f, x) = (&self.q[i], self.una + i as u64);
                if f.acked || pick.contains(&x) {
                    continue;
                }
                if f.body.len() + 4 > spare {
                    break;
                }
                spare -= f.body.len() + 4;
                pick.push(x);
            }
        }
        pick.sort_unstable();
        pick.dedup();
        self.write(now, out, &pick, i, false);
        self.pick = pick;
        if has_new || self.pto_at == 0 || dup {
            self.arm(now);
        }
        true
    }

    /// Writes one datagram with the frames in `pick`; those before index `fresh` have now been sent.
    fn write(&mut self, now: u64, out: &mut Vec<u8>, pick: &[u64], fresh: usize, probe: bool) {
        let room = (DATAGRAM - 20 - 24).saturating_sub(pick.iter().map(|x| self.q[(x - self.una) as usize].body.len() + 6).sum());
        let ping = self.ping || probe;
        let eliciting = !pick.is_empty() || ping;
        let at = out.len();
        out.extend_from_slice(&(self.seq as u32).to_le_bytes());
        put_varint(out, self.next);
        let fl = out.len();
        out.push(0);
        let mut flags = 0;
        let mut crowded = false;
        if !self.got.0.is_empty() {
            // The newest ranges first in line, plus the one that just changed; then as many of the
            // oldest as fit.
            let v = &self.got.0;
            let fit = MAX_RANGES.min(room / 7);
            crowded = fit < 4;
            if !crowded {
                flags |= F_SACK;
                let tail = v.len().saturating_sub(fit - 3);
                let last = v.partition_point(|r| r.1 <= self.last_got).min(v.len() - 1);
                let mut w: Vec<usize> = (tail..v.len()).chain([last]).chain(0..2.min(v.len())).collect();
                w.sort_unstable();
                w.dedup();
                put_varint(out, w.len() as u64);
                let mut from = self.next;
                for i in w {
                    put_varint(out, v[i].0 - from);
                    put_varint(out, v[i].1 - v[i].0);
                    from = v[i].1;
                }
            }
        }
        if eliciting {
            flags |= F_TS;
            out.extend_from_slice(&ts(now).to_le_bytes());
        }
        if let Some((t, at)) = self.echo.take() {
            if now - at < 4_000_000 {
                flags |= F_ECHO;
                out.extend_from_slice(&t.wrapping_add(((now - at) / 125) as u16).to_le_bytes());
            }
        }
        if self.stop {
            flags |= F_STOP;
        }
        if ping {
            flags |= F_PING;
        }
        if let Some(r) = self.bye.take() {
            flags |= F_BYE;
            out.push(r);
        }
        out[fl] = flags;
        let lossy = self.loss > 0.02;
        let mut last = 0;
        for (n, &x) in pick.iter().enumerate() {
            put_varint(out, if n == 0 { x } else { x - last - 1 });
            last = x;
            let small = out.len() - at < 500;
            let f = &mut self.q[(x - self.una) as usize];
            put_varint(out, (f.body.len() as u64) << 3 | f.kind as u64);
            out.extend_from_slice(&f.body);
            if !f.flying {
                if f.sends > 0 {
                    self.lost.remove(&x);
                    self.retransmits += 1;
                }
                self.flying += f.body.len();
                f.flying = true;
                f.pn = self.seq;
                f.at = now;
                self.sent.push_back((self.seq, x, now));
            }
            if f.sends == 0 {
                self.round_sent += 1;
                if lossy && small && f.body.len() < 300 {
                    self.dups.push_back((now + 6_000, x));
                }
            }
            f.sends += 1;
        }
        self.fresh = self.fresh.max(fresh);
        let size = out.len() - at + 16;
        let full = if size > 1000 && self.quick() { PADDED } else if self.uniform { UNIFORM } else { 0 };
        if size < full {
            out[fl] |= F_PAD;
            out.resize(at + full - 17, 0);
            out.push((full - size) as u8);
        }
        // A packet too full to say what is missing is followed by one that does.
        self.ack_at = if crowded { 1 } else { 0 };
        self.ack_bytes = 0;
        let tag = self.aead.seal(Self::nonce(self.dir, self.seq), &mut out[at + 4..]);
        self.seq += 1;
        out.extend_from_slice(&tag);
        self.sent_bytes += (out.len() - at) as u64;
        self.sent_packets += 1;
    }

    fn mark_lost(&mut self, x: u64) {
        let f = &mut self.q[(x - self.una) as usize];
        if f.flying && !f.acked {
            f.flying = false;
            self.flying -= f.body.len();
            self.lost.insert(x);
        }
    }

    /// When `poll` next needs calling even if nothing arrives.
    pub fn deadline(&self, now: u64) -> u64 {
        let mut d = u64::MAX;
        for t in [self.pto_at, self.ack_at] {
            if t != 0 {
                d = d.min(t);
            }
        }
        if self.peer_stop && !self.waiting() {
            d = d.min(self.stop_probe);
        }
        if self.bye.is_some() {
            d = now;
        }
        if !self.lost.is_empty() {
            d = d.min(now + 1_000);
        }
        if let Some(x) = self.dups.front() {
            d = d.min(x.0);
        }
        if self.unsent() > 0 && self.flying < self.cwnd && !self.peer_stop {
            d = d.min(now + 1_000); // paced
        }
        d
    }

    /// Asks the peer to hold back output, or lets it go on. Releasing it is announced at once.
    pub fn hold_back(&mut self, on: bool) {
        if self.stop != on {
            self.stop = on;
            self.force_ack();
        }
    }
    pub fn force_ack(&mut self) {
        self.ack_at = 1;
    }

    // ---- receiving ---------------------------------------------------------------------

    pub fn pop(&mut self) -> Option<(u8, Vec<u8>)> {
        self.ready.pop_front()
    }

    /// Accepts a datagram. Returns None if it is not authentic (or a replay); otherwise whether
    /// it is the newest so far, in which case its sender's address is the one to answer.
    pub fn receive(&mut self, d: &mut [u8], now: u64) -> Option<bool> {
        if d.len() < 4 + 2 + 16 {
            return None;
        }
        let lo = u32::from_le_bytes(d[..4].try_into().unwrap());
        let mut seq = (self.top & !0xFFFF_FFFF) | lo as u64;
        if seq + (1 << 31) < self.top {
            seq += 1 << 32;
        } else if seq > self.top + (1 << 31) && seq >= 1 << 32 {
            seq -= 1 << 32;
        }
        // Words of the bitmap are cleared whole, so only 15 of the 16 are sure to be complete.
        if seq + 960 <= self.top || (seq < self.top && self.seen[(seq / 64 % 16) as usize] >> (seq % 64) & 1 == 1) {
            return None;
        }
        let n = d.len() - 16;
        let (head, tag) = d.split_at_mut(n);
        let nonce = Self::nonce(self.dir ^ 1, seq);
        if !self.aead.open(nonce, &mut head[4..], tag) {
            return None;
        }
        let newest = seq >= self.top;
        if newest {
            let (from, to) = (self.top / 64, seq / 64);
            let start = if self.top % 64 == 0 { from } else { from + 1 };
            for w in start..=to {
                if to - w < 16 {
                    self.seen[(w % 16) as usize] = 0;
                }
            }
            self.top = seq + 1;
        }
        self.seen[(seq / 64 % 16) as usize] |= 1 << (seq % 64);
        self.heard = now;
        self.parse(&head[4..], now, newest);
        Some(newest)
    }

    fn parse(&mut self, p: &[u8], now: u64, newest: bool) -> Option<()> {
        let mut at = 0;
        let ack = get_varint(p, &mut at)?;
        let flags = *p.get(at)?;
        at += 1;
        let p = if flags & F_PAD != 0 { p.get(..p.len().checked_sub(*p.last()? as usize)?)? } else { p };
        let mut sack = [(0u64, 0u64); MAX_RANGES + 3];
        let mut nsack = 0;
        if flags & F_SACK != 0 {
            let n = get_varint(p, &mut at)? as usize;
            let mut from = ack;
            for r in sack.get_mut(..n)? {
                let a = from.checked_add(get_varint(p, &mut at)?)?;
                let b = a.checked_add(get_varint(p, &mut at)?)?;
                *r = (a, b);
                from = b;
            }
            nsack = n;
        }
        let mut u16_at = |on: bool| -> Option<u16> {
            if !on {
                return Some(0);
            }
            let v = u16::from_le_bytes(p.get(at..at + 2)?.try_into().ok()?);
            at += 2;
            Some(v)
        };
        let t = u16_at(flags & F_TS != 0)?;
        let e = u16_at(flags & F_ECHO != 0)?;
        if flags & F_BYE != 0 {
            self.peer_bye = Some(*p.get(at)?);
            at += 1;
        }
        if newest {
            self.peer_stop = flags & F_STOP != 0;
        }
        if flags & F_ECHO != 0 {
            self.rtt(ts(now).wrapping_sub(e) as f64 * 125.0, now);
        }
        self.on_ack(ack, &sack[..nsack], now);
        if flags & (F_TS | F_PING) != 0 {
            if self.echo.is_none() || newest {
                self.echo = Some((t, now));
            }
            let mut urgent = flags & F_PING != 0;
            let mut idx = 0;
            let mut n = 0;
            while at < p.len() {
                let v = get_varint(p, &mut at)?;
                idx = if n == 0 { v } else { v.checked_add(idx + 1)? };
                n += 1;
                let lk = get_varint(p, &mut at)?;
                let len = (lk >> 3) as usize;
                let body = p.get(at..at + len)?;
                at += len;
                if idx > self.next + 65536 {
                    return None;
                }
                if idx < self.next {
                    continue;
                }
                self.last_got = idx;
                let f = ((lk & 7) as u8, body.to_vec());
                if idx == self.next {
                    self.ready.push_back(f);
                    self.next += 1;
                    self.early.pop_front();
                    while let Some(Some(_)) = self.early.front() {
                        self.ready.extend(self.early.pop_front().unwrap());
                        self.next += 1;
                        urgent = true;
                    }
                    self.got.drop_below(self.next);
                } else {
                    // early[k] holds frame next + k.
                    let k = (idx - self.next) as usize;
                    if self.early.len() <= k {
                        self.early.resize_with(k + 1, || None);
                    }
                    if self.early[k].is_none() {
                        self.early[k] = Some(f);
                        self.got.insert(idx, idx + 1, |_, _| {});
                    }
                    urgent = true;
                }
            }
            self.ack_bytes += p.len();
            let due = if urgent || self.ack_bytes > 2000 { now } else { now + self.ack_delay };
            self.ack_at = if self.ack_at == 0 { due.max(1) } else { self.ack_at.min(due.max(1)) };
        }
        Some(())
    }

    fn rtt(&mut self, r: f64, now: u64) {
        let r = r.max(50.0);
        if self.srtt == 0.0 {
            self.srtt = r;
            self.rttvar = r / 2.0;
        } else {
            self.rttvar += ((r - self.srtt).abs() - self.rttvar) / 4.0;
            self.srtt += (r - self.srtt) / 8.0;
        }
        if now - self.min_at > 10_000_000 {
            self.min_rtt = [self.min_rtt[1], f64::MAX];
            self.min_at = now;
        }
        self.min_rtt[1] = self.min_rtt[1].min(r);
        self.round_min = self.round_min.min(r);
    }

    /// Notes that a frame has arrived; returns the packet that carried it, unless that could just
    /// as well be an earlier one.
    fn hit(&mut self, x: u64, now: u64) -> Option<u64> {
        let soonest = self.min_rtt[0].min(self.min_rtt[1]).min(1e9) as u64 * 9 / 10;
        let f = &mut self.q[(x - self.una) as usize];
        if f.acked {
            return None;
        }
        f.acked = true;
        self.delivered += f.body.len();
        if f.flying {
            self.flying -= f.body.len();
            f.flying = false;
        } else {
            self.lost.remove(&x);
        }
        (f.sends == 1 || now - f.at >= soonest).then_some(f.pn)
    }

    fn on_ack(&mut self, ack: u64, sack: &[(u64, u64)], now: u64) {
        let mut top_pn = None;
        let before = self.delivered;
        while self.una < ack && self.fresh > 0 {
            top_pn = top_pn.max(self.hit(self.una, now));
            self.raw -= self.q.pop_front().unwrap().raw;
            self.una += 1;
            self.fresh -= 1;
            self.loss *= 1.0 - 1.0 / 64.0;
        }
        self.have.drop_below(self.una);
        let end = self.una + self.fresh as u64;
        let mut have = std::mem::take(&mut self.have);
        for &(a, b) in sack {
            let (a, b) = (a.max(self.una), b.min(end));
            if a < b {
                have.insert(a, b, |x, y| {
                    for i in x..y {
                        top_pn = top_pn.max(self.hit(i, now));
                    }
                });
            }
        }
        self.have = have;
        if self.delivered != before || self.ping {
            self.backoff = 0;
            self.ping = false;
            self.arm(now);
        }
        // Frames sent clearly before something that did arrive are gone.
        if let Some(top) = top_pn {
            let late = self.srtt as u64 + (self.srtt * 0.25).max(2_000.0) as u64;
            while let Some(&(pn, x, at)) = self.sent.front() {
                let f = if x < self.una { None } else { Some(&self.q[(x - self.una) as usize]) };
                if f.map_or(false, |f| f.pn == pn && f.flying && !f.acked) {
                    if pn >= top || (pn + 3 > top && at + late >= now) {
                        break;
                    }
                    self.mark_lost(x);
                    self.round_lost += 1;
                    self.loss += (1.0 - self.loss) / 64.0;
                }
                self.sent.pop_front();
            }
        }
        if self.srtt > 0.0 && now - self.round_at > self.srtt as u64 && self.round_min < f64::MAX {
            self.steer(now);
        }
    }

    /// Once per round trip, sizes the window to what the path was measured to deliver. Queueing
    /// delay holds it back but loss barely does: wireless loss should not slow us down, and a full
    /// queue is what makes typing lag.
    fn steer(&mut self, now: u64) {
        let rate = self.delivered as f64 / (now - self.round_at) as f64;
        let best = |r: &[f64; 8]| r.iter().fold(0.0f64, |a, b| a.max(*b));
        let faster = !self.slow_start && rate > best(&self.rates) * 1.15 && self.round > 8;
        if self.limited || rate > best(&self.rates) {
            self.round += 1;
            self.rates[self.round % 8] = rate;
        }
        let floor = self.min_rtt[0].min(self.min_rtt[1]);
        let queue = self.round_min - floor;
        let lossy = self.round_sent > 20 && self.round_lost * 100 > self.round_sent * 15;
        let fits = best(&self.rates) * floor;
        let mut want = self.cwnd as f64;
        if faster && self.limited {
            (self.slow_start, self.full_rate, self.flat) = (true, 0.0, 0);
        }
        if self.slow_start {
            if rate > self.full_rate * 1.25 {
                self.full_rate = rate;
                self.flat = 0;
            } else if self.limited {
                self.flat += 1;
            }
            if self.flat >= 2 || lossy || queue > (floor / 8.0).clamp(4_000.0, 16_000.0) {
                self.slow_start = false;
                want = fits;
            } else if self.limited {
                want *= 2.0;
            }
        } else if self.limited || lossy {
            // Now and then ask for more than was delivered so far, to notice a faster path.
            let gain = if queue > (floor / 4.0).clamp(8_000.0, 25_000.0) { 0.85 } else { [1.25, 1.25, 0.9, 1.05, 1.05, 1.05][self.round % 6] };
            want = (fits * gain).min(want * 1.5) + (4 * DATAGRAM) as f64;
        }
        self.cwnd = (want as usize).clamp(8 * DATAGRAM, MAX_WINDOW);
        self.tight = if self.limited { self.tight + 1 } else { 0 };
        self.round_at = now;
        self.round_min = f64::MAX;
        self.round_sent = 0;
        self.round_lost = 0;
        self.delivered = 0;
        self.limited = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `n` frames through a simulated path; returns the time taken in seconds.
    fn transfer(n: usize, rtt: u64, loss: u32, rate: f64, both: bool) -> f64 {
        let mut now = 1_000_000;
        let mut l = [Link::new(&[7; 32], true, false, now), Link::new(&[7; 32], true, true, now)];
        let mut wire: [VecDeque<(u64, Vec<u8>)>; 2] = [VecDeque::new(), VecDeque::new()];
        let mut free = [0f64; 2];
        let (mut pushed, mut got) = ([0usize; 2], [0usize; 2]);
        let mut rng = 12345u64;
        let begin = now;
        let want = [n, if both { n } else { 0 }];
        while got[1] < want[0] || got[0] < want[1] {
            now += 200;
            assert!(now - begin < 600_000_000, "stalled at {got:?}");
            for s in 0..2 {
                while pushed[s] < want[s] && l[s].open() {
                    let mut b = vec![s as u8; MAX_BODY];
                    b[1..9].copy_from_slice(&(pushed[s] as u64).to_le_bytes());
                    l[s].push(K_RAW, b);
                    pushed[s] += 1;
                }
                let mut d = vec![];
                while l[s].poll(now, &mut d) {
                    assert!(d.len() <= DATAGRAM);
                    rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    // A queue of 50 ms; what does not fit is dropped.
                    let done = free[s].max(now as f64) + d.len() as f64 / rate;
                    if done - (now as f64) < 50_000.0 {
                        free[s] = done;
                        if (rng >> 33) as u32 % 1000 >= loss {
                            wire[s].push_back((done as u64 + rtt / 2, std::mem::take(&mut d)));
                        }
                    }
                    d.clear();
                }
                while wire[1 - s].front().map_or(false, |p| p.0 <= now) {
                    let (_, mut p) = wire[1 - s].pop_front().unwrap();
                    assert!(l[s].receive(&mut p, now).is_some());
                }
                while let Some((_, b)) = l[s].pop() {
                    assert_eq!((b[0], u64::from_le_bytes(b[1..9].try_into().unwrap())), (1 - s as u8, got[s] as u64));
                    got[s] += 1;
                }
            }
        }
        (now - begin) as f64 / 1e6
    }

    #[test]
    fn takes_nothing_twice() {
        let mut now = 1_000_000;
        let (mut a, mut b) = (Link::new(&[7; 32], true, false, now), Link::new(&[7; 32], true, true, now));
        let mut sent: Vec<Vec<u8>> = vec![];
        for _ in 0..3000 {
            now += 1000;
            a.bye = Some(0); // something to send every time
            let mut d = vec![];
            assert!(a.poll(now, &mut d));
            sent.push(d);
        }
        // Mostly in order, with gaps of every size up to more than the window, some filled later.
        let mut at = 0;
        let mut seen = std::collections::HashSet::new();
        for i in 0..400usize {
            at += 1 + i * i % 64 + if i % 50 == 49 { 1100 } else { 0 };
            for k in [at, at.saturating_sub(i % 40)] {
                let Some(d) = sent.get(k) else { continue };
                let new = b.receive(&mut d.clone(), now).is_some();
                assert_eq!(new, seen.insert(k), "datagram {k}");
            }
            for k in seen.iter().filter(|k| **k + 1100 > at) {
                assert!(b.receive(&mut sent[*k].clone(), now).is_none(), "{k} again after {at}");
            }
        }
        assert!(seen.len() > 60);
    }

    #[test]
    fn delivers_in_order() {
        for (rtt, loss, both) in [(1_000, 0, false), (50_000, 20, true), (250_000, 100, false), (20_000, 300, true)] {
            transfer(3000, rtt, loss, 12.5, both);
        }
    }

    #[test]
    fn fills_a_long_fat_link_despite_loss() {
        // 45 MB at 100 Mbit/s with a 260 ms round trip takes at least 3.6 s.
        for loss in [0, 1, 10, 50] {
            let t = transfer(40_000, 260_000, loss, 12.5, false);
            println!("loss {}%: {t:.1} s", loss as f64 / 10.0);
            assert!(t < 7.0, "{t} s");
        }
    }

    #[test]
    fn ranges() {
        let mut r = Ranges::default();
        let mut new = vec![];
        for (a, b) in [(5, 7), (10, 12), (7, 8), (1, 2), (0, 11), (20, 21), (3, 25)] {
            r.insert(a, b, |x, y| new.push((x, y)));
        }
        assert_eq!(r.0, [(0, 25)]);
        assert_eq!(new, [(5, 7), (10, 12), (7, 8), (1, 2), (0, 1), (2, 5), (8, 10), (20, 21), (12, 20), (21, 25)]);
        r.drop_below(9);
        assert_eq!(r.0, [(9, 25)]);
    }
}
