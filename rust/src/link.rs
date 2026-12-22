//! Encrypted, roaming, reliable-ordered frame transport over datagrams.
//!
//! datagram  = seq:u32le ciphertext tag:16           nonce = dir, 0,0,0, seq:u64le
//! plaintext = ack:varint flags:u8 [sack:varint] [ts:u16] [echo:u16] [bye:u8] frame*
//! frame     = idx:varint (first absolute, then gap) (len<<3|kind):varint body
use crate::sys::{get_varint, put_varint};
use chacha20poly1305::{aead::AeadInPlace, ChaCha20Poly1305, KeyInit};
use std::collections::{BTreeMap, VecDeque};

pub const DATAGRAM: usize = 1200; // fits Tailscale/WireGuard's 1280-byte MTU over IPv4 and IPv6
pub const MAX_BODY: usize = 1130;
/// Decompressed output allowed in flight. Bounds how much is left to draw after Ctrl-C.
const MAX_RAW: usize = 2 << 20;
const F_SACK: u8 = 1;
const F_TS: u8 = 2;
const F_ECHO: u8 = 4;
const F_STOP: u8 = 8;
const F_PING: u8 = 16;
const F_BYE: u8 = 32;

pub const K_OUT: u8 = 0; // compressed bytes
pub const K_RAW: u8 = 1; // plain bytes
pub const K_SIZE: u8 = 2; // cols, rows
pub const K_STATE: u8 = 3; // tty flags, foreground process group
pub const K_EXIT: u8 = 4; // exit status
pub const K_HANGUP: u8 = 5; // the client's terminal went away

struct Frame {
    kind: u8,
    body: Vec<u8>,
    raw: usize,
    pn: u64,
    at: u64,
    sends: u32,
    flying: bool,
    acked: bool,
    dup_at: u64,
}

pub struct Link {
    aead: ChaCha20Poly1305,
    dir: u8,
    seq: u64,
    top: u64, // highest seq received + 1
    seen: [u64; 16],
    // sending
    pub una: u64,
    q: VecDeque<Frame>,
    fresh: usize, // q index of the first never-sent frame
    lost: usize,
    flying: usize,
    raw: usize,
    pto_at: u64,
    backoff: u32,
    dups: usize,
    pub ping: bool,
    // receiving
    next: u64,
    early: BTreeMap<u64, (u8, Vec<u8>)>,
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
    pub fn new(key: &[u8; 32], server: bool, now: u64) -> Self {
        Link {
            aead: ChaCha20Poly1305::new(key.into()),
            dir: server as u8,
            seq: 0,
            top: 0,
            seen: [0; 16],
            una: 0,
            q: VecDeque::new(),
            fresh: 0,
            lost: 0,
            flying: 0,
            raw: 0,
            pto_at: 0,
            backoff: 0,
            dups: 0,
            ping: false,
            next: 0,
            early: BTreeMap::new(),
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
        debug_assert!(body.len() <= MAX_BODY);
        self.raw += raw;
        self.q.push_back(Frame { kind, body, raw, pn: 0, at: 0, sends: 0, flying: false, acked: false, dup_at: 0 });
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
    /// Whether compressing more output now would let it leave immediately.
    pub fn open(&mut self) -> bool {
        let w = self.flying < self.cwnd;
        if !w {
            self.limited = true;
        }
        w && self.raw < MAX_RAW && !self.peer_stop && self.unsent() < 4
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

    /// Produces the next datagram to transmit, if any is due.
    pub fn poll(&mut self, now: u64) -> Option<Vec<u8>> {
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
            for i in 0..self.fresh.min(4) {
                self.mark_lost(i);
            }
            self.arm(now);
        }
        let mut pick: Vec<usize> = vec![];
        let mut room = DATAGRAM - 20 - 24;
        let mut lost_bytes = 0;
        if self.lost > 0 {
            for i in 0..self.fresh {
                let f = &self.q[i];
                if !f.acked && !f.flying {
                    if f.body.len() + 6 > room {
                        break;
                    }
                    room -= f.body.len() + 6;
                    lost_bytes += f.body.len();
                    pick.push(i);
                }
            }
        }
        let mut dup = false;
        if self.dups > 0 && pick.is_empty() {
            for i in 0..self.fresh {
                let f = &mut self.q[i];
                if f.dup_at != 0 && f.dup_at <= now {
                    f.dup_at = 0;
                    self.dups -= 1;
                    if !f.acked && f.body.len() + 6 <= room {
                        room -= f.body.len() + 6;
                        pick.push(i);
                        dup = true;
                    }
                }
            }
        }
        let mut i = self.fresh;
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
            pick.push(i);
            i += 1;
        }
        let first_new = self.fresh;
        let has_new = i > first_new;
        let ack_due = self.ack_at != 0 && now >= self.ack_at;
        if pick.is_empty() && !ack_due && !(probe && self.waiting()) && self.bye.is_none() && !(self.ping && self.pto_at == 0) {
            return None;
        }
        // Repeat small unacknowledged frames in packets that are leaving anyway: a keystroke lost
        // on the way is then recovered by the next one instead of by a timeout.
        if has_new && first_new > 0 {
            let mut spare = room.min(if self.loss > 0.01 { 400 } else { 48 });
            for i in (0..first_new).rev().take(32) {
                let f = &self.q[i];
                if f.acked || pick.contains(&i) {
                    continue;
                }
                if f.body.len() + 4 > spare {
                    break;
                }
                spare -= f.body.len() + 4;
                pick.push(i);
            }
        }
        pick.sort_unstable();
        let _ = lost_bytes;

        let eliciting = !pick.is_empty() || self.ping;
        let mut p = Vec::with_capacity(DATAGRAM);
        p.extend_from_slice(&(self.seq as u32).to_le_bytes());
        put_varint(&mut p, self.next);
        let fl = p.len();
        p.push(0);
        let mut flags = 0;
        if !self.early.is_empty() {
            let mut bits = 0u64;
            for k in self.early.keys() {
                let d = k - self.next - 1;
                if d < 63 {
                    bits |= 1 << d;
                }
            }
            flags |= F_SACK;
            put_varint(&mut p, bits);
        }
        if eliciting {
            flags |= F_TS;
            p.extend_from_slice(&ts(now).to_le_bytes());
        }
        if let Some((t, at)) = self.echo.take() {
            if now - at < 4_000_000 {
                flags |= F_ECHO;
                p.extend_from_slice(&t.wrapping_add(((now - at) / 125) as u16).to_le_bytes());
            }
        }
        if self.stop {
            flags |= F_STOP;
        }
        if self.ping {
            flags |= F_PING;
        }
        if let Some(r) = self.bye.take() {
            flags |= F_BYE;
            p.push(r);
        }
        p[fl] = flags;
        let lossy = self.loss > 0.02;
        let mut last = 0;
        for (n, &i) in pick.iter().enumerate() {
            let idx = self.una + i as u64;
            put_varint(&mut p, if n == 0 { idx } else { idx - last - 1 });
            last = idx;
            let small = p.len() < 500;
            let f = &mut self.q[i];
            put_varint(&mut p, (f.body.len() as u64) << 3 | f.kind as u64);
            p.extend_from_slice(&f.body);
            if f.sends > 0 && !f.flying {
                self.lost -= 1;
                self.retransmits += 1;
            }
            if !f.flying {
                self.flying += f.body.len();
                f.flying = true;
                f.pn = self.seq;
                f.at = now;
            }
            if f.sends == 0 {
                self.round_sent += 1;
                if lossy && small && f.body.len() < 300 {
                    f.dup_at = now + 6_000;
                    self.dups += 1;
                }
            }
            f.sends += 1;
        }
        self.fresh = self.fresh.max(i);
        if has_new || self.pto_at == 0 || dup {
            self.arm(now);
        }
        self.ack_at = 0;
        self.ack_bytes = 0;
        let nonce = Self::nonce(self.dir, self.seq);
        self.seq += 1;
        let tag = self.aead.encrypt_in_place_detached(&nonce.into(), b"", &mut p[4..]).expect("encrypt");
        p.extend_from_slice(&tag);
        self.sent_bytes += p.len() as u64;
        self.sent_packets += 1;
        Some(p)
    }

    fn mark_lost(&mut self, i: usize) {
        let f = &mut self.q[i];
        if f.flying && !f.acked {
            f.flying = false;
            self.flying -= f.body.len();
            self.lost += 1;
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
        if self.lost > 0 || self.bye.is_some() {
            d = now;
        }
        if self.dups > 0 {
            d = d.min(self.q.iter().take(self.fresh).filter(|f| f.dup_at != 0).map(|f| f.dup_at).min().unwrap_or(d));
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
        if seq + 1024 <= self.top || (seq < self.top && self.seen[(seq / 64 % 16) as usize] >> (seq % 64) & 1 == 1) {
            return None;
        }
        let n = d.len() - 16;
        let (head, tag) = d.split_at_mut(n);
        let nonce = Self::nonce(self.dir ^ 1, seq);
        self.aead.decrypt_in_place_detached(&nonce.into(), b"", &mut head[4..], (&*tag).into()).ok()?;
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
        let sack = if flags & F_SACK != 0 { get_varint(p, &mut at)? } else { 0 };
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
        self.on_ack(ack, sack, now);
        if flags & (F_TS | F_PING) != 0 {
            if self.echo.is_none() || newest {
                self.echo = Some((t, now));
            }
            let mut urgent = flags & F_PING != 0;
            let mut idx = 0;
            let mut n = 0;
            while at < p.len() {
                let v = get_varint(p, &mut at)?;
                idx = if n == 0 { v } else { idx + 1 + v };
                n += 1;
                let lk = get_varint(p, &mut at)?;
                let len = (lk >> 3) as usize;
                let body = p.get(at..at + len)?;
                at += len;
                if idx < self.next || self.early.contains_key(&idx) || idx > self.next + 65536 {
                    continue;
                }
                if idx == self.next {
                    self.ready.push_back(((lk & 7) as u8, body.to_vec()));
                    self.next += 1;
                    while let Some(f) = self.early.remove(&self.next) {
                        self.ready.push_back(f);
                        self.next += 1;
                        urgent = true;
                    }
                } else {
                    self.early.insert(idx, ((lk & 7) as u8, body.to_vec()));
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

    fn on_ack(&mut self, ack: u64, sack: u64, now: u64) {
        let mut top_pn = None;
        let mut fresh_ack = false;
        let mut hit = |f: &mut Frame, flying: &mut usize, lost: &mut usize, dups: &mut usize| {
            if f.acked {
                return;
            }
            f.acked = true;
            fresh_ack = true;
            if f.dup_at != 0 {
                f.dup_at = 0;
                *dups -= 1;
            }
            if f.flying {
                *flying -= f.body.len();
                f.flying = false;
            } else {
                *lost -= 1;
            }
            top_pn = top_pn.max(Some(f.pn));
        };
        while self.una < ack && self.fresh > 0 {
            let mut f = self.q.pop_front().unwrap();
            hit(&mut f, &mut self.flying, &mut self.lost, &mut self.dups);
            self.raw -= f.raw;
            self.una += 1;
            self.fresh -= 1;
            self.loss *= 1.0 - 1.0 / 64.0;
        }
        if sack != 0 && ack == self.una {
            for b in 0..63 {
                let i = b + 1;
                if sack >> b & 1 == 1 && i < self.fresh {
                    hit(&mut self.q[i], &mut self.flying, &mut self.lost, &mut self.dups);
                }
            }
        }
        if fresh_ack || self.ping {
            self.backoff = 0;
            self.ping = false;
            self.arm(now);
        }
        // Frames sent clearly before something that did arrive are gone.
        if let Some(top) = top_pn {
            let late = (self.srtt * 0.25).max(2_000.0) as u64;
            for i in 0..self.fresh {
                let f = &self.q[i];
                if f.flying && !f.acked && f.pn < top && (f.pn + 3 <= top || f.at + self.srtt as u64 + late < now) {
                    self.mark_lost(i);
                    self.round_lost += 1;
                    self.loss += (1.0 - self.loss) / 64.0;
                }
            }
        }
        // Once per round trip, steer the window by queueing delay rather than by loss: wireless
        // loss should not slow us down, and a full queue is what makes typing lag.
        if self.srtt > 0.0 && now - self.round_at > self.srtt as u64 && self.round_min < f64::MAX {
            let floor = self.min_rtt[0].min(self.min_rtt[1]);
            let queue = self.round_min - floor;
            if self.round_sent > 20 && self.round_lost * 100 > self.round_sent * 15 {
                self.cwnd = self.cwnd * 7 / 10;
                self.slow_start = false;
            } else if queue > (floor * 0.25).max(8_000.0) {
                self.cwnd = self.cwnd * 85 / 100;
                self.slow_start = false;
            } else if self.limited {
                self.cwnd += if self.slow_start { self.cwnd } else { (self.cwnd / 12).max(2 * DATAGRAM) };
            }
            self.cwnd = self.cwnd.clamp(4 * DATAGRAM, 8 << 20);
            self.round_at = now;
            self.round_min = f64::MAX;
            self.round_sent = 0;
            self.round_lost = 0;
            self.limited = false;
        }
    }
}
