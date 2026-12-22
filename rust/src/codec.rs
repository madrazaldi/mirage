//! Streaming compressor for terminal output: LZ77 over a 256 KiB history plus an adaptive
//! range coder. Both history and statistics persist across frames, so a small screen update
//! costs a few bytes. Frames must be decoded in order.

const WSIZE: usize = 1 << 18;
const BUF: usize = 2 * WSIZE;
const HBITS: u32 = 16;
pub const MAX_CHUNK: usize = 32768;
const MIN_MATCH: usize = 4;
const TOP: u32 = 1 << 24;
const PBITS: u32 = 15;
const RATE: u32 = 4;
static DICT: &[u8] = include_bytes!("dict.bin");

struct Model {
    is_match: [u16; 4],
    is_rep: [u16; 4],
    lit: Vec<u16>,
    len: [[u16; 16]; 2],
    slot: [[u16; 64]; 4],
    align: [u16; 16],
}

impl Model {
    fn new() -> Self {
        let h = 1 << (PBITS - 1);
        Model { is_match: [h; 4], is_rep: [h; 4], lit: vec![h; 65536], len: [[h; 16]; 2], slot: [[h; 64]; 4], align: [h; 16] }
    }
}

/// Splits a distance-1 value into (slot, extra bit count, extra bits).
fn dist_slot(d: u32) -> (u32, u32, u32) {
    if d < 4 {
        return (d, 0, 0);
    }
    let n = 31 - d.leading_zeros();
    (2 * n + ((d >> (n - 1)) & 1), n - 1, d & ((1 << (n - 1)) - 1))
}

struct RangeEnc {
    low: u64,
    range: u32,
    cache: u8,
    pending: usize,
    first: bool,
    out: Vec<u8>,
}

impl RangeEnc {
    fn new(out: Vec<u8>) -> Self {
        RangeEnc { low: 0, range: u32::MAX, cache: 0, pending: 0, first: true, out }
    }
    fn shift(&mut self) {
        if self.low < 0xFF00_0000 || self.low > 0xFFFF_FFFF {
            let carry = (self.low >> 32) as u8;
            if !self.first {
                self.out.push(self.cache.wrapping_add(carry));
            }
            self.first = false;
            for _ in 0..self.pending {
                self.out.push(0xFFu8.wrapping_add(carry));
            }
            self.pending = 0;
            self.cache = (self.low >> 24) as u8;
        } else {
            self.pending += 1;
        }
        self.low = (self.low & 0x00FF_FFFF) << 8;
    }
    #[inline]
    fn bit(&mut self, p: &mut u16, b: u32) {
        let bound = (self.range >> PBITS) * *p as u32;
        if b == 0 {
            self.range = bound;
            *p += ((1 << PBITS) - *p) >> RATE;
        } else {
            self.low += bound as u64;
            self.range -= bound;
            *p -= *p >> RATE;
        }
        while self.range < TOP {
            self.range <<= 8;
            self.shift();
        }
    }
    fn direct(&mut self, v: u32, n: u32) {
        for i in (0..n).rev() {
            self.range >>= 1;
            if (v >> i) & 1 == 1 {
                self.low += self.range as u64;
            }
            while self.range < TOP {
                self.range <<= 8;
                self.shift();
            }
        }
    }
    fn tree(&mut self, p: &mut [u16], v: u32, n: u32) {
        let mut m = 1usize;
        for i in (0..n).rev() {
            let b = (v >> i) & 1;
            self.bit(&mut p[m], b);
            m = (m << 1) | b as usize;
        }
    }
    /// Ends the stream with as few bytes as possible; the decoder pads with zeros.
    fn finish(mut self, start: usize) -> Vec<u8> {
        for nb in [24u32, 16, 8, 0] {
            let mask = (1u64 << nb) - 1;
            let v = (self.low + mask) & !mask;
            if v < self.low + self.range as u64 {
                self.low = v;
                break;
            }
        }
        for _ in 0..5 {
            self.shift();
        }
        while self.out.len() > start && *self.out.last().unwrap() == 0 {
            self.out.pop();
        }
        self.out
    }
}

pub struct Encoder {
    m: Model,
    buf: Vec<u8>,
    pos: usize,
    head: Vec<u32>,
    prev: Vec<u32>,
    state: usize,
    rep: usize,
}

fn hash4(b: &[u8]) -> usize {
    (u32::from_le_bytes([b[0], b[1], b[2], b[3]]).wrapping_mul(0x9E37_79B1) >> (32 - HBITS)) as usize
}

fn match_len(b: &[u8], a: usize, c: usize, end: usize) -> usize {
    let mut n = 0;
    while c + n + 8 <= end {
        let x = u64::from_le_bytes(b[a + n..a + n + 8].try_into().unwrap()) ^ u64::from_le_bytes(b[c + n..c + n + 8].try_into().unwrap());
        if x != 0 {
            return n + (x.trailing_zeros() / 8) as usize;
        }
        n += 8;
    }
    while c + n < end && b[a + n] == b[c + n] {
        n += 1;
    }
    n
}

impl Encoder {
    pub fn new() -> Self {
        let mut e = Encoder { m: Model::new(), buf: vec![0; BUF], pos: 0, head: vec![0; 1 << HBITS], prev: vec![0; WSIZE], state: 0, rep: 1 };
        e.buf[..DICT.len()].copy_from_slice(DICT);
        for i in 0..DICT.len() - 3 {
            e.insert(i);
        }
        e.pos = DICT.len();
        e
    }
    #[inline]
    fn insert(&mut self, i: usize) {
        let h = hash4(&self.buf[i..i + 4]);
        self.prev[i & (WSIZE - 1)] = self.head[h];
        self.head[h] = i as u32 + 1;
    }
    fn slide(&mut self) {
        let d = self.pos - WSIZE;
        self.buf.copy_within(d..self.pos, 0);
        let sub = |v: &mut u32| *v = v.saturating_sub(d as u32);
        self.head.iter_mut().for_each(sub);
        let mut p = vec![0u32; WSIZE];
        for i in 0..WSIZE {
            p[i] = self.prev[(i + d) & (WSIZE - 1)].saturating_sub(d as u32);
        }
        self.prev = p;
        self.pos = WSIZE;
    }
    fn find(&self, i: usize, end: usize, depth: usize) -> (usize, usize) {
        if i + MIN_MATCH > end {
            return (0, 0);
        }
        let (mut best, mut dist) = (0, 0);
        let mut c = self.head[hash4(&self.buf[i..i + 4])] as usize;
        for _ in 0..depth {
            if c == 0 || i - (c - 1) >= WSIZE {
                break;
            }
            let p = c - 1;
            if i + best < end && self.buf[p + best] == self.buf[i + best] {
                let l = match_len(&self.buf, p, i, end);
                let d = i - p;
                let need = if d > 32768 { 6 } else if d > 1024 { 5 } else { 4 };
                if l > best && l >= need {
                    best = l;
                    dist = d;
                    if l >= 256 {
                        break;
                    }
                }
            }
            c = self.prev[p & (WSIZE - 1)] as usize;
        }
        (best, dist)
    }
    /// Compresses a prefix of `input` into a body of at most `max_out` bytes.
    /// Returns the number of input bytes consumed and the body.
    pub fn encode(&mut self, input: &[u8], max_out: usize) -> (usize, Vec<u8>) {
        let n = input.len().min(MAX_CHUNK);
        if self.pos + n > BUF {
            self.slide();
        }
        let start = self.pos;
        let end = start + n;
        self.buf[start..end].copy_from_slice(&input[..n]);
        let (depth, lazy) = if n <= 4096 { (32, true) } else { (6, false) };
        let mut rc = RangeEnc::new(vec![0; 3]);
        let mut i = start;
        while i < end && rc.out.len() + rc.pending + 24 < max_out {
            let rl = if self.rep <= i { match_len(&self.buf, i - self.rep, i, end) } else { 0 };
            let (mut ml, mut md) = self.find(i, end, depth);
            let mut use_rep = rl >= 2 && rl + 2 >= ml;
            if lazy && !use_rep && ml > 0 && ml < 32 && i + 1 < end {
                let (l2, _) = self.find(i + 1, end, depth);
                if l2 > ml + 1 {
                    ml = 0;
                }
            }
            if use_rep {
                ml = rl;
                md = self.rep;
            } else if ml == 0 {
                use_rep = false;
            }
            let st = self.state;
            if ml == 0 {
                let ctx = self.buf[i - 1] as usize;
                let b = self.buf[i] as u32;
                rc.bit(&mut self.m.is_match[st], 0);
                rc.tree(&mut self.m.lit[ctx << 8..(ctx << 8) + 256], b, 8);
                self.state = (st << 1) & 3;
                if i + 4 <= end {
                    self.insert(i);
                }
                i += 1;
                continue;
            }
            rc.bit(&mut self.m.is_match[st], 1);
            rc.bit(&mut self.m.is_rep[st], use_rep as u32);
            let l = (ml - 1) as u32; // >= 1
            let nb = 31 - l.leading_zeros();
            rc.tree(&mut self.m.len[use_rep as usize], nb, 4);
            rc.direct(l & ((1 << nb) - 1), nb);
            if !use_rep {
                let (slot, eb, ev) = dist_slot(md as u32 - 1);
                rc.tree(&mut self.m.slot[(ml - MIN_MATCH).min(3)], slot, 6);
                if eb >= 4 {
                    rc.direct(ev >> 4, eb - 4);
                    rc.tree(&mut self.m.align, ev & 15, 4);
                } else {
                    rc.direct(ev, eb);
                }
                self.rep = md;
            }
            self.state = ((st << 1) | 1) & 3;
            let stop = i + ml;
            let step = if ml > 64 { 4 } else { 1 };
            while i < stop {
                if i + 4 <= end {
                    self.insert(i);
                }
                i += step;
            }
            i = stop;
        }
        self.pos = i;
        let used = i - start;
        let mut out = rc.finish(3);
        // The raw length goes in front as a varint; slide it against the payload.
        let mut hdr = Vec::with_capacity(3);
        crate::sys::put_varint(&mut hdr, used as u64);
        let off = 3 - hdr.len();
        out[off..3].copy_from_slice(&hdr);
        out.drain(..off);
        (used, out)
    }
}

pub struct Decoder {
    m: Model,
    buf: Vec<u8>,
    pos: usize,
    state: usize,
    rep: usize,
}

struct RangeDec<'a> {
    code: u32,
    range: u32,
    data: &'a [u8],
    i: usize,
}

impl RangeDec<'_> {
    #[inline]
    fn next(&mut self) -> u32 {
        let b = self.data.get(self.i).copied().unwrap_or(0);
        self.i += 1;
        b as u32
    }
    #[inline]
    fn norm(&mut self) {
        while self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | self.next();
        }
    }
    #[inline]
    fn bit(&mut self, p: &mut u16) -> u32 {
        let bound = (self.range >> PBITS) * *p as u32;
        let b = if self.code < bound {
            self.range = bound;
            *p += ((1 << PBITS) - *p) >> RATE;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            *p -= *p >> RATE;
            1
        };
        self.norm();
        b
    }
    fn direct(&mut self, n: u32) -> u32 {
        let mut v = 0;
        for _ in 0..n {
            self.range >>= 1;
            let b = (self.code >= self.range) as u32;
            if b == 1 {
                self.code -= self.range;
            }
            v = (v << 1) | b;
            self.norm();
        }
        v
    }
    #[inline]
    fn tree(&mut self, p: &mut [u16], n: u32) -> u32 {
        let mut m = 1usize;
        for _ in 0..n {
            m = (m << 1) | self.bit(&mut p[m]) as usize;
        }
        m as u32 - (1 << n)
    }
}

impl Decoder {
    pub fn new() -> Self {
        let mut d = Decoder { m: Model::new(), buf: vec![0; BUF], pos: DICT.len(), state: 0, rep: 1 };
        d.buf[..DICT.len()].copy_from_slice(DICT);
        d
    }
    pub fn decode(&mut self, body: &[u8], out: &mut Vec<u8>) -> Option<()> {
        let mut at = 0;
        let n = crate::sys::get_varint(body, &mut at)? as usize;
        if n > MAX_CHUNK {
            return None;
        }
        if self.pos + n > BUF {
            self.buf.copy_within(self.pos - WSIZE..self.pos, 0);
            self.pos = WSIZE;
        }
        let mut rc = RangeDec { code: 0, range: u32::MAX, data: &body[at..], i: 0 };
        for _ in 0..4 {
            rc.code = (rc.code << 8) | rc.next();
        }
        let start = self.pos;
        let end = start + n;
        while self.pos < end {
            let st = self.state;
            if rc.bit(&mut self.m.is_match[st]) == 0 {
                let ctx = self.buf[self.pos - 1] as usize;
                self.buf[self.pos] = rc.tree(&mut self.m.lit[ctx << 8..(ctx << 8) + 256], 8) as u8;
                self.pos += 1;
                self.state = (st << 1) & 3;
                continue;
            }
            let rep = rc.bit(&mut self.m.is_rep[st]) as usize;
            let nb = rc.tree(&mut self.m.len[rep], 4);
            let ml = ((1 << nb) | rc.direct(nb)) as usize + 1;
            if rep == 0 {
                if ml < MIN_MATCH {
                    return None;
                }
                let slot = rc.tree(&mut self.m.slot[(ml - MIN_MATCH).min(3)], 6);
                self.rep = 1 + if slot < 4 {
                    slot
                } else {
                    let eb = slot / 2 - 1;
                    if eb > 17 {
                        return None;
                    }
                    let ev = if eb >= 4 { (rc.direct(eb - 4) << 4) | rc.tree(&mut self.m.align, 4) } else { rc.direct(eb) };
                    ((2 | (slot & 1)) << eb) | ev
                } as usize;
            }
            self.state = ((st << 1) | 1) & 3;
            if self.rep > self.pos || self.pos + ml > end {
                return None;
            }
            let (p, d) = (self.pos, self.rep);
            if d >= ml {
                self.buf.copy_within(p - d..p - d + ml, p);
            } else {
                for k in 0..ml {
                    self.buf[p + k] = self.buf[p + k - d];
                }
            }
            self.pos += ml;
        }
        out.extend_from_slice(&self.buf[start..end]);
        Some(())
    }
}
