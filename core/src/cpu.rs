//! Interpreter AArch64 (podzbiór używany przez kod kompilowany MSVC). Bez JIT.

use crate::mem::Mem;

#[derive(Clone)]
#[repr(C)]
pub struct Cpu {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub v: [u128; 32],
    pub n: bool,
    pub z: bool,
    pub c: bool,
    pub vf: bool,
    pub count: u64,
}

#[inline]
fn bits(i: u32, hi: u32, lo: u32) -> u32 {
    (i >> lo) & ((1u32 << (hi - lo + 1)) - 1)
}
#[inline]
fn sext(v: u64, width: u32) -> u64 {
    (((v << (64 - width)) as i64) >> (64 - width)) as u64
}
#[inline]
fn mask(width: u32) -> u64 {
    if width >= 64 { u64::MAX } else { (1u64 << width) - 1 }
}
fn ror(v: u64, r: u32, width: u32) -> u64 {
    let v = v & mask(width);
    if r % width == 0 { v } else { ((v >> (r % width)) | (v << (width - r % width))) & mask(width) }
}

/// Maski z pól N:immr:imms (instrukcje logiczne i bitfield).
fn bit_masks(n: u32, imms: u32, immr: u32, width: u32) -> Option<(u64, u64)> {
    let v = (n << 6) | (!imms & 0x3f);
    if v == 0 { return None; }
    let len = 31 - v.leading_zeros();
    let esize = 1u32 << len;
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    let d = s.wrapping_sub(r) & levels;
    let rep = |mut x: u64| {
        let mut sz = esize;
        while sz < 64 {
            x |= x << sz;
            sz *= 2;
        }
        x & mask(width)
    };
    Some((rep(ror(mask(s + 1), r, esize)), rep(mask(d + 1))))
}

fn get_lane(v: u128, i: usize, esize: u32) -> u64 {
    (v >> (i as u32 * esize)) as u64 & mask(esize)
}
fn set_lane(v: &mut u128, i: usize, esize: u32, val: u64) {
    let sh = i as u32 * esize;
    *v &= !((mask(esize) as u128) << sh);
    *v |= ((val & mask(esize)) as u128) << sh;
}
fn replicate(val: u64, esize: u32, q: bool) -> u128 {
    let mut r = 0u128;
    let total = if q { 128 } else { 64 };
    for i in 0..(total / esize) {
        set_lane(&mut r, i as usize, esize, val);
    }
    r
}

fn crc32(mut crc: u32, val: u64, bytes: u32, poly: u32) -> u32 {
    for i in 0..bytes {
        crc ^= (val >> (8 * i)) as u8 as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (poly & (crc & 1).wrapping_neg());
        }
    }
    crc
}

impl Cpu {
    pub fn new() -> Self {
        Cpu { x: [0; 31], sp: 0, pc: 0, v: [0; 32], n: false, z: false, c: false, vf: false, count: 0 }
    }

    /// Rejestr, gdzie 31 = XZR.
    #[inline]
    fn r(&self, i: u32) -> u64 {
        if i == 31 { 0 } else { self.x[i as usize] }
    }
    /// Rejestr, gdzie 31 = SP.
    #[inline]
    fn rsp(&self, i: u32) -> u64 {
        if i == 31 { self.sp } else { self.x[i as usize] }
    }
    #[inline]
    fn set(&mut self, i: u32, v: u64, sf: bool) {
        if i != 31 { self.x[i as usize] = if sf { v } else { v as u32 as u64 }; }
    }
    #[inline]
    fn set_sp(&mut self, i: u32, v: u64, sf: bool) {
        let v = if sf { v } else { v as u32 as u64 };
        if i == 31 { self.sp = v } else { self.x[i as usize] = v }
    }

    fn add_with_carry(&mut self, a: u64, b: u64, carry: u64, sf: bool, flags: bool) -> u64 {
        let w = if sf { 64 } else { 32 };
        let (a, b) = (a & mask(w), b & mask(w));
        let wide = a as u128 + b as u128 + carry as u128;
        let res = wide as u64 & mask(w);
        if flags {
            let top = w - 1;
            self.n = (res >> top) & 1 == 1;
            self.z = res == 0;
            self.c = (wide >> w) != 0;
            self.vf = ((!(a ^ b) & (a ^ res)) >> top) & 1 == 1;
        }
        res
    }

    fn cond(&self, c: u32) -> bool {
        let r = match c >> 1 {
            0 => self.z,
            1 => self.c,
            2 => self.n,
            3 => self.vf,
            4 => self.c && !self.z,
            5 => self.n == self.vf,
            6 => self.n == self.vf && !self.z,
            _ => true,
        };
        if c & 1 == 1 && c != 15 { !r } else { r }
    }

    fn shifted(v: u64, typ: u32, amt: u32, sf: bool) -> u64 {
        let w = if sf { 64 } else { 32 };
        let v = v & mask(w);
        match typ {
            0 => (v << amt) & mask(w),
            1 => v >> amt,
            2 => ((sext(v, w) as i64) >> amt) as u64 & mask(w),
            _ => ror(v, amt, w),
        }
    }

    fn extend(v: u64, option: u32, shift: u32) -> u64 {
        let len = 8u32 << (option & 3);
        let v = v & mask(len);
        let v = if option & 4 != 0 { sext(v, len) } else { v };
        v << shift
    }

    /// Wykonuje jedną instrukcję. `Err` = instrukcja nieobsługiwana.
    pub fn step(&mut self, m: &mut Mem) -> Result<(), String> {
        let pc = self.pc;
        let i = m.u32(pc);
        self.pc = pc.wrapping_add(4);
        self.count += 1;
        let ok = match bits(i, 28, 25) {
            0b1000 | 0b1001 => self.dp_imm(i, pc),
            0b1010 | 0b1011 => self.branch_sys(i, pc),
            0b0100 | 0b0110 | 0b1100 | 0b1110 => self.load_store(i, pc, m),
            0b0101 | 0b1101 => self.dp_reg(i),
            0b0111 | 0b1111 => self.simd(i),
            _ => false,
        };
        if ok { Ok(()) } else { Err(format!("nieobsługiwana instrukcja {i:#010x} pod {pc:#x}")) }
    }

    fn dp_imm(&mut self, i: u32, pc: u64) -> bool {
        let sf = i >> 31 == 1;
        let w = if sf { 64 } else { 32 };
        let (rd, rn) = (bits(i, 4, 0), bits(i, 9, 5));
        match bits(i, 25, 23) {
            0 | 1 => {
                let imm = sext(((bits(i, 23, 5) << 2) | bits(i, 30, 29)) as u64, 21);
                let v = if sf { (pc & !0xfff).wrapping_add(imm << 12) } else { pc.wrapping_add(imm) };
                self.set(rd, v, true);
            }
            2 => {
                let mut imm = bits(i, 21, 10) as u64;
                if bits(i, 22, 22) == 1 { imm <<= 12; }
                let (sub, s) = (bits(i, 30, 30) == 1, bits(i, 29, 29) == 1);
                let a = self.rsp(rn);
                let r = self.add_with_carry(a, if sub { !imm } else { imm }, sub as u64, sf, s);
                if s { self.set(rd, r, sf) } else { self.set_sp(rd, r, sf) }
            }
            4 => {
                let opc = bits(i, 30, 29);
                let Some((wm, _)) = bit_masks(bits(i, 22, 22), bits(i, 15, 10), bits(i, 21, 16), w) else { return false };
                let a = self.r(rn) & mask(w);
                let r = match opc { 0 | 3 => a & wm, 1 => a | wm, _ => a ^ wm };
                if opc == 3 {
                    self.n = (r >> (w - 1)) & 1 == 1;
                    self.z = r == 0;
                    self.c = false;
                    self.vf = false;
                    self.set(rd, r, sf);
                } else {
                    self.set_sp(rd, r, sf);
                }
            }
            5 => {
                let opc = bits(i, 30, 29);
                let sh = bits(i, 22, 21) * 16;
                let imm = (bits(i, 20, 5) as u64) << sh;
                let v = match opc {
                    0 => !imm,
                    2 => imm,
                    3 => (self.r(rd) & !(0xffffu64 << sh)) | imm,
                    _ => return false,
                };
                self.set(rd, v, sf);
            }
            6 => {
                let opc = bits(i, 30, 29);
                let (immr, imms) = (bits(i, 21, 16), bits(i, 15, 10));
                let Some((wm, tm)) = bit_masks(bits(i, 22, 22), imms, immr, w) else { return false };
                let src = self.r(rn) & mask(w);
                let dst = if opc == 1 { self.r(rd) & mask(w) } else { 0 };
                let bot = (dst & !wm) | (ror(src, immr, w) & wm);
                let top = if opc == 0 { if (src >> imms) & 1 == 1 { mask(w) } else { 0 } } else { dst };
                self.set(rd, (top & !tm) | (bot & tm), sf);
            }
            7 => {
                let imms = bits(i, 15, 10);
                let (hi, lo) = (self.r(rn) & mask(w), self.r(bits(i, 20, 16)) & mask(w));
                let v = if imms == 0 { lo } else { (lo >> imms) | (hi << (w - imms)) };
                self.set(rd, v & mask(w), sf);
            }
            _ => return false,
        }
        true
    }

    fn branch_sys(&mut self, i: u32, pc: u64) -> bool {
        let rt = bits(i, 4, 0);
        if i & 0x7c00_0000 == 0x1400_0000 {
            if i >> 31 == 1 { self.x[30] = pc + 4; }
            self.pc = pc.wrapping_add(sext(bits(i, 25, 0) as u64, 26) << 2);
        } else if i & 0xff00_0000 == 0x5400_0000 {
            if self.cond(bits(i, 3, 0)) {
                self.pc = pc.wrapping_add(sext(bits(i, 23, 5) as u64, 19) << 2);
            }
        } else if i & 0x7e00_0000 == 0x3400_0000 {
            let v = self.r(rt) & if i >> 31 == 1 { u64::MAX } else { 0xffff_ffff };
            if (v == 0) != (bits(i, 24, 24) == 1) {
                self.pc = pc.wrapping_add(sext(bits(i, 23, 5) as u64, 19) << 2);
            }
        } else if i & 0x7e00_0000 == 0x3600_0000 {
            let b = (bits(i, 31, 31) << 5) | bits(i, 23, 19);
            if ((self.r(rt) >> b) & 1 == 1) == (bits(i, 24, 24) == 1) {
                self.pc = pc.wrapping_add(sext(bits(i, 18, 5) as u64, 14) << 2);
            }
        } else if i & 0xfe00_0000 == 0xd600_0000 {
            let target = self.r(bits(i, 9, 5));
            match bits(i, 24, 21) & 7 {
                0 | 2 => {}
                1 => self.x[30] = pc + 4,
                _ => return false,
            }
            self.pc = target;
        } else if i & 0xffff_f01f == 0xd503_201f || i & 0xffff_f000 == 0xd503_3000 {
            // hint (NOP, PAC, BTI) oraz bariery / CLREX
        } else if i & 0xfff0_0000 == 0xd530_0000 {
            let v = match bits(i, 19, 5) {
                0x5f02 => self.count,     // CNTVCT_EL0
                0x5f00 => 24_000_000,     // CNTFRQ_EL0
                _ => 0,                   // rejestry identyfikacyjne: brak rozszerzeń
            };
            self.set(rt, v, true);
        } else if i & 0xfff0_0000 == 0xd510_0000 {
            // MSR: ignorowane
        } else if i & 0xffff_ffe0 == 0xd50b_7420 {
            return false; // DC ZVA
        } else {
            return false;
        }
        true
    }

    fn vread(&mut self, m: &mut Mem, t: u32, addr: u64, n: usize) {
        self.v[t as usize] = m.read(addr, n);
    }

    /// Pojedynczy transfer rejestru: `opc` i `size` jak w kodowaniu ARM.
    fn transfer(&mut self, m: &mut Mem, addr: u64, size: u32, simd: bool, opc: u32, t: u32) -> bool {
        if simd {
            let n = if opc & 2 != 0 { if size != 0 { return false } 16 } else { 1usize << size };
            if opc & 1 == 1 { self.vread(m, t, addr, n) } else { m.write(addr, n, self.v[t as usize]) }
            return true;
        }
        let n = 1usize << size;
        match opc {
            0 => m.write(addr, n, self.r(t) as u128),
            1 => {
                let v = m.read(addr, n) as u64;
                self.set(t, v, true);
            }
            _ => {
                if size == 3 { return true; } // PRFM
                let v = sext(m.read(addr, n) as u64, 8 << size);
                self.set(t, v, opc == 2);
            }
        }
        true
    }

    fn load_store(&mut self, i: u32, pc: u64, m: &mut Mem) -> bool {
        let (rt, rn) = (bits(i, 4, 0), bits(i, 9, 5));
        let size = bits(i, 31, 30);
        let simd = bits(i, 26, 26) == 1;

        // struktury SIMD: LD1..LD4 / ST1..ST4
        if i & 0xbe00_0000 == 0x0c00_0000 {
            return self.simd_struct(i, m);
        }
        // rodzina 0x08: exclusive, acquire/release, CAS
        if i & 0x3f00_0000 == 0x0800_0000 {
            let addr = self.rsp(rn);
            let n = 1usize << size;
            let (o2, l, o1) = (bits(i, 23, 23), bits(i, 22, 22), bits(i, 21, 21));
            let rs = bits(i, 20, 16);
            let rt2 = bits(i, 14, 10);
            if o1 == 1 && o2 == 1 {
                // CAS
                let old = m.read(addr, n) as u64;
                if old == self.r(rs) & mask(8 << size) { m.write(addr, n, self.r(rt) as u128); }
                self.set(rs, old, true);
            } else if o1 == 1 && size >= 2 {
                // LDXP / STXP
                let n = if size == 3 { 8 } else { 4 };
                if l == 1 {
                    let a = m.read(addr, n) as u64;
                    let b = m.read(addr + n as u64, n) as u64;
                    self.set(rt, a, true);
                    self.set(rt2, b, true);
                } else {
                    m.write(addr, n, self.r(rt) as u128);
                    m.write(addr + n as u64, n, self.r(rt2) as u128);
                    self.set(rs, 0, false);
                }
            } else if o1 == 0 {
                if l == 1 {
                    let v = m.read(addr, n) as u64;
                    self.set(rt, v, true);
                } else {
                    m.write(addr, n, self.r(rt) as u128);
                    if o2 == 0 { self.set(rs, 0, false); } // jeden wątek: zawsze sukces
                }
            } else {
                return false;
            }
            return true;
        }
        // literal
        if i & 0x3b00_0000 == 0x1800_0000 {
            let addr = pc.wrapping_add(sext(bits(i, 23, 5) as u64, 19) << 2);
            if simd {
                self.vread(m, rt, addr, 4 << size);
            } else {
                match size {
                    0 => { let v = m.u32(addr) as u64; self.set(rt, v, true) }
                    1 => { let v = m.u64(addr); self.set(rt, v, true) }
                    2 => { let v = sext(m.u32(addr) as u64, 32); self.set(rt, v, true) }
                    _ => {}
                }
            }
            return true;
        }
        // pary
        if i & 0x3a00_0000 == 0x2800_0000 {
            let mode = bits(i, 24, 23);
            let load = bits(i, 22, 22) == 1;
            let rt2 = bits(i, 14, 10);
            let scale = if simd { 2 + size } else { 2 + (size >> 1) };
            let n = 1usize << scale;
            let off = sext(bits(i, 21, 15) as u64, 7) << scale;
            let base = self.rsp(rn);
            let addr = if mode == 1 { base } else { base.wrapping_add(off) };
            let addr2 = addr.wrapping_add(n as u64);
            if load {
                let a = m.read(addr, n);
                let b = m.read(addr2, n);
                if simd {
                    self.v[rt as usize] = a;
                    self.v[rt2 as usize] = b;
                } else {
                    let signed = size == 1; // LDPSW
                    let fix = |v: u128| if signed { sext(v as u64, 32) } else { v as u64 };
                    self.set(rt, fix(a), true);
                    self.set(rt2, fix(b), true);
                }
            } else if simd {
                m.write(addr, n, self.v[rt as usize]);
                m.write(addr2, n, self.v[rt2 as usize]);
            } else {
                m.write(addr, n, self.r(rt) as u128);
                m.write(addr2, n, self.r(rt2) as u128);
            }
            if mode == 1 || mode == 3 {
                self.set_sp(rn, base.wrapping_add(off), true);
            }
            return true;
        }
        if i & 0x3a00_0000 != 0x3800_0000 {
            return false;
        }
        let opc = bits(i, 23, 22);
        let scale = if simd && opc & 2 != 0 { 4 } else { size };
        let base = self.rsp(rn);
        if bits(i, 24, 24) == 1 {
            let addr = base.wrapping_add((bits(i, 21, 10) as u64) << scale);
            return self.transfer(m, addr, size, simd, opc, rt);
        }
        if bits(i, 21, 21) == 0 {
            let imm = sext(bits(i, 20, 12) as u64, 9);
            let mode = bits(i, 11, 10);
            let addr = if mode == 1 { base } else { base.wrapping_add(imm) };
            let ok = self.transfer(m, addr, size, simd, opc, rt);
            if mode == 1 || mode == 3 {
                self.set_sp(rn, base.wrapping_add(imm), true);
            }
            return ok;
        }
        match bits(i, 11, 10) {
            2 => {
                let shift = if bits(i, 12, 12) == 1 { scale } else { 0 };
                let off = Self::extend(self.r(bits(i, 20, 16)), bits(i, 15, 13), shift);
                self.transfer(m, base.wrapping_add(off), size, simd, opc, rt)
            }
            0 => {
                // atomiki LSE: LDADD, SWP, ...
                let n = 1usize << size;
                let old = m.read(base, n) as u64;
                let val = self.r(bits(i, 20, 16)) & mask(8 << size);
                let w = 8 << size;
                let new = match (bits(i, 15, 15), bits(i, 14, 12)) {
                    (1, 0) => val,
                    (0, 0) => old.wrapping_add(val),
                    (0, 1) => old & !val,
                    (0, 2) => old ^ val,
                    (0, 3) => old | val,
                    (0, 4) => if sext(old, w) as i64 > sext(val, w) as i64 { old } else { val },
                    (0, 5) => if (sext(old, w) as i64) < sext(val, w) as i64 { old } else { val },
                    (0, 6) => old.max(val),
                    (0, 7) => old.min(val),
                    _ => return false,
                };
                m.write(base, n, new as u128);
                self.set(rt, old, true);
                true
            }
            _ => false,
        }
    }

    fn simd_struct(&mut self, i: u32, m: &mut Mem) -> bool {
        let (rt, rn) = (bits(i, 4, 0), bits(i, 9, 5));
        let q = bits(i, 30, 30) == 1;
        let load = bits(i, 22, 22) == 1;
        let post = bits(i, 23, 23) == 1;
        let base = self.rsp(rn);
        let mut addr = base;
        if bits(i, 24, 24) == 0 {
            let size = bits(i, 11, 10);
            let esize = 8u32 << size;
            let (rpt, selem) = match bits(i, 15, 12) {
                0b0000 => (1, 4),
                0b0010 => (4, 1),
                0b0100 => (1, 3),
                0b0110 => (3, 1),
                0b0111 => (1, 1),
                0b1000 => (1, 2),
                0b1010 => (2, 1),
                _ => return false,
            };
            let elems = if q { 128 } else { 64 } / esize;
            if load {
                for k in 0..rpt * selem {
                    self.v[((rt + k) % 32) as usize] = 0;
                }
            }
            for r in 0..rpt {
                for e in 0..elems {
                    for s in 0..selem {
                        let t = ((rt + r + s) % 32) as usize;
                        let n = (esize / 8) as usize;
                        if load {
                            let v = m.read(addr, n) as u64;
                            set_lane(&mut self.v[t], e as usize, esize, v);
                        } else {
                            m.write(addr, n, get_lane(self.v[t], e as usize, esize) as u128);
                        }
                        addr = addr.wrapping_add(n as u64);
                    }
                }
            }
        } else {
            let opcode = bits(i, 15, 13);
            let s = bits(i, 12, 12);
            let size = bits(i, 11, 10);
            let selem = (((opcode & 1) << 1) | bits(i, 21, 21)) + 1;
            let mut scale = opcode >> 1;
            let qb = q as u32;
            let mut repl = false;
            let index = match scale {
                0 => (qb << 3) | (s << 2) | size,
                1 => (qb << 2) | (s << 1) | (size >> 1),
                2 => {
                    if size & 1 == 0 {
                        (qb << 1) | s
                    } else {
                        scale = 3;
                        qb
                    }
                }
                _ => {
                    repl = true;
                    scale = size;
                    0
                }
            };
            let esize = 8u32 << scale;
            let n = (esize / 8) as usize;
            for k in 0..selem {
                let t = ((rt + k) % 32) as usize;
                if repl {
                    let v = m.read(addr, n) as u64;
                    self.v[t] = replicate(v, esize, q);
                } else if load {
                    let v = m.read(addr, n) as u64;
                    set_lane(&mut self.v[t], index as usize, esize, v);
                } else {
                    m.write(addr, n, get_lane(self.v[t], index as usize, esize) as u128);
                }
                addr = addr.wrapping_add(n as u64);
            }
        }
        if post {
            let rm = bits(i, 20, 16);
            let new = if rm == 31 { addr } else { base.wrapping_add(self.r(rm)) };
            self.set_sp(rn, new, true);
        }
        true
    }

    fn dp_reg(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let w = if sf { 64u32 } else { 32 };
        let (rd, rn, rm) = (bits(i, 4, 0), bits(i, 9, 5), bits(i, 20, 16));
        if bits(i, 28, 24) == 0b01010 {
            let mut b = Self::shifted(self.r(rm), bits(i, 23, 22), bits(i, 15, 10), sf);
            if bits(i, 21, 21) == 1 { b = !b; }
            let a = self.r(rn);
            let opc = bits(i, 30, 29);
            let r = match opc { 0 | 3 => a & b, 1 => a | b, _ => a ^ b } & mask(w);
            if opc == 3 {
                self.n = (r >> (w - 1)) & 1 == 1;
                self.z = r == 0;
                self.c = false;
                self.vf = false;
            }
            self.set(rd, r, sf);
        } else if bits(i, 28, 24) == 0b01011 {
            let (sub, s) = (bits(i, 30, 30) == 1, bits(i, 29, 29) == 1);
            let ext = bits(i, 21, 21) == 1;
            let (a, b) = if ext {
                (self.rsp(rn), Self::extend(self.r(rm), bits(i, 15, 13), bits(i, 12, 10)))
            } else {
                (self.r(rn), Self::shifted(self.r(rm), bits(i, 23, 22), bits(i, 15, 10), sf))
            };
            let r = self.add_with_carry(a, if sub { !b } else { b }, sub as u64, sf, s);
            if ext && !s { self.set_sp(rd, r, sf) } else { self.set(rd, r, sf) }
        } else if bits(i, 28, 24) == 0b11011 {
            let ra = self.r(bits(i, 14, 10));
            let (a, b) = (self.r(rn), self.r(rm));
            let o0 = bits(i, 15, 15) == 1;
            let prod: u64 = match bits(i, 23, 21) {
                0 => a.wrapping_mul(b),
                1 => (a as u32 as i32 as i64).wrapping_mul(b as u32 as i32 as i64) as u64,
                5 => (a as u32 as u64) * (b as u32 as u64),
                2 => { let r = ((a as i64 as i128 * b as i64 as i128) >> 64) as u64; self.set(rd, r, true); return true }
                6 => { let r = ((a as u128 * b as u128) >> 64) as u64; self.set(rd, r, true); return true }
                _ => return false,
            };
            let r = if o0 { ra.wrapping_sub(prod) } else { ra.wrapping_add(prod) };
            self.set(rd, r, sf);
        } else if bits(i, 28, 21) == 0b1101_0000 {
            let (sub, s) = (bits(i, 30, 30) == 1, bits(i, 29, 29) == 1);
            let (a, b) = (self.r(rn), self.r(rm));
            let carry = self.c as u64;
            let r = self.add_with_carry(a, if sub { !b } else { b }, carry, sf, s);
            self.set(rd, r, sf);
        } else if bits(i, 28, 21) == 0b1101_0010 {
            // CCMN / CCMP
            if self.cond(bits(i, 15, 12)) {
                let sub = bits(i, 30, 30) == 1;
                let a = self.r(rn);
                let b = if bits(i, 11, 11) == 1 { rm as u64 } else { self.r(rm) };
                self.add_with_carry(a, if sub { !b } else { b }, sub as u64, sf, true);
            } else {
                let f = bits(i, 3, 0);
                self.n = f & 8 != 0;
                self.z = f & 4 != 0;
                self.c = f & 2 != 0;
                self.vf = f & 1 != 0;
            }
        } else if bits(i, 28, 21) == 0b1101_0100 {
            let v = if self.cond(bits(i, 15, 12)) {
                self.r(rn)
            } else {
                let b = self.r(rm);
                match (bits(i, 30, 30), bits(i, 10, 10)) {
                    (0, 0) => b,
                    (0, 1) => b.wrapping_add(1),
                    (1, 0) => !b,
                    _ => (!b).wrapping_add(1),
                }
            };
            self.set(rd, v, sf);
        } else if bits(i, 28, 21) == 0b1101_0110 {
            let op = bits(i, 15, 10);
            if bits(i, 30, 30) == 1 {
                let a = self.r(rn) & mask(w);
                let r = match op {
                    0 => a.reverse_bits() >> (64 - w),
                    1 => ((a & 0x00ff_00ff_00ff_00ff) << 8) | ((a >> 8) & 0x00ff_00ff_00ff_00ff),
                    2 if sf => {
                        ((a as u32).swap_bytes() as u64) | ((((a >> 32) as u32).swap_bytes() as u64) << 32)
                    }
                    2 => (a as u32).swap_bytes() as u64,
                    3 => a.swap_bytes(),
                    4 => (a.leading_zeros() - (64 - w)) as u64,
                    5 => {
                        let s = sext(a, w) as i64;
                        ((s ^ (s >> 63)) as u64).leading_zeros() as u64 - (64 - w) as u64 - 1
                    }
                    _ => return false,
                };
                self.set(rd, r, sf);
            } else {
                let (a, b) = (self.r(rn) & mask(w), self.r(rm) & mask(w));
                let r = match op {
                    2 => a.checked_div(b).unwrap_or(0),
                    3 => {
                        let (x, y) = (sext(a, w) as i64, sext(b, w) as i64);
                        if y == 0 { 0 } else { x.wrapping_div(y) as u64 }
                    }
                    8..=11 => Self::shifted(a, op - 8, (b % w as u64) as u32, sf),
                    16..=23 => {
                        let poly = if op >= 20 { 0x82f6_3b78 } else { 0xedb8_8320 };
                        let sz = 1u32 << (op & 3);
                        let val = self.r(rm);
                        let r = crc32(a as u32, val, sz, poly) as u64;
                        self.set(rd, r, false);
                        return true;
                    }
                    _ => return false,
                };
                self.set(rd, r & mask(w), sf);
            }
        } else {
            return false;
        }
        true
    }

    fn simd(&mut self, i: u32) -> bool {
        let (rd, rn, rm) = (bits(i, 4, 0) as usize, bits(i, 9, 5) as usize, bits(i, 20, 16) as usize);
        let q = bits(i, 30, 30) == 1;
        let u = bits(i, 29, 29) == 1;
        let size = bits(i, 23, 22);
        let total = if q { 128u32 } else { 64 };
        let keep = if q { u128::MAX } else { u64::MAX as u128 };

        // FMOV między rejestrami ogólnymi a FP
        if i & 0x7f20_fc00 == 0x1e20_0000 && bits(i, 18, 17) == 0b11 {
            let sf = i >> 31 == 1;
            let to_fp = bits(i, 16, 16) == 1;
            match (sf, size, bits(i, 20, 19)) {
                (false, 0, 0) => if to_fp { self.v[rd] = self.r(rn as u32) as u32 as u128 } else { let v = self.v[rn] as u32 as u64; self.set(rd as u32, v, false) },
                (true, 1, 0) => if to_fp { self.v[rd] = self.r(rn as u32) as u128 } else { let v = self.v[rn] as u64; self.set(rd as u32, v, true) },
                (true, 2, 1) => if to_fp {
                    let v = self.r(rn as u32);
                    self.v[rd] = (self.v[rd] & u64::MAX as u128) | ((v as u128) << 64);
                } else {
                    let v = (self.v[rn] >> 64) as u64;
                    self.set(rd as u32, v, true)
                },
                _ => return false,
            }
            return true;
        }
        // modified immediate i przesunięcia o stałą
        if i & 0x9f80_0400 == 0x0f00_0400 {
            if bits(i, 22, 19) == 0 {
                return self.simd_mod_imm(i);
            }
            return self.simd_shift_imm(i);
        }
        // copy: DUP, INS, UMOV, SMOV
        if i & 0x9fe0_8400 == 0x0e00_0400 {
            let imm5 = bits(i, 20, 16);
            let imm4 = bits(i, 14, 11);
            if imm5 & 15 == 0 { return false; }
            let sz = imm5.trailing_zeros();
            let esize = 8u32 << sz;
            let idx = (imm5 >> (sz + 1)) as usize;
            if u {
                let src = get_lane(self.v[rn], (imm4 >> sz) as usize, esize);
                set_lane(&mut self.v[rd], idx, esize, src);
                return true;
            }
            match imm4 {
                0 => self.v[rd] = replicate(get_lane(self.v[rn], idx, esize), esize, q),
                1 => self.v[rd] = replicate(self.r(rn as u32), esize, q),
                3 => {
                    let v = self.r(rn as u32);
                    set_lane(&mut self.v[rd], idx, esize, v);
                }
                5 => {
                    let v = sext(get_lane(self.v[rn], idx, esize), esize);
                    self.set(rd as u32, v, q);
                }
                7 => {
                    let v = get_lane(self.v[rn], idx, esize);
                    self.set(rd as u32, v, true);
                }
                _ => return false,
            }
            return true;
        }
        // DUP skalarne
        if i & 0xffe0_fc00 == 0x5e00_0400 {
            let imm5 = bits(i, 20, 16);
            if imm5 & 15 == 0 { return false; }
            let sz = imm5.trailing_zeros();
            self.v[rd] = get_lane(self.v[rn], (imm5 >> (sz + 1)) as usize, 8 << sz) as u128;
            return true;
        }
        // EXT
        if i & 0xbfe0_8400 == 0x2e00_0000 {
            let sh = bits(i, 14, 11) * 8;
            let (a, b) = (self.v[rn] & keep, self.v[rm] & keep);
            self.v[rd] = if sh == 0 { a } else { ((a >> sh) | (b << (total - sh))) & keep };
            return true;
        }
        // TBL / TBX
        if i & 0xbfe0_8c00 == 0x0e00_0000 {
            let len = bits(i, 14, 13) as usize + 1;
            let tbx = bits(i, 12, 12) == 1;
            let mut table = Vec::with_capacity(len * 16);
            for k in 0..len {
                table.extend_from_slice(&self.v[(rn + k) % 32].to_le_bytes());
            }
            let idx = self.v[rm].to_le_bytes();
            let mut out = if tbx { self.v[rd].to_le_bytes() } else { [0; 16] };
            for k in 0..(total / 8) as usize {
                if let Some(b) = table.get(idx[k] as usize) { out[k] = *b; }
            }
            self.v[rd] = u128::from_le_bytes(out) & keep;
            return true;
        }
        // ZIP / UZP / TRN
        if i & 0xbf20_8c00 == 0x0e00_0800 {
            let esize = 8u32 << size;
            let n = (total / esize) as usize;
            let op = bits(i, 14, 12);
            let part = (op >> 2) as usize;
            let (a, b) = (self.v[rn], self.v[rm]);
            let mut r = 0u128;
            for e in 0..n {
                let (src, idx) = match op & 3 {
                    1 => { let k = 2 * e + part; if k < n { (a, k) } else { (b, k - n) } }
                    2 => (if e & 1 == 0 { a } else { b }, (e & !1) + part),
                    3 => (if e & 1 == 0 { a } else { b }, part * n / 2 + e / 2),
                    _ => return false,
                };
                set_lane(&mut r, e, esize, get_lane(src, idx, esize));
            }
            self.v[rd] = r;
            return true;
        }
        // ADDP skalarne (D)
        if i & 0xffff_fc00 == 0x5ef1_b800 {
            self.v[rd] = (self.v[rn] as u64).wrapping_add((self.v[rn] >> 64) as u64) as u128;
            return true;
        }
        // across lanes
        if i & 0x9f3e_0c00 == 0x0e30_0800 {
            let esize = 8u32 << size;
            let lanes: Vec<u64> = (0..(total / esize) as usize).map(|e| get_lane(self.v[rn], e, esize)).collect();
            let signed = lanes.iter().map(|&x| sext(x, esize) as i64);
            let r = match (u, bits(i, 16, 12)) {
                (false, 0b11011) => lanes.iter().fold(0u64, |a, &b| a.wrapping_add(b)) & mask(esize),
                (true, 0b01010) => lanes.iter().copied().max().unwrap_or(0),
                (true, 0b11010) => lanes.iter().copied().min().unwrap_or(0),
                (false, 0b01010) => signed.max().unwrap_or(0) as u64 & mask(esize),
                (false, 0b11010) => signed.min().unwrap_or(0) as u64 & mask(esize),
                (true, 0b00011) => lanes.iter().sum::<u64>() & mask(2 * esize),
                _ => return false,
            };
            self.v[rd] = r as u128;
            return true;
        }
        // two-register misc
        if i & 0x9f3e_0c00 == 0x0e20_0800 {
            let esize = 8u32 << size;
            let n = (total / esize) as usize;
            let src = self.v[rn];
            let mut r = 0u128;
            match (u, bits(i, 16, 12)) {
                (false, 0b00000) | (true, 0b00000) | (false, 0b00001) => {
                    let container = match (u, bits(i, 16, 12)) { (false, 0) => 64, (true, 0) => 32, _ => 16 };
                    let per = (container / esize) as usize;
                    for e in 0..n {
                        set_lane(&mut r, e, esize, get_lane(src, e / per * per + (per - 1 - e % per), esize));
                    }
                }
                (false, 0b00101) => for e in 0..(total / 8) as usize {
                    set_lane(&mut r, e, 8, get_lane(src, e, 8).count_ones() as u64);
                },
                (true, 0b00101) => r = !src & keep,
                (false, 0b01000..=0b01011) | (true, 0b01000..=0b01001) | (true, 0b01011) => {
                    for e in 0..n {
                        let x = sext(get_lane(src, e, esize), esize) as i64;
                        let v = match (u, bits(i, 16, 12)) {
                            (false, 0b01000) => ((x > 0) as u64).wrapping_neg(),
                            (false, 0b01001) => ((x == 0) as u64).wrapping_neg(),
                            (false, 0b01010) => ((x < 0) as u64).wrapping_neg(),
                            (false, 0b01011) => x.wrapping_abs() as u64,
                            (true, 0b01000) => ((x >= 0) as u64).wrapping_neg(),
                            (true, 0b01001) => ((x <= 0) as u64).wrapping_neg(),
                            _ => x.wrapping_neg() as u64,
                        };
                        set_lane(&mut r, e, esize, v);
                    }
                }
                (false, 0b10010) => {
                    let half = (64 / esize) as usize;
                    r = if q { self.v[rd] & u64::MAX as u128 } else { 0 };
                    for e in 0..half {
                        set_lane(&mut r, e + if q { half } else { 0 }, esize, get_lane(src, e, 2 * esize));
                    }
                }
                _ => return false,
            }
            self.v[rd] = r;
            return true;
        }
        // three same
        if i & 0x9f20_0400 == 0x0e20_0400 {
            let opcode = bits(i, 15, 11);
            let (a, b) = (self.v[rn], self.v[rm]);
            if opcode == 0b00011 {
                let d = self.v[rd];
                let r = match (u, size) {
                    (false, 0) => a & b,
                    (false, 1) => a & !b,
                    (false, 2) => a | b,
                    (false, _) => a | !b,
                    (true, 0) => a ^ b,
                    (true, 1) => (d & a) | (!d & b), // BSL
                    (true, 2) => (a & b) | (d & !b), // BIT
                    (true, _) => (a & !b) | (d & b), // BIF
                };
                self.v[rd] = r & keep;
                return true;
            }
            let esize = 8u32 << size;
            let n = (total / esize) as usize;
            let pairwise = matches!(opcode, 0b10100 | 0b10101 | 0b10111);
            let mut r = 0u128;
            for e in 0..n {
                let (x, y) = if pairwise {
                    let src = if e < n / 2 { a } else { b };
                    let k = (e % (n / 2)) * 2;
                    (get_lane(src, k, esize), get_lane(src, k + 1, esize))
                } else {
                    (get_lane(a, e, esize), get_lane(b, e, esize))
                };
                let (sx, sy) = (sext(x, esize) as i64, sext(y, esize) as i64);
                let flag = |c: bool| (c as u64).wrapping_neg();
                let v = match (opcode, u) {
                    (0b10000, false) | (0b10111, false) => x.wrapping_add(y),
                    (0b10000, true) => x.wrapping_sub(y),
                    (0b10001, false) => flag(x & y != 0),
                    (0b10001, true) => flag(x == y),
                    (0b00110, false) => flag(sx > sy),
                    (0b00110, true) => flag(x > y),
                    (0b00111, false) => flag(sx >= sy),
                    (0b00111, true) => flag(x >= y),
                    (0b01100, false) | (0b10100, false) => sx.max(sy) as u64,
                    (0b01100, true) | (0b10100, true) => x.max(y),
                    (0b01101, false) | (0b10101, false) => sx.min(sy) as u64,
                    (0b01101, true) | (0b10101, true) => x.min(y),
                    (0b10011, false) => x.wrapping_mul(y),
                    _ => return false,
                };
                set_lane(&mut r, e, esize, v);
            }
            self.v[rd] = r;
            return true;
        }
        false
    }

    fn simd_mod_imm(&mut self, i: u32) -> bool {
        let rd = bits(i, 4, 0) as usize;
        let q = bits(i, 30, 30) == 1;
        let op = bits(i, 29, 29);
        let cmode = bits(i, 15, 12);
        let imm8 = ((bits(i, 18, 16) << 5) | bits(i, 9, 5)) as u64;
        let imm64: u64 = match cmode >> 1 {
            0..=3 => {
                let v = imm8 << (8 * (cmode >> 1));
                v | (v << 32)
            }
            4 | 5 => {
                let v = imm8 << (8 * ((cmode >> 1) & 1));
                v * 0x0001_0001_0001_0001
            }
            6 => {
                let v = if cmode & 1 == 0 { (imm8 << 8) | 0xff } else { (imm8 << 16) | 0xffff };
                v | (v << 32)
            }
            _ if cmode == 14 && op == 0 => imm8 * 0x0101_0101_0101_0101,
            _ if cmode == 14 => (0..8).fold(0, |a, b| a | if imm8 >> b & 1 == 1 { 0xffu64 << (8 * b) } else { 0 }),
            _ => return false,
        };
        let keep = if q { u128::MAX } else { u64::MAX as u128 };
        let imm = (imm64 as u128 | ((imm64 as u128) << 64)) & keep;
        let logic = cmode < 12 && cmode & 1 == 1;
        self.v[rd] = if logic {
            if op == 0 { (self.v[rd] | imm) & keep } else { self.v[rd] & !imm & keep }
        } else if op == 1 && cmode != 14 {
            !imm & keep
        } else {
            imm
        };
        true
    }

    fn simd_shift_imm(&mut self, i: u32) -> bool {
        let (rd, rn) = (bits(i, 4, 0) as usize, bits(i, 9, 5) as usize);
        let q = bits(i, 30, 30) == 1;
        let u = bits(i, 29, 29) == 1;
        let scalar = bits(i, 28, 28) == 1;
        let immh = bits(i, 22, 19);
        let immhb = bits(i, 22, 16);
        let esize = 8u32 << (31 - immh.leading_zeros());
        let total = if scalar { esize } else if q { 128 } else { 64 };
        let n = (total / esize) as usize;
        let src = self.v[rn];
        let mut r = 0u128;
        match bits(i, 15, 11) {
            0b00000 => {
                let sh = 2 * esize - immhb;
                for e in 0..n {
                    let x = get_lane(src, e, esize);
                    let v = if u { if sh >= 64 { 0 } else { x >> sh } } else { ((sext(x, esize) as i64) >> sh.min(63)) as u64 };
                    set_lane(&mut r, e, esize, v);
                }
            }
            0b01010 if !u => {
                for e in 0..n {
                    set_lane(&mut r, e, esize, get_lane(src, e, esize) << (immhb - esize));
                }
            }
            0b10000 if !u && esize < 64 => {
                let sh = 2 * esize - immhb;
                let half = (64 / esize) as usize;
                r = if q { self.v[rd] & u64::MAX as u128 } else { 0 };
                for e in 0..half {
                    set_lane(&mut r, e + if q { half } else { 0 }, esize, get_lane(src, e, 2 * esize) >> sh);
                }
            }
            0b10100 if esize < 64 => {
                let sh = immhb - esize;
                let half = (64 / esize) as usize;
                for e in 0..half {
                    let x = get_lane(src, e + if q { half } else { 0 }, esize);
                    let x = if u { x } else { sext(x, esize) };
                    set_lane(&mut r, e, 2 * esize, x << sh);
                }
            }
            _ => return false,
        }
        self.v[rd] = r;
        true
    }
}
