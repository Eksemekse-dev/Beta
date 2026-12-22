//! Interpreter x86 (32-bit) oraz x86-64 (64-bit) — bez zewnętrznych bibliotek.
//! Obsługuje podzbiór instrukcji używany przez programy Windows (MSVC/MinGW/CRT):
//! ALU, skoki, wywołania, stos, łańcuchy, segmenty FS/GS (TEB/PEB), podstawowe SSE/SSE2 i x87.

use crate::mem::Mem;

pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RBX: usize = 3;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;
pub const R8: usize = 8;
pub const R9: usize = 9;

#[derive(Clone)]
pub struct X86Cpu {
    pub is_64: bool,
    pub r: [u64; 16],
    pub rip: u64,
    pub cf: bool,
    pub pf: bool,
    pub af: bool,
    pub zf: bool,
    pub sf: bool,
    pub of: bool,
    pub df: bool,
    pub xmm: [u128; 16],
    pub fpu: [f64; 8],
    pub fpu_top: usize,
    pub fpu_cw: u16,
    pub fpu_sw: u16,
    pub fs_base: u64,
    pub gs_base: u64,
    pub count: u64,
}

#[derive(Clone, Copy)]
struct Rm {
    is_reg: bool,
    reg: usize,
    addr: u64,
}

#[derive(Clone, Copy)]
struct Prefixes {
    rep: u8,     // 0 = none, 0xF2 = REPNE, 0xF3 = REPE/REP
    seg: u8,     // 0 = none, 0x64 = FS, 0x65 = GS
    op_size: bool,
    addr_size: bool,
    rex: u8,     // 0x40..=0x4F if present (only in 64-bit)
    has_rex: bool,
}

impl Prefixes {
    #[inline] fn rex_w(self) -> bool { self.has_rex && (self.rex & 8 != 0) }
    #[inline] fn rex_r(self) -> usize { if self.has_rex && (self.rex & 4 != 0) { 8 } else { 0 } }
    #[inline] fn rex_x(self) -> usize { if self.has_rex && (self.rex & 2 != 0) { 8 } else { 0 } }
    #[inline] fn rex_b(self) -> usize { if self.has_rex && (self.rex & 1 != 0) { 8 } else { 0 } }
}

#[inline]
fn width_mask(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
}

#[inline]
fn sign_bit(bits: u32) -> u64 {
    1u64 << (bits - 1)
}

#[inline]
fn sext(v: u64, bits: u32) -> u64 {
    if bits >= 64 { v } else { (((v << (64 - bits)) as i64) >> (64 - bits)) as u64 }
}

#[inline]
fn parity(v: u64) -> bool {
    (v as u8).count_ones() % 2 == 0
}

impl X86Cpu {
    pub fn new(is_64: bool) -> Self {
        Self {
            is_64,
            r: [0; 16],
            rip: 0,
            cf: false,
            pf: false,
            af: false,
            zf: false,
            sf: false,
            of: false,
            df: false,
            xmm: [0; 16],
            fpu: [0.0; 8],
            fpu_top: 0,
            fpu_cw: 0x027f,
            fpu_sw: 0,
            fs_base: 0,
            gs_base: 0,
            count: 0,
        }
    }

    #[inline]
    pub fn flags(&self) -> u64 {
        let mut f = 0x2u64; // bit 1 always set
        if self.cf { f |= 1 << 0; }
        if self.pf { f |= 1 << 2; }
        if self.af { f |= 1 << 4; }
        if self.zf { f |= 1 << 6; }
        if self.sf { f |= 1 << 7; }
        if self.df { f |= 1 << 10; }
        if self.of { f |= 1 << 11; }
        f
    }

    #[inline]
    pub fn set_flags(&mut self, f: u64) {
        self.cf = f & (1 << 0) != 0;
        self.pf = f & (1 << 2) != 0;
        self.af = f & (1 << 4) != 0;
        self.zf = f & (1 << 6) != 0;
        self.sf = f & (1 << 7) != 0;
        self.df = f & (1 << 10) != 0;
        self.of = f & (1 << 11) != 0;
    }

    #[inline]
    fn get_reg(&self, idx: usize, bits: u32, has_rex: bool) -> u64 {
        if bits == 8 && !has_rex && (4..8).contains(&idx) {
            (self.r[idx - 4] >> 8) & 0xff
        } else {
            self.r[idx & 15] & width_mask(bits)
        }
    }

    #[inline]
    fn set_reg(&mut self, idx: usize, bits: u32, val: u64, has_rex: bool) {
        match bits {
            8 if !has_rex && (4..8).contains(&idx) => {
                self.r[idx - 4] = (self.r[idx - 4] & !0xff00) | ((val & 0xff) << 8);
            }
            8 => {
                self.r[idx & 15] = (self.r[idx & 15] & !0xff) | (val & 0xff);
            }
            16 => {
                self.r[idx & 15] = (self.r[idx & 15] & !0xffff) | (val & 0xffff);
            }
            32 => {
                // W trybie 64-bit i 32-bit zapis 32-bitowy zeruje górną połowę.
                self.r[idx & 15] = val & 0xffff_ffff;
            }
            _ => {
                self.r[idx & 15] = val;
            }
        }
    }

    #[inline]
    fn op_bits(&self, p: Prefixes) -> u32 {
        if self.is_64 && p.rex_w() { 64 }
        else if p.op_size { 16 }
        else { 32 }
    }

    #[inline]
    fn addr_bits(&self, p: Prefixes) -> u32 {
        if self.is_64 {
            if p.addr_size { 32 } else { 64 }
        } else if p.addr_size { 16 } else { 32 }
    }

    #[inline]
    fn stack_bits(&self) -> u32 {
        if self.is_64 { 64 } else { 32 }
    }

    #[inline]
    fn fetch_u8(&mut self, mem: &mut Mem) -> u8 {
        let v = mem.u8(self.rip);
        self.rip = self.wrap_ip(self.rip.wrapping_add(1));
        v
    }

    #[inline]
    fn fetch_u16(&mut self, mem: &mut Mem) -> u16 {
        let v = mem.u16(self.rip);
        self.rip = self.wrap_ip(self.rip.wrapping_add(2));
        v
    }

    #[inline]
    fn fetch_u32(&mut self, mem: &mut Mem) -> u32 {
        let v = mem.u32(self.rip);
        self.rip = self.wrap_ip(self.rip.wrapping_add(4));
        v
    }

    #[inline]
    fn fetch_u64(&mut self, mem: &mut Mem) -> u64 {
        let v = mem.u64(self.rip);
        self.rip = self.wrap_ip(self.rip.wrapping_add(8));
        v
    }

    #[inline]
    fn wrap_ip(&self, ip: u64) -> u64 {
        if self.is_64 { ip } else { ip & 0xffff_ffff }
    }

    #[inline]
    fn seg_base(&self, seg: u8) -> u64 {
        match seg {
            0x64 => self.fs_base,
            0x65 => self.gs_base,
            _ => 0,
        }
    }

    #[inline]
    pub fn push_val(&mut self, mem: &mut Mem, bits: u32, v: u64) {
        let sz = (bits / 8) as u64;
        let sp = self.r[RSP].wrapping_sub(sz);
        self.r[RSP] = if self.is_64 { sp } else { sp & 0xffff_ffff };
        mem.write(self.r[RSP], sz as usize, v as u128);
    }

    #[inline]
    pub fn pop_val(&mut self, mem: &mut Mem, bits: u32) -> u64 {
        let sz = (bits / 8) as u64;
        let v = mem.read(self.r[RSP], sz as usize) as u64;
        let sp = self.r[RSP].wrapping_add(sz);
        self.r[RSP] = if self.is_64 { sp } else { sp & 0xffff_ffff };
        v
    }

    fn decode_rm(&mut self, mem: &mut Mem, p: Prefixes, imm_after: u64) -> (usize, Rm) {
        let modrm = self.fetch_u8(mem);
        let md = modrm >> 6;
        let reg = ((modrm >> 3) & 7) as usize + p.rex_r();
        let rm_raw = (modrm & 7) as usize;
        if md == 3 {
            return (reg, Rm { is_reg: true, reg: rm_raw + p.rex_b(), addr: 0 });
        }
        let abits = self.addr_bits(p);
        let addr = if abits == 16 {
            let mut a = match (md, rm_raw) {
                (0, 6) => self.fetch_u16(mem) as u64,
                (_, 0) => (self.r[RBX] as u16).wrapping_add(self.r[RSI] as u16) as u64,
                (_, 1) => (self.r[RBX] as u16).wrapping_add(self.r[RDI] as u16) as u64,
                (_, 2) => (self.r[RBP] as u16).wrapping_add(self.r[RSI] as u16) as u64,
                (_, 3) => (self.r[RBP] as u16).wrapping_add(self.r[RDI] as u16) as u64,
                (_, 4) => (self.r[RSI] as u16) as u64,
                (_, 5) => (self.r[RDI] as u16) as u64,
                (_, 6) => (self.r[RBP] as u16) as u64,
                _ => (self.r[RBX] as u16) as u64,
            };
            if md == 1 {
                let d = self.fetch_u8(mem) as i8 as i16 as u16;
                a = (a as u16).wrapping_add(d) as u64;
            } else if md == 2 {
                let d = self.fetch_u16(mem);
                a = (a as u16).wrapping_add(d) as u64;
            }
            a
        } else {
            let mut has_rip_rel = false;
            let mut disp_val = 0i64;
            let mut a = if rm_raw == 4 {
                let sib = self.fetch_u8(mem);
                let scale = 1u64 << (sib >> 6);
                let index_raw = ((sib >> 3) & 7) as usize + p.rex_x();
                let base_raw = (sib & 7) as usize;
                let base_idx = base_raw + p.rex_b();
                let mut sum = if md == 0 && base_raw == 5 {
                    self.fetch_u32(mem) as i32 as i64 as u64
                } else {
                    self.r[base_idx]
                };
                if index_raw != 4 {
                    sum = sum.wrapping_add(self.r[index_raw].wrapping_mul(scale));
                }
                sum
            } else if md == 0 && rm_raw == 5 {
                let d = self.fetch_u32(mem) as i32 as i64;
                if self.is_64 {
                    has_rip_rel = true;
                    disp_val = d;
                    0
                } else {
                    d as u32 as u64
                }
            } else {
                self.r[rm_raw + p.rex_b()]
            };
            if md == 1 {
                a = a.wrapping_add(self.fetch_u8(mem) as i8 as i64 as u64);
            } else if md == 2 {
                a = a.wrapping_add(self.fetch_u32(mem) as i32 as i64 as u64);
            }
            if has_rip_rel {
                a = self.rip.wrapping_add(imm_after).wrapping_add(disp_val as u64);
            }
            if abits == 32 { a &= 0xffff_ffff; }
            a
        };
        let addr = addr.wrapping_add(self.seg_base(p.seg));
        (reg, Rm { is_reg: false, reg: 0, addr })
    }

    #[inline]
    fn read_rm(&self, mem: &mut Mem, rm: Rm, bits: u32, has_rex: bool) -> u64 {
        if rm.is_reg {
            self.get_reg(rm.reg, bits, has_rex)
        } else {
            mem.read(rm.addr, (bits / 8) as usize) as u64
        }
    }

    #[inline]
    fn write_rm(&mut self, mem: &mut Mem, rm: Rm, bits: u32, val: u64, has_rex: bool) {
        if rm.is_reg {
            self.set_reg(rm.reg, bits, val, has_rex);
        } else {
            mem.write(rm.addr, (bits / 8) as usize, val as u128);
        }
    }

    #[inline]
    fn read_xmm_rm(&self, mem: &mut Mem, rm: Rm) -> u128 {
        if rm.is_reg { self.xmm[rm.reg & 15] } else { mem.read(rm.addr, 16) }
    }

    #[inline]
    fn write_xmm_rm(&mut self, mem: &mut Mem, rm: Rm, val: u128) {
        if rm.is_reg { self.xmm[rm.reg & 15] = val; } else { mem.write(rm.addr, 16, val); }
    }

    fn set_szp(&mut self, res: u64, bits: u32) {
        let m = width_mask(bits);
        let r = res & m;
        self.zf = r == 0;
        self.sf = (r & sign_bit(bits)) != 0;
        self.pf = parity(r);
    }

    fn alu_add(&mut self, a: u64, b: u64, carry: bool, bits: u32) -> u64 {
        let m = width_mask(bits);
        let a = a & m;
        let b = b & m;
        let c = carry as u128;
        let wide = a as u128 + b as u128 + c;
        let res = (wide as u64) & m;
        let sb = sign_bit(bits);
        self.cf = (wide >> bits) != 0;
        self.of = ((!(a ^ b)) & (a ^ res) & sb) != 0;
        self.af = ((a ^ b ^ res) & 0x10) != 0;
        self.set_szp(res, bits);
        res
    }

    fn alu_sub(&mut self, a: u64, b: u64, borrow: bool, bits: u32) -> u64 {
        let m = width_mask(bits);
        let a = a & m;
        let b = b & m;
        let c = borrow as u128;
        let res = ((a as u128).wrapping_sub(b as u128).wrapping_sub(c) as u64) & m;
        let sb = sign_bit(bits);
        self.cf = (a as u128) < (b as u128 + c);
        self.of = ((a ^ b) & (a ^ res) & sb) != 0;
        self.af = ((a ^ b ^ res) & 0x10) != 0;
        self.set_szp(res, bits);
        res
    }

    fn alu_logic(&mut self, res: u64, bits: u32) -> u64 {
        let r = res & width_mask(bits);
        self.cf = false;
        self.of = false;
        self.af = false;
        self.set_szp(r, bits);
        r
    }

    fn alu(&mut self, op: usize, a: u64, b: u64, bits: u32) -> u64 {
        match op & 7 {
            0 => self.alu_add(a, b, false, bits),        // ADD
            1 => self.alu_logic(a | b, bits),            // OR
            2 => self.alu_add(a, b, self.cf, bits),      // ADC
            3 => self.alu_sub(a, b, self.cf, bits),      // SBB
            4 => self.alu_logic(a & b, bits),            // AND
            5 => self.alu_sub(a, b, false, bits),        // SUB
            6 => self.alu_logic(a ^ b, bits),            // XOR
            _ => self.alu_sub(a, b, false, bits),        // CMP
        }
    }

    fn shift(&mut self, op: usize, a: u64, cnt_raw: u8, bits: u32) -> u64 {
        let cnt_mask = if bits == 64 { 63 } else { 31 };
        let cnt = (cnt_raw & cnt_mask) as u32;
        if cnt == 0 { return a & width_mask(bits); }
        let m = width_mask(bits);
        let a = a & m;
        let sb = sign_bit(bits);
        match op & 7 {
            0 => { // ROL
                let r = cnt % bits;
                let res = if r == 0 { a } else { ((a << r) | (a >> (bits - r))) & m };
                self.cf = (res & 1) != 0;
                if cnt == 1 { self.of = (res & sb != 0) ^ self.cf; }
                res
            }
            1 => { // ROR
                let r = cnt % bits;
                let res = if r == 0 { a } else { ((a >> r) | (a << (bits - r))) & m };
                self.cf = (res & sb) != 0;
                if cnt == 1 { self.of = ((res >> (bits - 1)) ^ (res >> (bits - 2))) & 1 != 0; }
                res
            }
            2 => { // RCL
                let mut res = a;
                let mut cf = self.cf;
                for _ in 0..cnt {
                    let next_cf = (res & sb) != 0;
                    res = ((res << 1) | cf as u64) & m;
                    cf = next_cf;
                }
                self.cf = cf;
                if cnt == 1 { self.of = (res & sb != 0) ^ cf; }
                res
            }
            3 => { // RCR
                let mut res = a;
                let mut cf = self.cf;
                for _ in 0..cnt {
                    let next_cf = (res & 1) != 0;
                    res = (res >> 1) | (if cf { sb } else { 0 });
                    cf = next_cf;
                }
                self.cf = cf;
                if cnt == 1 { self.of = ((res >> (bits - 1)) ^ (res >> (bits - 2))) & 1 != 0; }
                res
            }
            4 | 6 => { // SHL / SAL
                let res = if cnt >= bits { 0 } else { (a << cnt) & m };
                self.cf = if cnt > bits { false } else { ((a >> (bits - cnt)) & 1) != 0 };
                if cnt == 1 { self.of = (res & sb != 0) ^ self.cf; }
                self.set_szp(res, bits);
                res
            }
            5 => { // SHR
                let res = if cnt >= bits { 0 } else { a >> cnt };
                self.cf = if cnt > bits { false } else { ((a >> (cnt - 1)) & 1) != 0 };
                if cnt == 1 { self.of = (a & sb) != 0; }
                self.set_szp(res, bits);
                res
            }
            _ => { // SAR
                let sa = sext(a, bits) as i64;
                let res = if cnt >= bits { if sa < 0 { m } else { 0 } } else { (sa >> cnt) as u64 & m };
                self.cf = if cnt >= bits { sa < 0 } else { ((a >> (cnt - 1)) & 1) != 0 };
                if cnt == 1 { self.of = false; }
                self.set_szp(res, bits);
                res
            }
        }
    }

    #[inline]
    fn cond(&self, cc: u8) -> bool {
        let base = match cc & 0xe {
            0x0 => self.of,
            0x2 => self.cf,
            0x4 => self.zf,
            0x6 => self.cf || self.zf,
            0x8 => self.sf,
            0xa => self.pf,
            0xc => self.sf != self.of,
            _ => self.zf || (self.sf != self.of),
        };
        if cc & 1 != 0 { !base } else { base }
    }

    fn fetch_imm_sext(&mut self, mem: &mut Mem, bits: u32, imm_bits: u32) -> u64 {
        let v = match imm_bits {
            8 => self.fetch_u8(mem) as i8 as i64 as u64,
            16 => self.fetch_u16(mem) as i16 as i64 as u64,
            32 => self.fetch_u32(mem) as i32 as i64 as u64,
            _ => self.fetch_u64(mem),
        };
        v & width_mask(bits)
    }

    pub fn step(&mut self, mem: &mut Mem) -> Result<(), String> {
        self.count += 1;
        let start_ip = self.rip;
        let mut p = Prefixes {
            rep: 0,
            seg: 0,
            op_size: false,
            addr_size: false,
            rex: 0,
            has_rex: false,
        };
        let op = loop {
            let b = self.fetch_u8(mem);
            match b {
                0xf0 => {} // LOCK
                0xf2 | 0xf3 => p.rep = b,
                0x26 | 0x2e | 0x36 | 0x3e => {} // ES/CS/SS/DS w trybie płaskim
                0x64 | 0x65 => p.seg = b,
                0x66 => p.op_size = true,
                0x67 => p.addr_size = true,
                0x40..=0x4f if self.is_64 => {
                    p.rex = b;
                    p.has_rex = true;
                }
                _ => {
                    // Jeśli przed inną kategorią był prefix REX przed kolejnym prefixem — tu już właściwy opkod.
                    break b;
                }
            }
            if self.rip.wrapping_sub(start_ip) > 15 {
                return Err(format!("zbyt wiele prefiksów x86 pod {start_ip:#x}"));
            }
        };

        let bits = self.op_bits(p);
        let sbits = self.stack_bits();
        let imm_bits = if bits == 64 { 32 } else { bits };

        match op {
            // ALU r/m, r / r, r/m / AL/AX, imm
            0x00..=0x3d if (op & 7) <= 5 => {
                let kind = (op >> 3) as usize;
                match op & 7 {
                    0 => {
                        let (reg, rm) = self.decode_rm(mem, p, 0);
                        let a = self.read_rm(mem, rm, 8, p.has_rex);
                        let b = self.get_reg(reg, 8, p.has_rex);
                        let r = self.alu(kind, a, b, 8);
                        if kind != 7 { self.write_rm(mem, rm, 8, r, p.has_rex); }
                    }
                    1 => {
                        let (reg, rm) = self.decode_rm(mem, p, 0);
                        let a = self.read_rm(mem, rm, bits, p.has_rex);
                        let b = self.get_reg(reg, bits, p.has_rex);
                        let r = self.alu(kind, a, b, bits);
                        if kind != 7 { self.write_rm(mem, rm, bits, r, p.has_rex); }
                    }
                    2 => {
                        let (reg, rm) = self.decode_rm(mem, p, 0);
                        let a = self.get_reg(reg, 8, p.has_rex);
                        let b = self.read_rm(mem, rm, 8, p.has_rex);
                        let r = self.alu(kind, a, b, 8);
                        if kind != 7 { self.set_reg(reg, 8, r, p.has_rex); }
                    }
                    3 => {
                        let (reg, rm) = self.decode_rm(mem, p, 0);
                        let a = self.get_reg(reg, bits, p.has_rex);
                        let b = self.read_rm(mem, rm, bits, p.has_rex);
                        let r = self.alu(kind, a, b, bits);
                        if kind != 7 { self.set_reg(reg, bits, r, p.has_rex); }
                    }
                    4 => {
                        let imm = self.fetch_u8(mem) as u64;
                        let a = self.get_reg(RAX, 8, false);
                        let r = self.alu(kind, a, imm, 8);
                        if kind != 7 { self.set_reg(RAX, 8, r, false); }
                    }
                    _ => {
                        let imm = self.fetch_imm_sext(mem, bits, imm_bits);
                        let a = self.get_reg(RAX, bits, false);
                        let r = self.alu(kind, a, imm, bits);
                        if kind != 7 { self.set_reg(RAX, bits, r, false); }
                    }
                }
            }
            // INC / DEC reg (tylko w trybie 32-bit; w 64-bit to był prefiks REX)
            0x40..=0x4f => {
                let reg = (op & 7) as usize;
                let a = self.get_reg(reg, bits, false);
                let cf = self.cf;
                let r = if op < 0x48 { self.alu_add(a, 1, false, bits) } else { self.alu_sub(a, 1, false, bits) };
                self.cf = cf;
                self.set_reg(reg, bits, r, false);
            }
            // PUSH / POP reg
            0x50..=0x57 => {
                let reg = (op & 7) as usize + p.rex_b();
                let pb = if p.op_size && !self.is_64 { 16 } else if p.op_size && self.is_64 { 16 } else { sbits };
                let v = self.get_reg(reg, pb, false);
                self.push_val(mem, pb, v);
            }
            0x58..=0x5f => {
                let reg = (op & 7) as usize + p.rex_b();
                let pb = if p.op_size { 16 } else { sbits };
                let v = self.pop_val(mem, pb);
                self.set_reg(reg, pb, v, false);
            }
            // PUSHAD / POPAD (32-bit)
            0x60 if !self.is_64 => {
                let sp = self.r[RSP];
                for i in [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI] {
                    let v = if i == RSP { sp } else { self.r[i] };
                    self.push_val(mem, 32, v);
                }
            }
            0x61 if !self.is_64 => {
                for i in [RDI, RSI, RBP, RSP, RBX, RDX, RCX, RAX] {
                    let v = self.pop_val(mem, 32);
                    if i != RSP { self.r[i] = v; }
                }
            }
            // DAA / DAS / AAA / AAS (32-bit)
            0x27 if !self.is_64 => {
                let old_al = (self.r[RAX] & 0xff) as u8;
                let old_cf = self.cf;
                let mut al = old_al;
                self.cf = false;
                if (al & 0x0f) > 9 || self.af {
                    let sum = al as u16 + 6;
                    al = sum as u8;
                    self.cf = old_cf || sum > 0xff;
                    self.af = true;
                } else { self.af = false; }
                if old_al > 0x99 || old_cf {
                    al = al.wrapping_add(0x60);
                    self.cf = true;
                }
                self.set_reg(RAX, 8, al as u64, false);
                self.set_szp(al as u64, 8);
            }
            0x2f if !self.is_64 => {
                let old_al = (self.r[RAX] & 0xff) as u8;
                let old_cf = self.cf;
                let mut al = old_al;
                self.cf = false;
                if (al & 0x0f) > 9 || self.af {
                    let sub = (al as i16) - 6;
                    al = sub as u8;
                    self.cf = old_cf || sub < 0;
                    self.af = true;
                } else { self.af = false; }
                if old_al > 0x99 || old_cf {
                    al = al.wrapping_sub(0x60);
                    self.cf = true;
                }
                self.set_reg(RAX, 8, al as u64, false);
                self.set_szp(al as u64, 8);
            }
            0x37 | 0x3f if !self.is_64 => {
                let mut al = (self.r[RAX] & 0xff) as u8;
                let mut ah = ((self.r[RAX] >> 8) & 0xff) as u8;
                if (al & 0x0f) > 9 || self.af {
                    if op == 0x37 { al = al.wrapping_add(6); ah = ah.wrapping_add(1); }
                    else { al = al.wrapping_sub(6); ah = ah.wrapping_sub(1); }
                    self.af = true; self.cf = true;
                } else {
                    self.af = false; self.cf = false;
                }
                al &= 0x0f;
                self.r[RAX] = (self.r[RAX] & !0xffff) | ((ah as u64) << 8) | (al as u64);
            }
            // MOVSXD (64-bit) / ARPL (32-bit)
            0x63 if self.is_64 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, 32, p.has_rex) as i32 as i64 as u64;
                self.set_reg(reg, bits, v, p.has_rex);
            }
            0x63 => {
                let _ = self.decode_rm(mem, p, 0);
                self.zf = false;
            }
            // PUSH imm
            0x68 => {
                let pb = if p.op_size { 16 } else { sbits };
                let v = self.fetch_imm_sext(mem, pb, if p.op_size { 16 } else { 32 });
                self.push_val(mem, pb, v);
            }
            0x6a => {
                let pb = if p.op_size { 16 } else { sbits };
                let v = self.fetch_u8(mem) as i8 as i64 as u64;
                self.push_val(mem, pb, v);
            }
            // IMUL r, r/m, imm
            0x69 | 0x6b => {
                let isz = if op == 0x6b { 1 } else if bits == 16 { 2 } else { 4 };
                let (reg, rm) = self.decode_rm(mem, p, isz);
                let a = sext(self.read_rm(mem, rm, bits, p.has_rex), bits) as i64 as i128;
                let b = sext(self.fetch_imm_sext(mem, bits, if op == 0x6b { 8 } else { imm_bits }), bits) as i64 as i128;
                let prod = a.wrapping_mul(b);
                let res = (prod as u64) & width_mask(bits);
                let ovf = prod != (sext(res, bits) as i64 as i128);
                self.cf = ovf;
                self.of = ovf;
                self.set_reg(reg, bits, res, p.has_rex);
            }
            // Jcc rel8
            0x70..=0x7f => {
                let off = self.fetch_u8(mem) as i8 as i64 as u64;
                if self.cond(op & 0xf) {
                    self.rip = self.wrap_ip(self.rip.wrapping_add(off));
                }
            }
            // Grp 1: ALU r/m, imm
            0x80 | 0x82 => {
                let (ext, rm) = self.decode_rm(mem, p, 1);
                let a = self.read_rm(mem, rm, 8, p.has_rex);
                let imm = self.fetch_u8(mem) as u64;
                let r = self.alu(ext, a, imm, 8);
                if (ext & 7) != 7 { self.write_rm(mem, rm, 8, r, p.has_rex); }
            }
            0x81 => {
                let isz = if imm_bits == 16 { 2 } else { 4 };
                let (ext, rm) = self.decode_rm(mem, p, isz);
                let a = self.read_rm(mem, rm, bits, p.has_rex);
                let imm = self.fetch_imm_sext(mem, bits, imm_bits);
                let r = self.alu(ext, a, imm, bits);
                if (ext & 7) != 7 { self.write_rm(mem, rm, bits, r, p.has_rex); }
            }
            0x83 => {
                let (ext, rm) = self.decode_rm(mem, p, 1);
                let a = self.read_rm(mem, rm, bits, p.has_rex);
                let imm = self.fetch_imm_sext(mem, bits, 8);
                let r = self.alu(ext, a, imm, bits);
                if (ext & 7) != 7 { self.write_rm(mem, rm, bits, r, p.has_rex); }
            }
            // TEST r/m, r
            0x84 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, 8, p.has_rex);
                let b = self.get_reg(reg, 8, p.has_rex);
                self.alu_logic(a & b, 8);
            }
            0x85 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, bits, p.has_rex);
                let b = self.get_reg(reg, bits, p.has_rex);
                self.alu_logic(a & b, bits);
            }
            // XCHG r/m, r
            0x86 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, 8, p.has_rex);
                let b = self.get_reg(reg, 8, p.has_rex);
                self.write_rm(mem, rm, 8, b, p.has_rex);
                self.set_reg(reg, 8, a, p.has_rex);
            }
            0x87 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, bits, p.has_rex);
                let b = self.get_reg(reg, bits, p.has_rex);
                self.write_rm(mem, rm, bits, b, p.has_rex);
                self.set_reg(reg, bits, a, p.has_rex);
            }
            // MOV
            0x88 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.get_reg(reg, 8, p.has_rex);
                self.write_rm(mem, rm, 8, v, p.has_rex);
            }
            0x89 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.get_reg(reg, bits, p.has_rex);
                self.write_rm(mem, rm, bits, v, p.has_rex);
            }
            0x8a => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, 8, p.has_rex);
                self.set_reg(reg, 8, v, p.has_rex);
            }
            0x8b => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, bits, p.has_rex);
                self.set_reg(reg, bits, v, p.has_rex);
            }
            // MOV r/m16, Sreg / MOV Sreg, r/m16
            0x8c => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let sel = match reg & 7 { 1 => 0x23, 4 => 0x3b, 5 => 0x53, _ => 0x2b };
                let wb = if rm.is_reg { bits } else { 16 };
                self.write_rm(mem, rm, wb, sel, p.has_rex);
            }
            0x8e => {
                let (_, rm) = self.decode_rm(mem, p, 0);
                let _ = self.read_rm(mem, rm, 16, p.has_rex);
            }
            // LEA
            0x8d => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                if rm.is_reg {
                    return Err(format!("błędny LEA pod {start_ip:#x}"));
                }
                let a = rm.addr.wrapping_sub(self.seg_base(p.seg));
                self.set_reg(reg, bits, a, p.has_rex);
            }
            // POP r/m
            0x8f => {
                let (_, rm) = self.decode_rm(mem, p, 0);
                let pb = if p.op_size { 16 } else { sbits };
                let v = self.pop_val(mem, pb);
                self.write_rm(mem, rm, pb, v, p.has_rex);
            }
            // NOP / PAUSE / XCHG rax, r
            0x90..=0x97 => {
                let reg = (op & 7) as usize + p.rex_b();
                if op == 0x90 && reg == 0 {
                    // NOP (również PAUSE F3 90)
                } else {
                    let a = self.get_reg(RAX, bits, false);
                    let b = self.get_reg(reg, bits, false);
                    self.set_reg(RAX, bits, b, false);
                    self.set_reg(reg, bits, a, false);
                }
            }
            // CBW / CWDE / CDQE
            0x98 => {
                let v = match bits {
                    16 => self.get_reg(RAX, 8, false) as i8 as i16 as u16 as u64,
                    32 => self.get_reg(RAX, 16, false) as i16 as i32 as u32 as u64,
                    _ => self.get_reg(RAX, 32, false) as i32 as i64 as u64,
                };
                self.set_reg(RAX, bits, v, false);
            }
            // CWD / CDQ / CQO
            0x99 => {
                let s = sext(self.get_reg(RAX, bits, false), bits) as i64;
                let fill = if s < 0 { u64::MAX } else { 0 };
                self.set_reg(RDX, bits, fill, false);
            }
            // WAIT / FWAIT
            0x9b => {}
            // PUSHF / POPF
            0x9c => { let f = self.flags(); self.push_val(mem, sbits, f); }
            0x9d => { let f = self.pop_val(mem, sbits); self.set_flags(f); }
            0x9e => { let ah = (self.r[RAX] >> 8) as u8; self.cf = ah & 1 != 0; self.pf = ah & 4 != 0; self.af = ah & 16 != 0; self.zf = ah & 64 != 0; self.sf = ah & 128 != 0; }
            0x9f => {
                let mut ah = 2u64;
                if self.cf { ah |= 1; } if self.pf { ah |= 4; } if self.af { ah |= 16; } if self.zf { ah |= 64; } if self.sf { ah |= 128; }
                self.r[RAX] = (self.r[RAX] & !0xff00) | (ah << 8);
            }
            // MOV moffs
            0xa0..=0xa3 => {
                let ab = self.addr_bits(p);
                let addr = match ab {
                    16 => self.fetch_u16(mem) as u64,
                    32 => self.fetch_u32(mem) as u64,
                    _ => self.fetch_u64(mem),
                }.wrapping_add(self.seg_base(p.seg));
                match op {
                    0xa0 => { let v = mem.u8(addr) as u64; self.set_reg(RAX, 8, v, false); }
                    0xa1 => { let v = mem.read(addr, (bits / 8) as usize) as u64; self.set_reg(RAX, bits, v, false); }
                    0xa2 => { let v = self.get_reg(RAX, 8, false); mem.w8(addr, v as u8); }
                    _ => { let v = self.get_reg(RAX, bits, false); mem.write(addr, (bits / 8) as usize, v as u128); }
                }
            }
            // Łańcuchy: MOVS / CMPS / STOS / LODS / SCAS
            0xa4..=0xa7 | 0xaa..=0xaf => {
                let sz = if op & 1 == 0 { 1u64 } else { (bits / 8) as u64 };
                let step = if self.df { sz.wrapping_neg() } else { sz };
                let ab = self.addr_bits(p);
                let amask = width_mask(ab);
                let cnt = if p.rep != 0 { self.r[RCX] & amask } else { 1 };
                let mut left = cnt;
                while left > 0 {
                    let si = self.r[RSI] & amask;
                    let di = self.r[RDI] & amask;
                    match op {
                        0xa4 | 0xa5 => {
                            let v = mem.read(si, sz as usize);
                            mem.write(di, sz as usize, v);
                            self.r[RSI] = (self.r[RSI].wrapping_add(step)) & amask;
                            self.r[RDI] = (self.r[RDI].wrapping_add(step)) & amask;
                        }
                        0xa6 | 0xa7 => {
                            let a = mem.read(si, sz as usize) as u64;
                            let b = mem.read(di, sz as usize) as u64;
                            self.alu_sub(a, b, false, (sz * 8) as u32);
                            self.r[RSI] = (self.r[RSI].wrapping_add(step)) & amask;
                            self.r[RDI] = (self.r[RDI].wrapping_add(step)) & amask;
                        }
                        0xaa | 0xab => {
                            let v = self.get_reg(RAX, (sz * 8) as u32, false);
                            mem.write(di, sz as usize, v as u128);
                            self.r[RDI] = (self.r[RDI].wrapping_add(step)) & amask;
                        }
                        0xac | 0xad => {
                            let v = mem.read(si, sz as usize) as u64;
                            self.set_reg(RAX, (sz * 8) as u32, v, false);
                            self.r[RSI] = (self.r[RSI].wrapping_add(step)) & amask;
                        }
                        _ => { // SCAS
                            let a = self.get_reg(RAX, (sz * 8) as u32, false);
                            let b = mem.read(di, sz as usize) as u64;
                            self.alu_sub(a, b, false, (sz * 8) as u32);
                            self.r[RDI] = (self.r[RDI].wrapping_add(step)) & amask;
                        }
                    }
                    left -= 1;
                    if p.rep != 0 {
                        self.r[RCX] = (self.r[RCX] & !amask) | (left & amask);
                        if matches!(op, 0xa6 | 0xa7 | 0xae | 0xaf) {
                            if p.rep == 0xf3 && !self.zf { break; }
                            if p.rep == 0xf2 && self.zf { break; }
                        }
                    }
                }
            }
            // TEST AL/AX, imm
            0xa8 => { let imm = self.fetch_u8(mem) as u64; let a = self.get_reg(RAX, 8, false); self.alu_logic(a & imm, 8); }
            0xa9 => { let imm = self.fetch_imm_sext(mem, bits, imm_bits); let a = self.get_reg(RAX, bits, false); self.alu_logic(a & imm, bits); }
            // MOV reg, imm
            0xb0..=0xb7 => {
                let reg = (op & 7) as usize + p.rex_b();
                let imm = self.fetch_u8(mem) as u64;
                self.set_reg(reg, 8, imm, p.has_rex);
            }
            0xb8..=0xbf => {
                let reg = (op & 7) as usize + p.rex_b();
                let imm = match bits {
                    16 => self.fetch_u16(mem) as u64,
                    32 => self.fetch_u32(mem) as u64,
                    _ => self.fetch_u64(mem),
                };
                self.set_reg(reg, bits, imm, false);
            }
            // Shifts imm8
            0xc0 => {
                let (ext, rm) = self.decode_rm(mem, p, 1);
                let imm = self.fetch_u8(mem);
                let a = self.read_rm(mem, rm, 8, p.has_rex);
                let r = self.shift(ext, a, imm, 8);
                self.write_rm(mem, rm, 8, r, p.has_rex);
            }
            0xc1 => {
                let (ext, rm) = self.decode_rm(mem, p, 1);
                let imm = self.fetch_u8(mem);
                let a = self.read_rm(mem, rm, bits, p.has_rex);
                let r = self.shift(ext, a, imm, bits);
                self.write_rm(mem, rm, bits, r, p.has_rex);
            }
            // RET
            0xc2 => {
                let n = self.fetch_u16(mem) as u64;
                { let ret = self.pop_val(mem, sbits); self.rip = self.wrap_ip(ret); }
                self.r[RSP] = self.r[RSP].wrapping_add(n);
                if !self.is_64 { self.r[RSP] &= 0xffff_ffff; }
            }
            0xc3 => {
                { let ret = self.pop_val(mem, sbits); self.rip = self.wrap_ip(ret); }
            }
            // MOV r/m, imm
            0xc6 => {
                let (_, rm) = self.decode_rm(mem, p, 1);
                let imm = self.fetch_u8(mem) as u64;
                self.write_rm(mem, rm, 8, imm, p.has_rex);
            }
            0xc7 => {
                let isz = if imm_bits == 16 { 2 } else { 4 };
                let (_, rm) = self.decode_rm(mem, p, isz);
                let imm = self.fetch_imm_sext(mem, bits, imm_bits);
                self.write_rm(mem, rm, bits, imm, p.has_rex);
            }
            // ENTER / LEAVE
            0xc8 => {
                let alloc = self.fetch_u16(mem) as u64;
                let _lvl = self.fetch_u8(mem);
                let bp = self.r[RBP];
                self.push_val(mem, sbits, bp);
                self.r[RBP] = self.r[RSP];
                self.r[RSP] = self.r[RSP].wrapping_sub(alloc);
                if !self.is_64 { self.r[RSP] &= 0xffff_ffff; }
            }
            0xc9 => {
                self.r[RSP] = self.r[RBP];
                let bp = self.pop_val(mem, sbits);
                self.r[RBP] = bp;
            }
            // INT 3 / INT n
            0xcc => return Err(format!("breakpoint INT3 pod {start_ip:#x}")),
            0xcd => {
                let n = self.fetch_u8(mem);
                return Err(format!("przerwanie INT {n:#x} pod {start_ip:#x}"));
            }
            // Shifts by 1 / CL
            0xd0 => {
                let (ext, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, 8, p.has_rex);
                let r = self.shift(ext, a, 1, 8);
                self.write_rm(mem, rm, 8, r, p.has_rex);
            }
            0xd1 => {
                let (ext, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, bits, p.has_rex);
                let r = self.shift(ext, a, 1, bits);
                self.write_rm(mem, rm, bits, r, p.has_rex);
            }
            0xd2 => {
                let (ext, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, 8, p.has_rex);
                let r = self.shift(ext, a, self.r[RCX] as u8, 8);
                self.write_rm(mem, rm, 8, r, p.has_rex);
            }
            0xd3 => {
                let (ext, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, bits, p.has_rex);
                let r = self.shift(ext, a, self.r[RCX] as u8, bits);
                self.write_rm(mem, rm, bits, r, p.has_rex);
            }
            // AAM / AAD / SALC / XLAT
            0xd4 => {
                let base = self.fetch_u8(mem) as u16;
                if base != 0 {
                    let al = (self.r[RAX] & 0xff) as u16;
                    let q = (al / base) as u8;
                    let r = (al % base) as u8;
                    self.r[RAX] = (self.r[RAX] & !0xffff) | ((q as u64) << 8) | (r as u64);
                    self.set_szp(r as u64, 8);
                }
            }
            0xd5 => {
                let base = self.fetch_u8(mem) as u16;
                let al = (self.r[RAX] & 0xff) as u16;
                let ah = ((self.r[RAX] >> 8) & 0xff) as u16;
                let r = ((al.wrapping_add(ah.wrapping_mul(base))) & 0xff) as u64;
                self.r[RAX] = (self.r[RAX] & !0xffff) | r;
                self.set_szp(r, 8);
            }
            0xd6 => {
                let v = if self.cf { 0xff } else { 0 };
                self.set_reg(RAX, 8, v, false);
            }
            0xd7 => {
                let ab = self.addr_bits(p);
                let bx = self.r[RBX] & width_mask(ab);
                let al = self.r[RAX] & 0xff;
                let addr = bx.wrapping_add(al).wrapping_add(self.seg_base(p.seg));
                let v = mem.u8(addr) as u64;
                self.set_reg(RAX, 8, v, false);
            }
            // x87 FPU
            0xd8..=0xdf => self.step_x87(mem, p, op)?,
            // LOOP / JRCXZ / JECXZ
            0xe0..=0xe3 => {
                let off = self.fetch_u8(mem) as i8 as i64 as u64;
                let ab = self.addr_bits(p);
                let amask = width_mask(ab);
                if op == 0xe3 {
                    if (self.r[RCX] & amask) == 0 { self.rip = self.wrap_ip(self.rip.wrapping_add(off)); }
                } else {
                    let c = (self.r[RCX].wrapping_sub(1)) & amask;
                    self.r[RCX] = (self.r[RCX] & !amask) | c;
                    let take = match op {
                        0xe0 => c != 0 && !self.zf,
                        0xe1 => c != 0 && self.zf,
                        _ => c != 0,
                    };
                    if take { self.rip = self.wrap_ip(self.rip.wrapping_add(off)); }
                }
            }
            // CALL rel32 / JMP rel32 / JMP rel8
            0xe8 => {
                let off = self.fetch_u32(mem) as i32 as i64 as u64;
                let ret = self.rip;
                self.push_val(mem, sbits, ret);
                self.rip = self.wrap_ip(self.rip.wrapping_add(off));
            }
            0xe9 => {
                let off = self.fetch_u32(mem) as i32 as i64 as u64;
                self.rip = self.wrap_ip(self.rip.wrapping_add(off));
            }
            0xeb => {
                let off = self.fetch_u8(mem) as i8 as i64 as u64;
                self.rip = self.wrap_ip(self.rip.wrapping_add(off));
            }
            // Flagi
            0xf5 => self.cf = !self.cf,
            0xf8 => self.cf = false,
            0xf9 => self.cf = true,
            0xfc => self.df = false,
            0xfd => self.df = true,
            // Grp 3: TEST/NOT/NEG/MUL/IMUL/DIV/IDIV
            0xf6 | 0xf7 => {
                let wb = if op == 0xf6 { 8 } else { bits };
                let isz = if op == 0xf6 { 1 } else if imm_bits == 16 { 2 } else { 4 };
                // Podgląd modrm.reg żeby znać imm_after dla RIP-relative TEST.
                let next_modrm = mem.u8(self.rip);
                let ext_peek = ((next_modrm >> 3) & 7) as usize;
                let imm_after = if ext_peek <= 1 { isz } else { 0 };
                let (ext, rm) = self.decode_rm(mem, p, imm_after);
                let a = self.read_rm(mem, rm, wb, p.has_rex);
                match ext & 7 {
                    0 | 1 => {
                        let imm = if wb == 8 { self.fetch_u8(mem) as u64 } else { self.fetch_imm_sext(mem, wb, imm_bits) };
                        self.alu_logic(a & imm, wb);
                    }
                    2 => self.write_rm(mem, rm, wb, (!a) & width_mask(wb), p.has_rex),
                    3 => {
                        let r = self.alu_sub(0, a, false, wb);
                        self.cf = a != 0;
                        self.write_rm(mem, rm, wb, r, p.has_rex);
                    }
                    4 => { // MUL
                        let ax = self.get_reg(RAX, wb, false) as u128;
                        let prod = ax * (a as u128);
                        if wb == 8 {
                            self.set_reg(RAX, 16, prod as u64, false);
                            let ov = (prod >> 8) != 0;
                            self.cf = ov; self.of = ov;
                        } else {
                            let lo = (prod as u64) & width_mask(wb);
                            let hi = ((prod >> wb) as u64) & width_mask(wb);
                            self.set_reg(RAX, wb, lo, false);
                            self.set_reg(RDX, wb, hi, false);
                            let ov = hi != 0;
                            self.cf = ov; self.of = ov;
                        }
                    }
                    5 => { // IMUL 1-op
                        let ax = sext(self.get_reg(RAX, wb, false), wb) as i64 as i128;
                        let b = sext(a, wb) as i64 as i128;
                        let prod = ax.wrapping_mul(b);
                        if wb == 8 {
                            let lo = prod as u16 as u64;
                            self.set_reg(RAX, 16, lo, false);
                            let ov = prod != (lo as i8 as i128);
                            self.cf = ov; self.of = ov;
                        } else {
                            let lo = (prod as u64) & width_mask(wb);
                            let hi = ((prod >> wb) as u64) & width_mask(wb);
                            self.set_reg(RAX, wb, lo, false);
                            self.set_reg(RDX, wb, hi, false);
                            let ov = prod != (sext(lo, wb) as i64 as i128);
                            self.cf = ov; self.of = ov;
                        }
                    }
                    6 => { // DIV
                        if a == 0 { return Err(format!("dzielenie przez zero pod {start_ip:#x}")); }
                        if wb == 8 {
                            let num = self.get_reg(RAX, 16, false);
                            let q = num / a;
                            let rem = num % a;
                            self.set_reg(RAX, 8, q, false);
                            self.r[RAX] = (self.r[RAX] & !0xff00) | ((rem & 0xff) << 8);
                        } else {
                            let num = (self.get_reg(RDX, wb, false) as u128) << wb | (self.get_reg(RAX, wb, false) as u128);
                            let q = (num / a as u128) as u64;
                            let rem = (num % a as u128) as u64;
                            self.set_reg(RAX, wb, q, false);
                            self.set_reg(RDX, wb, rem, false);
                        }
                    }
                    _ => { // IDIV
                        let b = sext(a, wb) as i64 as i128;
                        if b == 0 { return Err(format!("dzielenie przez zero pod {start_ip:#x}")); }
                        if wb == 8 {
                            let num = self.get_reg(RAX, 16, false) as i16 as i128;
                            let q = (num / b) as u8 as u64;
                            let rem = (num % b) as u8 as u64;
                            self.set_reg(RAX, 8, q, false);
                            self.r[RAX] = (self.r[RAX] & !0xff00) | ((rem & 0xff) << 8);
                        } else {
                            let num = (((self.get_reg(RDX, wb, false) as u128) << wb) | (self.get_reg(RAX, wb, false) as u128)) as i128;
                            let num = if wb < 64 { (num << (128 - 2 * wb)) >> (128 - 2 * wb) } else { num };
                            let q = (num / b) as u64;
                            let rem = (num % b) as u64;
                            self.set_reg(RAX, wb, q, false);
                            self.set_reg(RDX, wb, rem, false);
                        }
                    }
                }
            }
            // Grp 4: INC/DEC r/m8
            0xfe => {
                let (ext, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, 8, p.has_rex);
                let cf = self.cf;
                match ext & 7 {
                    0 => { let r = self.alu_add(a, 1, false, 8); self.cf = cf; self.write_rm(mem, rm, 8, r, p.has_rex); }
                    1 => { let r = self.alu_sub(a, 1, false, 8); self.cf = cf; self.write_rm(mem, rm, 8, r, p.has_rex); }
                    _ => return Err(format!("nieobsługiwany opkod FE/{ext} pod {start_ip:#x}")),
                }
            }
            // Grp 5: INC/DEC/CALL/JMP/PUSH r/m
            0xff => {
                let (ext, rm) = self.decode_rm(mem, p, 0);
                let pb = if p.op_size { 16 } else { sbits };
                match ext & 7 {
                    0 => { let a = self.read_rm(mem, rm, bits, p.has_rex); let cf = self.cf; let r = self.alu_add(a, 1, false, bits); self.cf = cf; self.write_rm(mem, rm, bits, r, p.has_rex); }
                    1 => { let a = self.read_rm(mem, rm, bits, p.has_rex); let cf = self.cf; let r = self.alu_sub(a, 1, false, bits); self.cf = cf; self.write_rm(mem, rm, bits, r, p.has_rex); }
                    2 => {
                        let target = self.read_rm(mem, rm, sbits, p.has_rex);
                        let ret = self.rip;
                        self.push_val(mem, sbits, ret);
                        self.rip = self.wrap_ip(target);
                    }
                    4 => {
                        let target = self.read_rm(mem, rm, sbits, p.has_rex);
                        self.rip = self.wrap_ip(target);
                    }
                    6 => {
                        let v = self.read_rm(mem, rm, pb, p.has_rex);
                        self.push_val(mem, pb, v);
                    }
                    _ => return Err(format!("nieobsługiwany opkod FF/{ext} pod {start_ip:#x}")),
                }
            }
            // Dwubajtowe opkody 0x0F ...
            0x0f => self.step_0f(mem, p, start_ip)?,
            _ => return Err(format!("nieobsługiwany opkod x86 {op:#04x} pod {start_ip:#x}")),
        }
        Ok(())
    }

    fn step_0f(&mut self, mem: &mut Mem, p: Prefixes, start_ip: u64) -> Result<(), String> {
        let op2 = self.fetch_u8(mem);
        let bits = self.op_bits(p);
        match op2 {
            // NOP wielobajtowy / prefetch
            0x0d | 0x18..=0x1f => { let _ = self.decode_rm(mem, p, 0); }
            // UD2
            0x0b => return Err(format!("nielegalna instrukcja UD2 pod {start_ip:#x}")),
            // MOVUPS / MOVAPS / MOVDQU / MOVDQA
            0x10 | 0x28 | 0x6f => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_xmm_rm(mem, rm);
                if p.rep == 0xf3 && op2 == 0x10 {
                    // MOVSS
                    let lo = if rm.is_reg { v as u32 } else { mem.u32(rm.addr) };
                    self.xmm[reg & 15] = if rm.is_reg { (self.xmm[reg & 15] & !0xffff_ffff) | lo as u128 } else { lo as u128 };
                } else if p.rep == 0xf2 && op2 == 0x10 {
                    // MOVSD
                    let lo = if rm.is_reg { v as u64 } else { mem.u64(rm.addr) };
                    self.xmm[reg & 15] = if rm.is_reg { (self.xmm[reg & 15] & !0xffff_ffff_ffff_ffff) | lo as u128 } else { lo as u128 };
                } else {
                    self.xmm[reg & 15] = v;
                }
            }
            0x11 | 0x29 | 0x7f => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.xmm[reg & 15];
                if p.rep == 0xf3 && op2 == 0x11 {
                    if rm.is_reg { self.xmm[rm.reg & 15] = (self.xmm[rm.reg & 15] & !0xffff_ffff) | (v as u32 as u128); }
                    else { mem.w32(rm.addr, v as u32); }
                } else if p.rep == 0xf2 && op2 == 0x11 {
                    if rm.is_reg { self.xmm[rm.reg & 15] = (self.xmm[rm.reg & 15] & !0xffff_ffff_ffff_ffff) | (v as u64 as u128); }
                    else { mem.w64(rm.addr, v as u64); }
                } else {
                    self.write_xmm_rm(mem, rm, v);
                }
            }
            // MOVLPD / MOVLPS
            0x12 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let lo = if rm.is_reg { self.xmm[rm.reg & 15] as u64 } else { mem.u64(rm.addr) };
                self.xmm[reg & 15] = (self.xmm[reg & 15] & !0xffff_ffff_ffff_ffff) | lo as u128;
            }
            0x13 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                if !rm.is_reg { mem.w64(rm.addr, self.xmm[reg & 15] as u64); }
            }
            // MOVHPD / MOVHPS
            0x16 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let hi = if rm.is_reg { (self.xmm[rm.reg & 15] >> 64) as u64 } else { mem.u64(rm.addr) };
                self.xmm[reg & 15] = (self.xmm[reg & 15] & 0xffff_ffff_ffff_ffff) | ((hi as u128) << 64);
            }
            0x17 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                if !rm.is_reg { mem.w64(rm.addr, (self.xmm[reg & 15] >> 64) as u64); }
            }
            // CVTSI2SS / CVTSI2SD
            0x2a => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let iv = sext(self.read_rm(mem, rm, bits, p.has_rex), bits) as i64;
                if p.rep == 0xf2 {
                    let b = (iv as f64).to_bits() as u128;
                    self.xmm[reg & 15] = (self.xmm[reg & 15] & !0xffff_ffff_ffff_ffff) | b;
                } else {
                    let b = (iv as f32).to_bits() as u128;
                    self.xmm[reg & 15] = (self.xmm[reg & 15] & !0xffff_ffff) | b;
                }
            }
            // CVTTSS2SI / CVTTSD2SI
            0x2c | 0x2d => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let iv = if p.rep == 0xf2 {
                    let f = f64::from_bits(if rm.is_reg { self.xmm[rm.reg & 15] as u64 } else { mem.u64(rm.addr) });
                    (if op2 == 0x2c { f.trunc() } else { f.round() }) as i64 as u64
                } else {
                    let f = f32::from_bits(if rm.is_reg { self.xmm[rm.reg & 15] as u32 } else { mem.u32(rm.addr) });
                    (if op2 == 0x2c { f.trunc() } else { f.round() }) as i64 as u64
                };
                self.set_reg(reg, bits, iv, p.has_rex);
            }
            // UCOMISS / COMISS / UCOMISD / COMISD
            0x2e | 0x2f => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let ord = if p.op_size {
                    let a = f64::from_bits(self.xmm[reg & 15] as u64);
                    let b = f64::from_bits(if rm.is_reg { self.xmm[rm.reg & 15] as u64 } else { mem.u64(rm.addr) });
                    a.partial_cmp(&b)
                } else {
                    let a = f32::from_bits(self.xmm[reg & 15] as u32);
                    let b = f32::from_bits(if rm.is_reg { self.xmm[rm.reg & 15] as u32 } else { mem.u32(rm.addr) });
                    a.partial_cmp(&b)
                };
                self.of = false; self.sf = false; self.af = false;
                match ord {
                    Some(std::cmp::Ordering::Greater) => { self.zf = false; self.pf = false; self.cf = false; }
                    Some(std::cmp::Ordering::Less) => { self.zf = false; self.pf = false; self.cf = true; }
                    Some(std::cmp::Ordering::Equal) => { self.zf = true; self.pf = false; self.cf = false; }
                    None => { self.zf = true; self.pf = true; self.cf = true; }
                }
            }
            // RDTSC
            0x31 => {
                let ts = self.count.wrapping_mul(100);
                self.r[RAX] = ts & 0xffff_ffff;
                self.r[RDX] = ts >> 32;
            }
            // CMOVcc
            0x40..=0x4f => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                if self.cond(op2 & 0xf) {
                    let v = self.read_rm(mem, rm, bits, p.has_rex);
                    self.set_reg(reg, bits, v, p.has_rex);
                }
            }
            // XORPS / XORPD / ANDPS / ORPS
            0x54 | 0x55 | 0x56 | 0x57 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.xmm[reg & 15];
                let b = self.read_xmm_rm(mem, rm);
                self.xmm[reg & 15] = match op2 {
                    0x54 => a & b,
                    0x55 => (!a) & b,
                    0x56 => a | b,
                    _ => a ^ b,
                };
            }
            // ADD/MUL/SUB/DIV/SQRT/MIN/MAX scalar (SS/SD) and packed (PS/PD)
            0x51 | 0x58 | 0x59 | 0x5c | 0x5d | 0x5e | 0x5f => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let idx = reg & 15;
                let src = self.read_xmm_rm(mem, rm);
                let op_f64 = |a: f64, b: f64| match op2 {
                    0x51 => b.sqrt(), 0x58 => a + b, 0x59 => a * b,
                    0x5c => a - b, 0x5d => a.min(b), 0x5e => a / b, _ => a.max(b),
                };
                let op_f32 = |a: f32, b: f32| match op2 {
                    0x51 => b.sqrt(), 0x58 => a + b, 0x59 => a * b,
                    0x5c => a - b, 0x5d => a.min(b), 0x5e => a / b, _ => a.max(b),
                };
                if p.rep == 0xf2 {
                    let a = f64::from_bits(self.xmm[idx] as u64);
                    let b = f64::from_bits(if rm.is_reg { src as u64 } else { mem.u64(rm.addr) });
                    self.xmm[idx] = (self.xmm[idx] & !0xffff_ffff_ffff_ffff) | (op_f64(a, b).to_bits() as u128);
                } else if p.rep == 0xf3 {
                    let a = f32::from_bits(self.xmm[idx] as u32);
                    let b = f32::from_bits(if rm.is_reg { src as u32 } else { mem.u32(rm.addr) });
                    self.xmm[idx] = (self.xmm[idx] & !0xffff_ffff) | (op_f32(a, b).to_bits() as u128);
                } else if p.op_size {
                    let mut out = 0u128;
                    for lane in 0..2 {
                        let sh = lane * 64;
                        let a = f64::from_bits((self.xmm[idx] >> sh) as u64);
                        let b = f64::from_bits((src >> sh) as u64);
                        out |= (op_f64(a, b).to_bits() as u128) << sh;
                    }
                    self.xmm[idx] = out;
                } else {
                    let mut out = 0u128;
                    for lane in 0..4 {
                        let sh = lane * 32;
                        let a = f32::from_bits((self.xmm[idx] >> sh) as u32);
                        let b = f32::from_bits((src >> sh) as u32);
                        out |= (op_f32(a, b).to_bits() as u128) << sh;
                    }
                    self.xmm[idx] = out;
                }
            }
            // CVTDQ2PS / CVTPS2DQ / CVTTPS2DQ (0F 5B)
            0x5b => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let src = self.read_xmm_rm(mem, rm);
                let mut out = 0u128;
                for lane in 0..4 {
                    let sh = lane * 32;
                    let v = (src >> sh) as u32;
                    let res = if p.op_size {
                        (f32::from_bits(v).round() as i32) as u32
                    } else if p.rep == 0xf3 {
                        (f32::from_bits(v).trunc() as i32) as u32
                    } else {
                        ((v as i32) as f32).to_bits()
                    };
                    out |= (res as u128) << sh;
                }
                self.xmm[reg & 15] = out;
            }
            // SSE4/SSSE3 0F 38 xx i 0F 3A xx
            0x38 => {
                let op3 = self.fetch_u8(mem);
                match op3 {
                    0x00 => { // PSHUFB
                        let (reg, rm) = self.decode_rm(mem, p, 0);
                        let src = self.xmm[reg & 15].to_le_bytes();
                        let mask = self.read_xmm_rm(mem, rm).to_le_bytes();
                        let mut out = [0u8; 16];
                        for i in 0..16 {
                            out[i] = if mask[i] & 0x80 != 0 { 0 } else { src[(mask[i] & 0x0f) as usize] };
                        }
                        self.xmm[reg & 15] = u128::from_le_bytes(out);
                    }
                    0x17 => { // PTEST
                        let (reg, rm) = self.decode_rm(mem, p, 0);
                        let a = self.xmm[reg & 15];
                        let b = self.read_xmm_rm(mem, rm);
                        self.zf = (a & b) == 0;
                        self.cf = ((!a) & b) == 0;
                        self.of = false; self.sf = false; self.pf = false; self.af = false;
                    }
                    0x29 => { // PCMPEQQ
                        let (reg, rm) = self.decode_rm(mem, p, 0);
                        let a = self.xmm[reg & 15];
                        let b = self.read_xmm_rm(mem, rm);
                        let mut out = 0u128;
                        if (a as u64) == (b as u64) { out |= u64::MAX as u128; }
                        if ((a >> 64) as u64) == ((b >> 64) as u64) { out |= (u64::MAX as u128) << 64; }
                        self.xmm[reg & 15] = out;
                    }
                    0x40 => { // PMULLD
                        let (reg, rm) = self.decode_rm(mem, p, 0);
                        let a = self.xmm[reg & 15];
                        let b = self.read_xmm_rm(mem, rm);
                        let mut out = 0u128;
                        for lane in 0..4 {
                            let sh = lane * 32;
                            let x = (a >> sh) as u32 as i32;
                            let y = (b >> sh) as u32 as i32;
                            out |= ((x.wrapping_mul(y) as u32) as u128) << sh;
                        }
                        self.xmm[reg & 15] = out;
                    }
                    _ => return Err(format!("nieobsługiwany opkod x86 0F 38 {op3:#04x} pod {start_ip:#x}")),
                }
            }
            0x3a => {
                let op3 = self.fetch_u8(mem);
                let (reg, rm) = self.decode_rm(mem, p, 1);
                let imm = self.fetch_u8(mem);
                match op3 {
                    0x0a => { // ROUNDSS
                        let f = f32::from_bits(if rm.is_reg { self.xmm[rm.reg & 15] as u32 } else { mem.u32(rm.addr) });
                        let r = match imm & 3 { 1 => f.floor(), 2 => f.ceil(), 3 => f.trunc(), _ => f.round_ties_even() };
                        self.xmm[reg & 15] = (self.xmm[reg & 15] & !0xffff_ffff) | (r.to_bits() as u128);
                    }
                    0x0b => { // ROUNDSD
                        let f = f64::from_bits(if rm.is_reg { self.xmm[rm.reg & 15] as u64 } else { mem.u64(rm.addr) });
                        let r = match imm & 3 { 1 => f.floor(), 2 => f.ceil(), 3 => f.trunc(), _ => f.round_ties_even() };
                        self.xmm[reg & 15] = (self.xmm[reg & 15] & !0xffff_ffff_ffff_ffff) | (r.to_bits() as u128);
                    }
                    0x0f => { // PALIGNR
                        let dst = self.xmm[reg & 15].to_le_bytes();
                        let src = self.read_xmm_rm(mem, rm).to_le_bytes();
                        let mut cat = [0u8; 32];
                        cat[..16].copy_from_slice(&src);
                        cat[16..].copy_from_slice(&dst);
                        let mut out = [0u8; 16];
                        let sh = imm as usize;
                        for i in 0..16 {
                            out[i] = *cat.get(sh + i).unwrap_or(&0);
                        }
                        self.xmm[reg & 15] = u128::from_le_bytes(out);
                    }
                    0x14 => { // PEXTRB
                        let b = ((self.xmm[reg & 15] >> (8 * (imm & 15) as u32)) & 0xff) as u64;
                        self.write_rm(mem, rm, if rm.is_reg { bits } else { 8 }, b, p.has_rex);
                    }
                    0x16 => { // PEXTRD / PEXTRQ
                        if bits == 64 {
                            let v = (self.xmm[reg & 15] >> (64 * (imm & 1) as u32)) as u64;
                            self.write_rm(mem, rm, 64, v, p.has_rex);
                        } else {
                            let v = ((self.xmm[reg & 15] >> (32 * (imm & 3) as u32)) & 0xffff_ffff) as u64;
                            self.write_rm(mem, rm, 32, v, p.has_rex);
                        }
                    }
                    0x20 => { // PINSRB
                        let v = (if rm.is_reg { self.get_reg(rm.reg, 32, p.has_rex) } else { mem.u8(rm.addr) as u64 }) & 0xff;
                        let sh = 8 * (imm & 15) as u32;
                        self.xmm[reg & 15] = (self.xmm[reg & 15] & !(0xffu128 << sh)) | ((v as u128) << sh);
                    }
                    0x22 => { // PINSRD / PINSRQ
                        if bits == 64 {
                            let v = self.read_rm(mem, rm, 64, p.has_rex);
                            let sh = 64 * (imm & 1) as u32;
                            self.xmm[reg & 15] = (self.xmm[reg & 15] & !(0xffff_ffff_ffff_ffffu128 << sh)) | ((v as u128) << sh);
                        } else {
                            let v = self.read_rm(mem, rm, 32, p.has_rex);
                            let sh = 32 * (imm & 3) as u32;
                            self.xmm[reg & 15] = (self.xmm[reg & 15] & !(0xffff_ffffu128 << sh)) | ((v as u128) << sh);
                        }
                    }
                    _ => return Err(format!("nieobsługiwany opkod x86 0F 3A {op3:#04x} pod {start_ip:#x}")),
                }
            }
            // CVTSS2SD / CVTSD2SS
            0x5a => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                if p.rep == 0xf2 {
                    let f = f64::from_bits(if rm.is_reg { self.xmm[rm.reg & 15] as u64 } else { mem.u64(rm.addr) }) as f32;
                    self.xmm[reg & 15] = (self.xmm[reg & 15] & !0xffff_ffff) | (f.to_bits() as u128);
                } else {
                    let f = f32::from_bits(if rm.is_reg { self.xmm[rm.reg & 15] as u32 } else { mem.u32(rm.addr) }) as f64;
                    self.xmm[reg & 15] = (self.xmm[reg & 15] & !0xffff_ffff_ffff_ffff) | (f.to_bits() as u128);
                }
            }
            // MOVD / MOVQ
            0x6e => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = if bits == 64 { self.read_rm(mem, rm, 64, p.has_rex) } else { self.read_rm(mem, rm, 32, p.has_rex) };
                self.xmm[reg & 15] = v as u128;
            }
            0x7e => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                if p.rep == 0xf3 {
                    let v = self.read_xmm_rm(mem, rm) as u64;
                    self.xmm[reg & 15] = v as u128;
                } else {
                    let v = self.xmm[reg & 15] as u64;
                    let wb = if bits == 64 { 64 } else { 32 };
                    self.write_rm(mem, rm, wb, v, p.has_rex);
                }
            }
            // PUNPCKL* / PUNPCKH* / PACK* / PCMPGT*
            0x60..=0x69 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.xmm[reg & 15];
                let b = self.read_xmm_rm(mem, rm);
                let ab = a.to_le_bytes();
                let bb = b.to_le_bytes();
                let mut out = [0u8; 16];
                match op2 {
                    0x60 => for i in 0..8 { out[2*i] = ab[i]; out[2*i+1] = bb[i]; }, // PUNPCKLBW
                    0x61 => for i in 0..4 { out[4*i..4*i+2].copy_from_slice(&ab[2*i..2*i+2]); out[4*i+2..4*i+4].copy_from_slice(&bb[2*i..2*i+2]); }, // PUNPCKLWD
                    0x62 => for i in 0..2 { out[8*i..8*i+4].copy_from_slice(&ab[4*i..4*i+4]); out[8*i+4..8*i+8].copy_from_slice(&bb[4*i..4*i+4]); }, // PUNPCKLDQ
                    0x63 => { // PACKSSWB
                        for i in 0..8 {
                            let x = i16::from_le_bytes([ab[2*i], ab[2*i+1]]).clamp(-128, 127) as i8 as u8;
                            let y = i16::from_le_bytes([bb[2*i], bb[2*i+1]]).clamp(-128, 127) as i8 as u8;
                            out[i] = x; out[8 + i] = y;
                        }
                    }
                    0x64 => for i in 0..16 { if (ab[i] as i8) > (bb[i] as i8) { out[i] = 0xff; } }, // PCMPGTB
                    0x65 => for i in 0..8 {
                        let x = i16::from_le_bytes([ab[2*i], ab[2*i+1]]);
                        let y = i16::from_le_bytes([bb[2*i], bb[2*i+1]]);
                        if x > y { out[2*i] = 0xff; out[2*i+1] = 0xff; }
                    },
                    0x66 => for i in 0..4 {
                        let x = i32::from_le_bytes([ab[4*i], ab[4*i+1], ab[4*i+2], ab[4*i+3]]);
                        let y = i32::from_le_bytes([bb[4*i], bb[4*i+1], bb[4*i+2], bb[4*i+3]]);
                        if x > y { out[4*i..4*i+4].fill(0xff); }
                    },
                    0x67 => { // PACKUSWB
                        for i in 0..8 {
                            let x = i16::from_le_bytes([ab[2*i], ab[2*i+1]]).clamp(0, 255) as u8;
                            let y = i16::from_le_bytes([bb[2*i], bb[2*i+1]]).clamp(0, 255) as u8;
                            out[i] = x; out[8 + i] = y;
                        }
                    }
                    0x68 => for i in 0..8 { out[2*i] = ab[8 + i]; out[2*i+1] = bb[8 + i]; }, // PUNPCKHBW
                    _ => for i in 0..4 { out[4*i..4*i+2].copy_from_slice(&ab[8+2*i..8+2*i+2]); out[4*i+2..4*i+4].copy_from_slice(&bb[8+2*i..8+2*i+2]); }, // PUNPCKHWD
                }
                self.xmm[reg & 15] = u128::from_le_bytes(out);
            }
            0x6a => { // PUNPCKHDQ
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let ab = self.xmm[reg & 15].to_le_bytes();
                let bb = self.read_xmm_rm(mem, rm).to_le_bytes();
                let mut out = [0u8; 16];
                for i in 0..2 { out[8*i..8*i+4].copy_from_slice(&ab[8+4*i..8+4*i+4]); out[8*i+4..8*i+8].copy_from_slice(&bb[8+4*i..8+4*i+4]); }
                self.xmm[reg & 15] = u128::from_le_bytes(out);
            }
            0x6b => { // PACKSSDW
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let ab = self.xmm[reg & 15].to_le_bytes();
                let bb = self.read_xmm_rm(mem, rm).to_le_bytes();
                let mut out = [0u8; 16];
                for i in 0..4 {
                    let x = i32::from_le_bytes([ab[4*i], ab[4*i+1], ab[4*i+2], ab[4*i+3]]).clamp(-32768, 32767) as i16;
                    let y = i32::from_le_bytes([bb[4*i], bb[4*i+1], bb[4*i+2], bb[4*i+3]]).clamp(-32768, 32767) as i16;
                    out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    out[8+2*i..8+2*i+2].copy_from_slice(&y.to_le_bytes());
                }
                self.xmm[reg & 15] = u128::from_le_bytes(out);
            }
            0x6c => { // PUNPCKLQDQ
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let lo = self.xmm[reg & 15] as u64;
                let hi = self.read_xmm_rm(mem, rm) as u64;
                self.xmm[reg & 15] = (lo as u128) | ((hi as u128) << 64);
            }
            0x6d => { // PUNPCKHQDQ
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let lo = (self.xmm[reg & 15] >> 64) as u64;
                let hi = (self.read_xmm_rm(mem, rm) >> 64) as u64;
                self.xmm[reg & 15] = (lo as u128) | ((hi as u128) << 64);
            }
            // PSHUFD / PSHUFHW / PSHUFLW
            0x70 => {
                let (reg, rm) = self.decode_rm(mem, p, 1);
                let imm = self.fetch_u8(mem);
                let src = self.read_xmm_rm(mem, rm);
                let d = |i: u32| ((src >> (32 * i)) as u32) as u128;
                self.xmm[reg & 15] = d((imm & 3) as u32)
                    | (d(((imm >> 2) & 3) as u32) << 32)
                    | (d(((imm >> 4) & 3) as u32) << 64)
                    | (d(((imm >> 6) & 3) as u32) << 96);
            }
            // PSRLW/PSRAW/PSLLW (0F 71), PSRLD/PSRAD/PSLLD (0F 72), PSRLQ/PSRLDQ/PSLLQ/PSLLDQ (0F 73)
            0x71 | 0x72 | 0x73 => {
                let (ext, rm) = self.decode_rm(mem, p, 1);
                let cnt = self.fetch_u8(mem) as u32;
                if rm.is_reg {
                    let idx = rm.reg & 15;
                    let v = self.xmm[idx];
                    self.xmm[idx] = match (op2, ext & 7) {
                        (0x71, 2) => { // PSRLW
                            let mut out = 0u128;
                            for i in 0..8 { let w = ((v >> (16*i)) as u16).checked_shr(cnt).unwrap_or(0); out |= (w as u128) << (16*i); }
                            out
                        }
                        (0x71, 4) => { // PSRAW
                            let mut out = 0u128;
                            for i in 0..8 { let w = (((v >> (16*i)) as u16 as i16) >> cnt.min(15)) as u16; out |= (w as u128) << (16*i); }
                            out
                        }
                        (0x71, 6) => { // PSLLW
                            let mut out = 0u128;
                            for i in 0..8 { let w = ((v >> (16*i)) as u16).checked_shl(cnt).unwrap_or(0); out |= (w as u128) << (16*i); }
                            out
                        }
                        (0x72, 2) => { // PSRLD
                            let mut out = 0u128;
                            for i in 0..4 { let d = ((v >> (32*i)) as u32).checked_shr(cnt).unwrap_or(0); out |= (d as u128) << (32*i); }
                            out
                        }
                        (0x72, 4) => { // PSRAD
                            let mut out = 0u128;
                            for i in 0..4 { let d = (((v >> (32*i)) as u32 as i32) >> cnt.min(31)) as u32; out |= (d as u128) << (32*i); }
                            out
                        }
                        (0x72, 6) => { // PSLLD
                            let mut out = 0u128;
                            for i in 0..4 { let d = ((v >> (32*i)) as u32).checked_shl(cnt).unwrap_or(0); out |= (d as u128) << (32*i); }
                            out
                        }
                        (0x73, 2) => { // PSRLQ
                            let lo = (v as u64).checked_shr(cnt).unwrap_or(0);
                            let hi = ((v >> 64) as u64).checked_shr(cnt).unwrap_or(0);
                            (lo as u128) | ((hi as u128) << 64)
                        }
                        (0x73, 3) => if cnt >= 16 { 0 } else { v >> (cnt * 8) }, // PSRLDQ
                        (0x73, 6) => { // PSLLQ
                            let lo = (v as u64).checked_shl(cnt).unwrap_or(0);
                            let hi = ((v >> 64) as u64).checked_shl(cnt).unwrap_or(0);
                            (lo as u128) | ((hi as u128) << 64)
                        }
                        (0x73, 7) => if cnt >= 16 { 0 } else { v << (cnt * 8) }, // PSLLDQ
                        _ => v,
                    };
                }
            }
            // PCMPEQB / PCMPEQW / PCMPEQD
            0x74 | 0x75 | 0x76 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.xmm[reg & 15].to_le_bytes();
                let b = self.read_xmm_rm(mem, rm).to_le_bytes();
                let mut out = [0u8; 16];
                if op2 == 0x74 {
                    for i in 0..16 { if a[i] == b[i] { out[i] = 0xff; } }
                } else if op2 == 0x75 {
                    for i in 0..8 {
                        if a[2*i..2*i+2] == b[2*i..2*i+2] { out[2*i] = 0xff; out[2*i+1] = 0xff; }
                    }
                } else {
                    for i in 0..4 {
                        if a[4*i..4*i+4] == b[4*i..4*i+4] { out[4*i..4*i+4].fill(0xff); }
                    }
                }
                self.xmm[reg & 15] = u128::from_le_bytes(out);
            }
            // Jcc rel32
            0x80..=0x8f => {
                let off = self.fetch_u32(mem) as i32 as i64 as u64;
                if self.cond(op2 & 0xf) {
                    self.rip = self.wrap_ip(self.rip.wrapping_add(off));
                }
            }
            // SETcc
            0x90..=0x9f => {
                let (_, rm) = self.decode_rm(mem, p, 0);
                let v = self.cond(op2 & 0xf) as u64;
                self.write_rm(mem, rm, 8, v, p.has_rex);
            }
            // CPUID (minimalny uczciwy identyfikator WinLite)
            0xa2 => {
                let leaf = self.r[RAX] as u32;
                match leaf {
                    0 => {
                        self.r[RAX] = 1;
                        self.r[RBX] = u32::from_le_bytes(*b"Genu") as u64;
                        self.r[RDX] = u32::from_le_bytes(*b"ineI") as u64;
                        self.r[RCX] = u32::from_le_bytes(*b"ntel") as u64;
                    }
                    1 => {
                        self.r[RAX] = 0x0003_06a9;
                        self.r[RBX] = 0;
                        self.r[RCX] = 1; // SSE3 off, minimalne cechy
                        self.r[RDX] = (1 << 0) | (1 << 4) | (1 << 8) | (1 << 15) | (1 << 23) | (1 << 25) | (1 << 26); // FPU,TSC,CX8,CMOV,MMX,SSE,SSE2
                    }
                    _ => {
                        self.r[RAX] = 0; self.r[RBX] = 0; self.r[RCX] = 0; self.r[RDX] = 0;
                    }
                }
            }
            // PUSH/POP FS & GS (0F A0 / A1 / A8 / A9)
            0xa0 | 0xa8 => {
                let sbits = self.stack_bits();
                let sel = if op2 == 0xa0 { 0x3b } else { 0x53 };
                self.push_val(mem, sbits, sel);
            }
            0xa1 | 0xa9 => {
                let sbits = self.stack_bits();
                let _ = self.pop_val(mem, sbits);
            }
            // STMXCSR / LDMXCSR / LFENCE / MFENCE / SFENCE / CLFLUSH
            0xae => {
                let (ext, rm) = self.decode_rm(mem, p, 0);
                if !rm.is_reg {
                    if (ext & 7) == 3 { mem.w32(rm.addr, 0x1f80); }
                }
            }
            // BT / BTS / BTR / BTC
            0xa3 | 0xab | 0xb3 | 0xbb => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let idx = (self.get_reg(reg, bits, p.has_rex) % bits as u64) as u32;
                let a = self.read_rm(mem, rm, bits, p.has_rex);
                self.cf = ((a >> idx) & 1) != 0;
                let mask = 1u64 << idx;
                let nv = match op2 { 0xab => a | mask, 0xb3 => a & !mask, 0xbb => a ^ mask, _ => a };
                if op2 != 0xa3 { self.write_rm(mem, rm, bits, nv, p.has_rex); }
            }
            0xba => {
                let (ext, rm) = self.decode_rm(mem, p, 1);
                let idx = (self.fetch_u8(mem) as u32) % bits;
                let a = self.read_rm(mem, rm, bits, p.has_rex);
                self.cf = ((a >> idx) & 1) != 0;
                let mask = 1u64 << idx;
                match ext & 7 {
                    5 => self.write_rm(mem, rm, bits, a | mask, p.has_rex),
                    6 => self.write_rm(mem, rm, bits, a & !mask, p.has_rex),
                    7 => self.write_rm(mem, rm, bits, a ^ mask, p.has_rex),
                    _ => {}
                }
            }
            // SHLD / SHRD
            0xa4 | 0xa5 | 0xac | 0xad => {
                let imm_after = if op2 == 0xa4 || op2 == 0xac { 1 } else { 0 };
                let (reg, rm) = self.decode_rm(mem, p, imm_after);
                let cnt_raw = if imm_after == 1 { self.fetch_u8(mem) } else { self.r[RCX] as u8 };
                let cnt = (cnt_raw & if bits == 64 { 63 } else { 31 }) as u32;
                if cnt != 0 && cnt < bits {
                    let a = self.read_rm(mem, rm, bits, p.has_rex);
                    let b = self.get_reg(reg, bits, p.has_rex);
                    let m = width_mask(bits);
                    let res = if op2 == 0xa4 || op2 == 0xa5 {
                        self.cf = ((a >> (bits - cnt)) & 1) != 0;
                        ((a << cnt) | (b >> (bits - cnt))) & m
                    } else {
                        self.cf = ((a >> (cnt - 1)) & 1) != 0;
                        ((a >> cnt) | (b << (bits - cnt))) & m
                    };
                    self.set_szp(res, bits);
                    self.write_rm(mem, rm, bits, res, p.has_rex);
                }
            }
            // IMUL r, r/m
            0xaf => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = sext(self.get_reg(reg, bits, p.has_rex), bits) as i64 as i128;
                let b = sext(self.read_rm(mem, rm, bits, p.has_rex), bits) as i64 as i128;
                let prod = a.wrapping_mul(b);
                let res = (prod as u64) & width_mask(bits);
                let ov = prod != (sext(res, bits) as i64 as i128);
                self.cf = ov; self.of = ov;
                self.set_reg(reg, bits, res, p.has_rex);
            }
            // CMPXCHG
            0xb0 | 0xb1 => {
                let wb = if op2 == 0xb0 { 8 } else { bits };
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let dst = self.read_rm(mem, rm, wb, p.has_rex);
                let ax = self.get_reg(RAX, wb, false);
                self.alu_sub(ax, dst, false, wb);
                if self.zf {
                    let src = self.get_reg(reg, wb, p.has_rex);
                    self.write_rm(mem, rm, wb, src, p.has_rex);
                } else {
                    self.set_reg(RAX, wb, dst, false);
                }
            }
            // MOVZX / MOVSX
            0xb6 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, 8, p.has_rex);
                self.set_reg(reg, bits, v, p.has_rex);
            }
            0xb7 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, 16, p.has_rex);
                self.set_reg(reg, bits, v, p.has_rex);
            }
            0xbe => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, 8, p.has_rex) as i8 as i64 as u64;
                self.set_reg(reg, bits, v, p.has_rex);
            }
            0xbf => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, 16, p.has_rex) as i16 as i64 as u64;
                self.set_reg(reg, bits, v, p.has_rex);
            }
            // POPCNT (F3 0F B8) / TZCNT (F3 0F BC) / LZCNT (F3 0F BD) / BSF / BSR
            0xb8 if p.rep == 0xf3 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, bits, p.has_rex);
                let c = v.count_ones() as u64;
                self.zf = c == 0; self.cf = false; self.of = false; self.sf = false; self.pf = false;
                self.set_reg(reg, bits, c, p.has_rex);
            }
            0xbc => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, bits, p.has_rex);
                if v == 0 {
                    self.zf = true;
                    if p.rep == 0xf3 { self.cf = true; self.set_reg(reg, bits, bits as u64, p.has_rex); }
                } else {
                    self.zf = false;
                    self.cf = false;
                    self.set_reg(reg, bits, v.trailing_zeros() as u64, p.has_rex);
                }
            }
            0xbd => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.read_rm(mem, rm, bits, p.has_rex);
                if v == 0 {
                    self.zf = true;
                    if p.rep == 0xf3 { self.cf = true; self.set_reg(reg, bits, bits as u64, p.has_rex); }
                } else {
                    self.zf = false;
                    self.cf = false;
                    let idx = if p.rep == 0xf3 { v.leading_zeros() - (64 - bits) } else { 63 - v.leading_zeros() };
                    self.set_reg(reg, bits, idx as u64, p.has_rex);
                }
            }
            // XADD
            0xc0 | 0xc1 => {
                let wb = if op2 == 0xc0 { 8 } else { bits };
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.read_rm(mem, rm, wb, p.has_rex);
                let b = self.get_reg(reg, wb, p.has_rex);
                let sum = self.alu_add(a, b, false, wb);
                self.write_rm(mem, rm, wb, sum, p.has_rex);
                self.set_reg(reg, wb, a, p.has_rex);
            }
            // BSWAP
            0xc8..=0xcf => {
                let reg = (op2 & 7) as usize + p.rex_b();
                if bits == 64 {
                    self.r[reg] = self.r[reg].swap_bytes();
                } else {
                    self.r[reg] = (self.r[reg] as u32).swap_bytes() as u64;
                }
            }
            // PINSRW / PEXTRW / SHUFPS / SHUFPD
            0xc4 => {
                let (reg, rm) = self.decode_rm(mem, p, 1);
                let imm = (self.fetch_u8(mem) & 7) as u32;
                let v = if rm.is_reg { self.get_reg(rm.reg, 16, p.has_rex) } else { mem.u16(rm.addr) as u64 };
                let sh = 16 * imm;
                self.xmm[reg & 15] = (self.xmm[reg & 15] & !(0xffffu128 << sh)) | ((v as u128) << sh);
            }
            0xc5 => {
                let (reg, rm) = self.decode_rm(mem, p, 1);
                let imm = (self.fetch_u8(mem) & 7) as u32;
                let v = ((self.xmm[rm.reg & 15] >> (16 * imm)) & 0xffff) as u64;
                self.set_reg(reg, bits, v, p.has_rex);
            }
            0xc6 => {
                let (reg, rm) = self.decode_rm(mem, p, 1);
                let imm = self.fetch_u8(mem);
                let a = self.xmm[reg & 15];
                let b = self.read_xmm_rm(mem, rm);
                if p.op_size {
                    let lo = if imm & 1 == 0 { a as u64 } else { (a >> 64) as u64 };
                    let hi = if imm & 2 == 0 { b as u64 } else { (b >> 64) as u64 };
                    self.xmm[reg & 15] = (lo as u128) | ((hi as u128) << 64);
                } else {
                    let lane = |x: u128, i: u8| ((x >> (32 * (i & 3) as u32)) as u32) as u128;
                    self.xmm[reg & 15] = lane(a, imm)
                        | (lane(a, imm >> 2) << 32)
                        | (lane(b, imm >> 4) << 64)
                        | (lane(b, imm >> 6) << 96);
                }
            }
            // CMPSS / CMPSD / CMPPS / CMPPD (0F C2)
            0xc2 => {
                let (reg, rm) = self.decode_rm(mem, p, 1);
                let imm = self.fetch_u8(mem) & 7;
                let idx = reg & 15;
                let src = self.read_xmm_rm(mem, rm);
                let cmp32 = |a: f32, b: f32| -> u32 {
                    let ok = match imm {
                        0 => a == b, 1 => a < b, 2 => a <= b, 3 => a.is_nan() || b.is_nan(),
                        4 => !(a == b), 5 => !(a < b), 6 => !(a <= b), _ => !(a.is_nan() || b.is_nan()),
                    };
                    if ok { u32::MAX } else { 0 }
                };
                let cmp64 = |a: f64, b: f64| -> u64 {
                    let ok = match imm {
                        0 => a == b, 1 => a < b, 2 => a <= b, 3 => a.is_nan() || b.is_nan(),
                        4 => !(a == b), 5 => !(a < b), 6 => !(a <= b), _ => !(a.is_nan() || b.is_nan()),
                    };
                    if ok { u64::MAX } else { 0 }
                };
                if p.rep == 0xf3 {
                    let m = cmp32(f32::from_bits(self.xmm[idx] as u32), f32::from_bits(src as u32));
                    self.xmm[idx] = (self.xmm[idx] & !0xffff_ffff) | m as u128;
                } else if p.rep == 0xf2 {
                    let m = cmp64(f64::from_bits(self.xmm[idx] as u64), f64::from_bits(src as u64));
                    self.xmm[idx] = (self.xmm[idx] & !0xffff_ffff_ffff_ffff) | m as u128;
                } else if p.op_size {
                    let m0 = cmp64(f64::from_bits(self.xmm[idx] as u64), f64::from_bits(src as u64));
                    let m1 = cmp64(f64::from_bits((self.xmm[idx] >> 64) as u64), f64::from_bits((src >> 64) as u64));
                    self.xmm[idx] = (m0 as u128) | ((m1 as u128) << 64);
                } else {
                    let mut out = 0u128;
                    for i in 0..4 {
                        let m = cmp32(f32::from_bits((self.xmm[idx] >> (32*i)) as u32), f32::from_bits((src >> (32*i)) as u32));
                        out |= (m as u128) << (32*i);
                    }
                    self.xmm[idx] = out;
                }
            }
            // PADDQ / MOVQ (0F D4 / D6)
            0xd4 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.xmm[reg & 15];
                let b = self.read_xmm_rm(mem, rm);
                let lo = (a as u64).wrapping_add(b as u64);
                let hi = ((a >> 64) as u64).wrapping_add((b >> 64) as u64);
                self.xmm[reg & 15] = (lo as u128) | ((hi as u128) << 64);
            }
            0xd6 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let v = self.xmm[reg & 15] as u64;
                if rm.is_reg { self.xmm[rm.reg & 15] = v as u128; }
                else { mem.w64(rm.addr, v); }
            }
            // PAND / PANDN / POR / PXOR / PADD* / PSUB* / PMUL* / PMIN* / PMAX*
            0xdb | 0xdf | 0xeb | 0xef => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.xmm[reg & 15];
                let b = self.read_xmm_rm(mem, rm);
                self.xmm[reg & 15] = match op2 {
                    0xdb => a & b,
                    0xdf => (!a) & b,
                    0xeb => a | b,
                    _ => a ^ b,
                };
            }
            0xd5 | 0xd8 | 0xd9 | 0xda | 0xdc | 0xdd | 0xde | 0xe0 | 0xe3 | 0xe4 | 0xe5 | 0xe8 | 0xe9 | 0xea | 0xec | 0xed | 0xee
            | 0xf4 | 0xf5 | 0xf8 | 0xf9 | 0xfa | 0xfb | 0xfc | 0xfd | 0xfe => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let ab = self.xmm[reg & 15].to_le_bytes();
                let bb = self.read_xmm_rm(mem, rm).to_le_bytes();
                let mut out = [0u8; 16];
                match op2 {
                    0xd8 => for i in 0..16 { out[i] = ab[i].saturating_sub(bb[i]); }, // PSUBUSB
                    0xd9 => for i in 0..8 {
                        let x = u16::from_le_bytes([ab[2*i], ab[2*i+1]]).saturating_sub(u16::from_le_bytes([bb[2*i], bb[2*i+1]]));
                        out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    },
                    0xda => for i in 0..16 { out[i] = ab[i].min(bb[i]); }, // PMINUB
                    0xdc => for i in 0..16 { out[i] = ab[i].saturating_add(bb[i]); }, // PADDUSB
                    0xdd => for i in 0..8 {
                        let x = u16::from_le_bytes([ab[2*i], ab[2*i+1]]).saturating_add(u16::from_le_bytes([bb[2*i], bb[2*i+1]]));
                        out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    },
                    0xde => for i in 0..16 { out[i] = ab[i].max(bb[i]); }, // PMAXUB
                    0xe0 => for i in 0..16 { out[i] = (((ab[i] as u16) + (bb[i] as u16) + 1) >> 1) as u8; }, // PAVGB
                    0xe3 => for i in 0..8 {
                        let x = (((u16::from_le_bytes([ab[2*i], ab[2*i+1]]) as u32) + (u16::from_le_bytes([bb[2*i], bb[2*i+1]]) as u32) + 1) >> 1) as u16;
                        out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    },
                    0xe4 | 0xe5 | 0xd5 => for i in 0..8 {
                        let x = i16::from_le_bytes([ab[2*i], ab[2*i+1]]) as i32;
                        let y = i16::from_le_bytes([bb[2*i], bb[2*i+1]]) as i32;
                        let r = match op2 {
                            0xe4 => (((x as u16 as u32) * (y as u16 as u32)) >> 16) as u16,
                            0xe5 => ((x * y) >> 16) as i16 as u16,
                            _ => (x.wrapping_mul(y)) as u16,
                        };
                        out[2*i..2*i+2].copy_from_slice(&r.to_le_bytes());
                    },
                    0xe8 => for i in 0..16 { out[i] = (ab[i] as i8).saturating_sub(bb[i] as i8) as u8; }, // PSUBSB
                    0xe9 => for i in 0..8 {
                        let x = i16::from_le_bytes([ab[2*i], ab[2*i+1]]).saturating_sub(i16::from_le_bytes([bb[2*i], bb[2*i+1]]));
                        out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    },
                    0xea => for i in 0..8 {
                        let x = i16::from_le_bytes([ab[2*i], ab[2*i+1]]).min(i16::from_le_bytes([bb[2*i], bb[2*i+1]]));
                        out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    },
                    0xec => for i in 0..16 { out[i] = (ab[i] as i8).saturating_add(bb[i] as i8) as u8; }, // PADDSB
                    0xed => for i in 0..8 {
                        let x = i16::from_le_bytes([ab[2*i], ab[2*i+1]]).saturating_add(i16::from_le_bytes([bb[2*i], bb[2*i+1]]));
                        out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    },
                    0xee => for i in 0..8 {
                        let x = i16::from_le_bytes([ab[2*i], ab[2*i+1]]).max(i16::from_le_bytes([bb[2*i], bb[2*i+1]]));
                        out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    },
                    0xf4 => for i in 0..2 { // PMULUDQ
                        let x = u32::from_le_bytes([ab[8*i], ab[8*i+1], ab[8*i+2], ab[8*i+3]]) as u64;
                        let y = u32::from_le_bytes([bb[8*i], bb[8*i+1], bb[8*i+2], bb[8*i+3]]) as u64;
                        out[8*i..8*i+8].copy_from_slice(&(x * y).to_le_bytes());
                    },
                    0xf5 => for i in 0..4 { // PMADDWD
                        let x0 = i16::from_le_bytes([ab[4*i], ab[4*i+1]]) as i32;
                        let y0 = i16::from_le_bytes([bb[4*i], bb[4*i+1]]) as i32;
                        let x1 = i16::from_le_bytes([ab[4*i+2], ab[4*i+3]]) as i32;
                        let y1 = i16::from_le_bytes([bb[4*i+2], bb[4*i+3]]) as i32;
                        out[4*i..4*i+4].copy_from_slice(&x0.wrapping_mul(y0).wrapping_add(x1.wrapping_mul(y1)).to_le_bytes());
                    },
                    0xf8 => for i in 0..16 { out[i] = ab[i].wrapping_sub(bb[i]); }, // PSUBB
                    0xf9 => for i in 0..8 {
                        let x = u16::from_le_bytes([ab[2*i], ab[2*i+1]]).wrapping_sub(u16::from_le_bytes([bb[2*i], bb[2*i+1]]));
                        out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    },
                    0xfa => for i in 0..4 {
                        let x = u32::from_le_bytes([ab[4*i], ab[4*i+1], ab[4*i+2], ab[4*i+3]]).wrapping_sub(u32::from_le_bytes([bb[4*i], bb[4*i+1], bb[4*i+2], bb[4*i+3]]));
                        out[4*i..4*i+4].copy_from_slice(&x.to_le_bytes());
                    },
                    0xfb => for i in 0..2 {
                        let x = u64::from_le_bytes(ab[8*i..8*i+8].try_into().unwrap()).wrapping_sub(u64::from_le_bytes(bb[8*i..8*i+8].try_into().unwrap()));
                        out[8*i..8*i+8].copy_from_slice(&x.to_le_bytes());
                    },
                    0xfc => for i in 0..16 { out[i] = ab[i].wrapping_add(bb[i]); }, // PADDB
                    0xfd => for i in 0..8 {
                        let x = u16::from_le_bytes([ab[2*i], ab[2*i+1]]).wrapping_add(u16::from_le_bytes([bb[2*i], bb[2*i+1]]));
                        out[2*i..2*i+2].copy_from_slice(&x.to_le_bytes());
                    },
                    _ => for i in 0..4 { // PADDD
                        let x = u32::from_le_bytes([ab[4*i], ab[4*i+1], ab[4*i+2], ab[4*i+3]]).wrapping_add(u32::from_le_bytes([bb[4*i], bb[4*i+1], bb[4*i+2], bb[4*i+3]]));
                        out[4*i..4*i+4].copy_from_slice(&x.to_le_bytes());
                    },
                }
                self.xmm[reg & 15] = u128::from_le_bytes(out);
            }
            // PMOVMSKB
            0xd7 => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let bytes = self.read_xmm_rm(mem, rm).to_le_bytes();
                let mut m = 0u64;
                for (i, &b) in bytes.iter().enumerate() {
                    if b & 0x80 != 0 { m |= 1 << i; }
                }
                self.set_reg(reg, 32, m, p.has_rex);
            }
            // PAND / PANDN / POR / PXOR
            0xdb | 0xdf | 0xeb | 0xef => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.xmm[reg & 15];
                let b = self.read_xmm_rm(mem, rm);
                self.xmm[reg & 15] = match op2 {
                    0xdb => a & b,
                    0xdf => (!a) & b,
                    0xeb => a | b,
                    _ => a ^ b,
                };
            }
            // PADDD / PADDQ / PSUBD / PSUBQ
            0xd4 | 0xfe | 0xfb | 0xfa => {
                let (reg, rm) = self.decode_rm(mem, p, 0);
                let a = self.xmm[reg & 15];
                let b = self.read_xmm_rm(mem, rm);
                let out = match op2 {
                    0xd4 => (a as u64).wrapping_add(b as u64) as u128 | (((a >> 64) as u64).wrapping_add((b >> 64) as u64) as u128) << 64,
                    0xfb => (a as u64).wrapping_sub(b as u64) as u128 | (((a >> 64) as u64).wrapping_sub((b >> 64) as u64) as u128) << 64,
                    0xfe => {
                        let mut r = 0u128;
                        for i in 0..4 {
                            let v = ((a >> (32*i)) as u32).wrapping_add((b >> (32*i)) as u32);
                            r |= (v as u128) << (32*i);
                        }
                        r
                    }
                    _ => {
                        let mut r = 0u128;
                        for i in 0..4 {
                            let v = ((a >> (32*i)) as u32).wrapping_sub((b >> (32*i)) as u32);
                            r |= (v as u128) << (32*i);
                        }
                        r
                    }
                };
                self.xmm[reg & 15] = out;
            }
            _ => return Err(format!("nieobsługiwany opkod x86 0x0f {op2:#04x} pod {start_ip:#x}")),
        }
        Ok(())
    }

    fn fpu_cmp(&mut self, a: f64, b: f64) {
        self.fpu_sw &= !0x4500; // C3, C2, C0
        match a.partial_cmp(&b) {
            Some(std::cmp::Ordering::Greater) => {}
            Some(std::cmp::Ordering::Less) => { self.fpu_sw |= 0x0100; } // C0
            Some(std::cmp::Ordering::Equal) => { self.fpu_sw |= 0x4000; } // C3
            None => { self.fpu_sw |= 0x4500; } // C3|C2|C0
        }
    }

    fn fpu_cmp_eflags(&mut self, a: f64, b: f64) {
        self.of = false; self.sf = false; self.af = false;
        match a.partial_cmp(&b) {
            Some(std::cmp::Ordering::Greater) => { self.zf = false; self.pf = false; self.cf = false; }
            Some(std::cmp::Ordering::Less) => { self.zf = false; self.pf = false; self.cf = true; }
            Some(std::cmp::Ordering::Equal) => { self.zf = true; self.pf = false; self.cf = false; }
            None => { self.zf = true; self.pf = true; self.cf = true; }
        }
    }

    fn read_f80(mem: &mut Mem, addr: u64) -> f64 {
        let mant = mem.u64(addr);
        let sign_exp = mem.u16(addr + 8);
        let sign = if sign_exp & 0x8000 != 0 { -1.0f64 } else { 1.0f64 };
        let exp = (sign_exp & 0x7fff) as i32;
        if exp == 0 && mant == 0 { return sign * 0.0; }
        if exp == 0x7fff { return if (mant & 0x7fff_ffff_ffff_ffff) != 0 { f64::NAN } else { sign * f64::INFINITY }; }
        let val = (mant as f64) * 2.0f64.powi(exp - 16383 - 63);
        sign * val
    }

    fn write_f80(mem: &mut Mem, addr: u64, v: f64) {
        if v == 0.0 {
            mem.w64(addr, 0);
            mem.w16(addr + 8, if v.is_sign_negative() { 0x8000 } else { 0 });
            return;
        }
        let bits = v.to_bits();
        let sign = ((bits >> 63) as u16) << 15;
        let exp64 = ((bits >> 52) & 0x7ff) as i32;
        let frac64 = bits & 0x000f_ffff_ffff_ffff;
        if exp64 == 0x7ff {
            mem.w64(addr, if frac64 != 0 { 0xc000_0000_0000_0000 } else { 0x8000_0000_0000_0000 });
            mem.w16(addr + 8, sign | 0x7fff);
            return;
        }
        let exp80 = (exp64 - 1023 + 16383) as u16;
        let mant = 0x8000_0000_0000_0000 | (frac64 << 11);
        mem.w64(addr, mant);
        mem.w16(addr + 8, sign | exp80);
    }

    fn step_x87(&mut self, mem: &mut Mem, p: Prefixes, op: u8) -> Result<(), String> {
        let peek = mem.u8(self.rip);
        if peek >= 0xc0 {
            let _ = self.fetch_u8(mem);
            let st_i = (self.fpu_top + (peek & 7) as usize) & 7;
            let top = self.fpu_top & 7;
            match (op, peek) {
                (0xd8, 0xc0..=0xc7) => self.fpu[top] += self.fpu[st_i],
                (0xd8, 0xc8..=0xcf) => self.fpu[top] *= self.fpu[st_i],
                (0xd8, 0xd0..=0xd7) => { let a = self.fpu[top]; let b = self.fpu[st_i]; self.fpu_cmp(a, b); }
                (0xd8, 0xd8..=0xdf) => { let a = self.fpu[top]; let b = self.fpu[st_i]; self.fpu_cmp(a, b); self.fpu_top = (self.fpu_top + 1) & 7; }
                (0xd8, 0xe0..=0xe7) => self.fpu[top] -= self.fpu[st_i],
                (0xd8, 0xe8..=0xef) => self.fpu[top] = self.fpu[st_i] - self.fpu[top],
                (0xd8, 0xf0..=0xf7) => self.fpu[top] /= self.fpu[st_i],
                (0xd8, 0xf8..=0xff) => self.fpu[top] = self.fpu[st_i] / self.fpu[top],

                (0xd9, 0xc0..=0xc7) => { let v = self.fpu[st_i]; self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = v; }
                (0xd9, 0xc8..=0xcf) => self.fpu.swap(top, st_i),
                (0xd9, 0xe0) => self.fpu[top] = -self.fpu[top],
                (0xd9, 0xe1) => self.fpu[top] = self.fpu[top].abs(),
                (0xd9, 0xe4) => { let a = self.fpu[top]; self.fpu_cmp(a, 0.0); } // FTST
                (0xd9, 0xe8) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = 1.0; }
                (0xd9, 0xe9) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = std::f64::consts::LOG2_10; }
                (0xd9, 0xea) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = std::f64::consts::LOG2_E; }
                (0xd9, 0xeb) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = std::f64::consts::PI; }
                (0xd9, 0xec) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = std::f64::consts::LOG10_2; }
                (0xd9, 0xed) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = std::f64::consts::LN_2; }
                (0xd9, 0xee) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = 0.0; }
                (0xd9, 0xf0) => self.fpu[top] = self.fpu[top].exp2() - 1.0, // F2XM1
                (0xd9, 0xf1) => { // FYL2X
                    let st1 = (self.fpu_top + 1) & 7;
                    self.fpu[st1] *= self.fpu[top].log2();
                    self.fpu_top = st1;
                }
                (0xd9, 0xf2) => { // FPTAN
                    self.fpu[top] = self.fpu[top].tan();
                    self.fpu_top = self.fpu_top.wrapping_sub(1) & 7;
                    self.fpu[self.fpu_top] = 1.0;
                }
                (0xd9, 0xf3) => { // FPATAN
                    let st1 = (self.fpu_top + 1) & 7;
                    self.fpu[st1] = self.fpu[st1].atan2(self.fpu[top]);
                    self.fpu_top = st1;
                }
                (0xd9, 0xf8) => { let st1 = (self.fpu_top + 1) & 7; self.fpu[top] %= self.fpu[st1]; } // FPREM
                (0xd9, 0xfa) => self.fpu[top] = self.fpu[top].sqrt(),
                (0xd9, 0xfb) => { // FSINCOS
                    let x = self.fpu[top];
                    self.fpu[top] = x.sin();
                    self.fpu_top = self.fpu_top.wrapping_sub(1) & 7;
                    self.fpu[self.fpu_top] = x.cos();
                }
                (0xd9, 0xfc) => self.fpu[top] = self.fpu[top].round_ties_even(), // FRNDINT
                (0xd9, 0xfd) => { let st1 = (self.fpu_top + 1) & 7; self.fpu[top] *= 2.0f64.powi(self.fpu[st1].trunc() as i32); } // FSCALE
                (0xd9, 0xfe) => self.fpu[top] = self.fpu[top].sin(),
                (0xd9, 0xff) => self.fpu[top] = self.fpu[top].cos(),

                (0xda, 0xc0..=0xc7) => if self.cf { self.fpu[top] = self.fpu[st_i]; }
                (0xda, 0xc8..=0xcf) => if self.zf { self.fpu[top] = self.fpu[st_i]; }
                (0xda, 0xd0..=0xd7) => if self.cf || self.zf { self.fpu[top] = self.fpu[st_i]; }
                (0xda, 0xd8..=0xdf) => if self.pf { self.fpu[top] = self.fpu[st_i]; }
                (0xda, 0xe9) => { // FUCOMPP
                    let st1 = (self.fpu_top + 1) & 7;
                    let a = self.fpu[top]; let b = self.fpu[st1];
                    self.fpu_cmp(a, b);
                    self.fpu_top = (self.fpu_top + 2) & 7;
                }

                (0xdb, 0xc0..=0xc7) => if !self.cf { self.fpu[top] = self.fpu[st_i]; }
                (0xdb, 0xc8..=0xcf) => if !self.zf { self.fpu[top] = self.fpu[st_i]; }
                (0xdb, 0xd0..=0xd7) => if !self.cf && !self.zf { self.fpu[top] = self.fpu[st_i]; }
                (0xdb, 0xd8..=0xdf) => if !self.pf { self.fpu[top] = self.fpu[st_i]; }
                (0xdb, 0xe2) => { self.fpu_sw &= 0x7f00; } // FNCLEX
                (0xdb, 0xe3) => { self.fpu_top = 0; self.fpu_cw = 0x027f; self.fpu_sw = 0; }
                (0xdb, 0xe8..=0xf7) => { let a = self.fpu[top]; let b = self.fpu[st_i]; self.fpu_cmp_eflags(a, b); }

                (0xdc, 0xc0..=0xc7) => self.fpu[st_i] += self.fpu[top],
                (0xdc, 0xc8..=0xcf) => self.fpu[st_i] *= self.fpu[top],
                (0xdc, 0xe0..=0xe7) => self.fpu[st_i] = self.fpu[top] - self.fpu[st_i],
                (0xdc, 0xe8..=0xef) => self.fpu[st_i] -= self.fpu[top],
                (0xdc, 0xf0..=0xf7) => self.fpu[st_i] = self.fpu[top] / self.fpu[st_i],
                (0xdc, 0xf8..=0xff) => self.fpu[st_i] /= self.fpu[top],

                (0xdd, 0xd0..=0xdf) => {
                    self.fpu[st_i] = self.fpu[top];
                    if peek >= 0xd8 { self.fpu_top = (self.fpu_top + 1) & 7; }
                }
                (0xdd, 0xe0..=0xe7) => { let a = self.fpu[top]; let b = self.fpu[st_i]; self.fpu_cmp(a, b); }
                (0xdd, 0xe8..=0xef) => { let a = self.fpu[top]; let b = self.fpu[st_i]; self.fpu_cmp(a, b); self.fpu_top = (self.fpu_top + 1) & 7; }

                (0xde, 0xc0..=0xc7) => { self.fpu[st_i] += self.fpu[top]; self.fpu_top = (self.fpu_top + 1) & 7; }
                (0xde, 0xc8..=0xcf) => { self.fpu[st_i] *= self.fpu[top]; self.fpu_top = (self.fpu_top + 1) & 7; }
                (0xde, 0xd9) => { // FCOMPP
                    let st1 = (self.fpu_top + 1) & 7;
                    let a = self.fpu[top]; let b = self.fpu[st1];
                    self.fpu_cmp(a, b);
                    self.fpu_top = (self.fpu_top + 2) & 7;
                }
                (0xde, 0xe0..=0xe7) => { self.fpu[st_i] = self.fpu[top] - self.fpu[st_i]; self.fpu_top = (self.fpu_top + 1) & 7; }
                (0xde, 0xe8..=0xef) => { self.fpu[st_i] -= self.fpu[top]; self.fpu_top = (self.fpu_top + 1) & 7; }
                (0xde, 0xf0..=0xf7) => { self.fpu[st_i] = self.fpu[top] / self.fpu[st_i]; self.fpu_top = (self.fpu_top + 1) & 7; }
                (0xde, 0xf8..=0xff) => { self.fpu[st_i] /= self.fpu[top]; self.fpu_top = (self.fpu_top + 1) & 7; }

                (0xdf, 0xe0) => self.set_reg(RAX, 16, self.fpu_sw as u64, false),
                (0xdf, 0xe8..=0xf7) => {
                    let a = self.fpu[top]; let b = self.fpu[st_i];
                    self.fpu_cmp_eflags(a, b);
                    self.fpu_top = (self.fpu_top + 1) & 7;
                }
                _ => {}
            }
            return Ok(());
        }
        let (ext, rm) = self.decode_rm(mem, p, 0);
        if rm.is_reg { return Ok(()); }
        let top = self.fpu_top & 7;
        match (op, ext & 7) {
            (0xd8, 0..=7) => {
                let v = f32::from_bits(mem.u32(rm.addr)) as f64;
                match ext & 7 {
                    0 => self.fpu[top] += v,
                    1 => self.fpu[top] *= v,
                    2 => { let a = self.fpu[top]; self.fpu_cmp(a, v); }
                    3 => { let a = self.fpu[top]; self.fpu_cmp(a, v); self.fpu_top = (self.fpu_top + 1) & 7; }
                    4 => self.fpu[top] -= v,
                    5 => self.fpu[top] = v - self.fpu[top],
                    6 => self.fpu[top] /= v,
                    _ => self.fpu[top] = v / self.fpu[top],
                }
            }
            (0xd9, 0) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = f32::from_bits(mem.u32(rm.addr)) as f64; }
            (0xd9, 2) => mem.w32(rm.addr, (self.fpu[top] as f32).to_bits()),
            (0xd9, 3) => { mem.w32(rm.addr, (self.fpu[top] as f32).to_bits()); self.fpu_top = (self.fpu_top + 1) & 7; }
            (0xd9, 5) => self.fpu_cw = mem.u16(rm.addr),
            (0xd9, 7) => mem.w16(rm.addr, self.fpu_cw),
            (0xda, 0..=7) => {
                let v = mem.u32(rm.addr) as i32 as f64;
                match ext & 7 {
                    0 => self.fpu[top] += v, 1 => self.fpu[top] *= v,
                    2 => { let a = self.fpu[top]; self.fpu_cmp(a, v); }
                    3 => { let a = self.fpu[top]; self.fpu_cmp(a, v); self.fpu_top = (self.fpu_top + 1) & 7; }
                    4 => self.fpu[top] -= v, 5 => self.fpu[top] = v - self.fpu[top],
                    6 => self.fpu[top] /= v, _ => self.fpu[top] = v / self.fpu[top],
                }
            }
            (0xdb, 0) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = mem.u32(rm.addr) as i32 as f64; }
            (0xdb, 2) => mem.w32(rm.addr, self.fpu[top].round_ties_even() as i32 as u32),
            (0xdb, 3) => { mem.w32(rm.addr, self.fpu[top].round_ties_even() as i32 as u32); self.fpu_top = (self.fpu_top + 1) & 7; }
            (0xdb, 5) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = Self::read_f80(mem, rm.addr); }
            (0xdb, 7) => { Self::write_f80(mem, rm.addr, self.fpu[top]); self.fpu_top = (self.fpu_top + 1) & 7; }
            (0xdc, 0..=7) => {
                let v = f64::from_bits(mem.u64(rm.addr));
                match ext & 7 {
                    0 => self.fpu[top] += v, 1 => self.fpu[top] *= v,
                    2 => { let a = self.fpu[top]; self.fpu_cmp(a, v); }
                    3 => { let a = self.fpu[top]; self.fpu_cmp(a, v); self.fpu_top = (self.fpu_top + 1) & 7; }
                    4 => self.fpu[top] -= v, 5 => self.fpu[top] = v - self.fpu[top],
                    6 => self.fpu[top] /= v, _ => self.fpu[top] = v / self.fpu[top],
                }
            }
            (0xdd, 0) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = f64::from_bits(mem.u64(rm.addr)); }
            (0xdd, 2) => mem.w64(rm.addr, self.fpu[top].to_bits()),
            (0xdd, 3) => { mem.w64(rm.addr, self.fpu[top].to_bits()); self.fpu_top = (self.fpu_top + 1) & 7; }
            (0xdd, 7) => mem.w16(rm.addr, self.fpu_sw),
            (0xde, 0..=7) => {
                let v = mem.u16(rm.addr) as i16 as f64;
                match ext & 7 {
                    0 => self.fpu[top] += v, 1 => self.fpu[top] *= v,
                    2 => { let a = self.fpu[top]; self.fpu_cmp(a, v); }
                    3 => { let a = self.fpu[top]; self.fpu_cmp(a, v); self.fpu_top = (self.fpu_top + 1) & 7; }
                    4 => self.fpu[top] -= v, 5 => self.fpu[top] = v - self.fpu[top],
                    6 => self.fpu[top] /= v, _ => self.fpu[top] = v / self.fpu[top],
                }
            }
            (0xdf, 0) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = mem.u16(rm.addr) as i16 as f64; }
            (0xdf, 2) => mem.w16(rm.addr, self.fpu[top].round_ties_even() as i16 as u16),
            (0xdf, 3) => { mem.w16(rm.addr, self.fpu[top].round_ties_even() as i16 as u16); self.fpu_top = (self.fpu_top + 1) & 7; }
            (0xdf, 5) => { self.fpu_top = self.fpu_top.wrapping_sub(1) & 7; self.fpu[self.fpu_top] = mem.u64(rm.addr) as i64 as f64; }
            (0xdf, 7) => { mem.w64(rm.addr, self.fpu[top].round_ties_even() as i64 as u64); self.fpu_top = (self.fpu_top + 1) & 7; }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::{BASE, BASE32};

    #[test]
    fn x86_petla_fs_i_stdcall_ret() {
        let mut mem = Mem::new_at(BASE32);
        let mut cpu = X86Cpu::new(false);
        let code_addr = BASE32 + 0x1000;
        let teb = BASE32 + 0x2000;
        cpu.fs_base = teb;
        mem.w32(teb + 0x30, 0x0050_0000);
        cpu.r[RSP] = BASE32 + 0x10000;
        cpu.rip = code_addr;
        // mov eax, fs:[0x30]; mov ecx, 5; xor edx, edx; loop: add edx, ecx; dec ecx; jnz loop; ret 4
        let code: &[u8] = &[
            0x64, 0xa1, 0x30, 0x00, 0x00, 0x00, // mov eax, fs:[0x30]
            0xb9, 0x05, 0x00, 0x00, 0x00,       // mov ecx, 5
            0x31, 0xd2,                         // xor edx, edx
            0x01, 0xca,                         // add edx, ecx
            0x49,                               // dec ecx
            0x75, 0xfb,                         // jnz -5
            0xc2, 0x04, 0x00,                   // ret 4
        ];
        mem.write_bytes(code_addr, code);
        cpu.push_val(&mut mem, 32, 0xdead_beef);
        cpu.push_val(&mut mem, 32, 0x1111_2222);
        while cpu.rip != 0x1111_2222 {
            cpu.step(&mut mem).unwrap();
        }
        assert_eq!(cpu.r[RAX], 0x0050_0000);
        assert_eq!(cpu.r[RDX], 15);
        assert_eq!(cpu.r[RSP], BASE32 + 0x10000); // ret 4 cleaned arg
    }

    #[test]
    fn x64_rip_rel_gs_i_sse2() {
        let mut mem = Mem::new_at(BASE);
        let mut cpu = X86Cpu::new(true);
        let code_addr = BASE + 0x1000;
        let data_addr = BASE + 0x2000;
        let teb = BASE + 0x3000;
        cpu.gs_base = teb;
        mem.w64(teb + 0x60, 0x1_4000_9999);
        mem.w64(data_addr, (3.5f64).to_bits());
        cpu.r[RSP] = BASE + 0x20000;
        cpu.rip = code_addr;
        // mov rax, gs:[0x60] (9 B)
        // mov r8, 4 (7 B)
        // cvtsi2sd xmm0, r8 (5 B)
        // addsd xmm0, [rip + disp32] (8 B)  -> after 29 B, target = data_addr
        // cvttsd2si rcx, xmm0 (5 B)
        // ret (1 B)
        let mut code = Vec::new();
        code.extend_from_slice(&[0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]); // 9 B
        code.extend_from_slice(&[0x49, 0xc7, 0xc0, 0x04, 0x00, 0x00, 0x00]);             // 7 B
        code.extend_from_slice(&[0xf2, 0x49, 0x0f, 0x2a, 0xc0]);                         // 5 B
        let next_ip = code_addr + 29;
        let disp = (data_addr as i64 - next_ip as i64) as i32;
        code.extend_from_slice(&[0xf2, 0x0f, 0x58, 0x05]);
        code.extend_from_slice(&disp.to_le_bytes());                                      // 8 B
        code.extend_from_slice(&[0xf2, 0x48, 0x0f, 0x2c, 0xc8]);                         // 5 B
        code.push(0xc3);                                                                  // 1 B
        mem.write_bytes(code_addr, &code);
        cpu.push_val(&mut mem, 64, 0xffff_0000_0000_0000);
        while cpu.rip != 0xffff_0000_0000_0000 {
            cpu.step(&mut mem).unwrap();
        }
        assert_eq!(cpu.r[RAX], 0x1_4000_9999);
        assert_eq!(cpu.r[RCX], 7); // trunc(4.0 + 3.5)
    }
}
