//! JIT ARM64 → ARM64: tłumaczy bloki kodu programu na kod natywny.
//!
//! Rejestry gościa leżą w strukturze `Cpu`; blok ładuje je do rejestrów
//! tymczasowych, wykonuje tę samą instrukcję i zapisuje wynik. Każdy dostęp do
//! pamięci jest sprawdzany. Czego tłumacz nie zna, to wykonuje interpreter.
//!
//! Argumenty bloku: x0 = `Cpu`, x1 = (adres gospodarza − adres gościa), x2 = `BASE`.
//! Wynik: 0 = dalej od `cpu.pc`, 1 = instrukcję pod `cpu.pc` ma wykonać interpreter.

/// Czy w tym procesie wolno wykonać wygenerowany kod.
pub fn available() -> bool {
    if !cfg!(all(target_arch = "aarch64", unix)) {
        return false;
    }
    #[cfg(all(target_os = "ios", not(target_abi = "sim")))]
    {
        // Na urządzeniu iOS dopiero podłączony debugger (np. StikDebug) pozwala na JIT.
        extern "C" {
            fn csops(pid: i32, ops: u32, addr: *mut core::ffi::c_void, size: usize) -> i32;
            fn getpid() -> i32;
        }
        let mut flags: u32 = 0;
        // SAFETY: CS_OPS_STATUS (0) zapisuje 4 bajty do `flags`.
        let r = unsafe { csops(getpid(), 0, (&mut flags as *mut u32).cast(), 4) };
        return r == 0 && flags & 0x1000_0000 != 0; // CS_DEBUGGED
    }
    #[allow(unreachable_code)]
    true
}

#[cfg(all(target_arch = "aarch64", unix))]
pub use imp::Jit;

#[cfg(not(all(target_arch = "aarch64", unix)))]
pub struct Jit {
    pub blocks: usize,
}

#[cfg(not(all(target_arch = "aarch64", unix)))]
impl Jit {
    pub fn new(_image_size: u64) -> Option<Jit> {
        None
    }
    pub fn run(&mut self, _cpu: &mut crate::cpu::Cpu, _mem: &mut crate::mem::Mem) -> bool {
        false
    }
}

#[cfg(all(target_arch = "aarch64", unix))]
mod imp {
    use core::ffi::c_void;
    use core::mem::offset_of;

    use crate::cpu::Cpu;
    use crate::mem::{Mem, BASE, SIZE};

    const CACHE: usize = 16 << 20;
    const PAGE: usize = 16 << 10;
    const MAX_BLOCK: u64 = 64;

    extern "C" {
        fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
    }
    const MAP_ANON: i32 = if cfg!(any(target_os = "ios", target_os = "macos")) { 0x1000 } else { 0x20 };

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    unsafe fn flush(start: *mut u8, len: usize) {
        extern "C" {
            fn sys_icache_invalidate(start: *mut c_void, len: usize);
        }
        sys_icache_invalidate(start.cast(), len)
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    unsafe fn flush(start: *mut u8, len: usize) {
        extern "C" {
            fn __clear_cache(start: *mut c_void, end: *mut c_void);
        }
        __clear_cache(start.cast(), start.add(len).cast())
    }

    type Block = unsafe extern "C" fn(*mut Cpu, u64, u64) -> u64;

    #[derive(Clone, Copy)]
    enum Slot {
        Unknown,
        Interpret,
        Code(Block),
    }

    pub struct Jit {
        mem: *mut u8,
        used: usize,
        slots: Vec<Slot>,
        /// Liczba przetłumaczonych bloków.
        pub blocks: usize,
    }

    impl Drop for Jit {
        fn drop(&mut self) {
            // SAFETY: obszar przydzielony w `new`; bloki nie przeżywają `Jit`.
            unsafe { munmap(self.mem.cast(), CACHE) };
        }
    }

    impl Jit {
        pub fn new(image_size: u64) -> Option<Jit> {
            if !super::available() { return None; }
            // SAFETY: nowe anonimowe mapowanie RW.
            let p = unsafe { mmap(core::ptr::null_mut(), CACHE, 3, 2 | MAP_ANON, -1, 0) };
            if p as isize == -1 { return None; }
            Some(Jit { mem: p.cast(), used: 0, slots: vec![Slot::Unknown; (image_size / 4) as usize], blocks: 0 })
        }

        /// Wykonuje blok od `cpu.pc`. `false` = trzeba zinterpretować jedną instrukcję.
        pub fn run(&mut self, cpu: &mut Cpu, mem: &mut Mem) -> bool {
            let k = (cpu.pc.wrapping_sub(BASE) / 4) as usize;
            let Some(&slot) = self.slots.get(k) else { return false };
            let block = match slot {
                Slot::Code(b) => b,
                Slot::Interpret => return false,
                Slot::Unknown => {
                    let new = self.translate(cpu.pc, mem);
                    self.blocks += new.is_some() as usize;
                    self.slots[k] = new.map_or(Slot::Interpret, Slot::Code);
                    match new {
                        Some(b) => b,
                        None => return false,
                    }
                }
            };
            let delta = (mem.host_base() as u64).wrapping_sub(BASE);
            // SAFETY: blok dotyka tylko `cpu` i pamięci gościa (po sprawdzeniu zakresu).
            unsafe { block(cpu, delta, BASE) == 0 }
        }

        fn translate(&mut self, start: u64, mem: &mut Mem) -> Option<Block> {
            let mut a = Asm { code: Vec::new(), faults: Vec::new(), flags_live: false };
            let mut pc = start;
            let mut n = 0;
            let ended = loop {
                if n == MAX_BLOCK { break false; }
                let i = mem.u32(pc);
                let mark = a.code.len();
                match a.instruction(i, pc) {
                    Step::Next => {}
                    Step::End => {
                        n += 1;
                        break true;
                    }
                    Step::Unsupported => {
                        a.code.truncate(mark);
                        break false;
                    }
                }
                pc += 4;
                n += 1;
            };
            if n == 0 { return None; }
            if !ended { a.set_pc(pc); }
            a.finish(n);
            self.publish(&a.code)
        }

        fn publish(&mut self, code: &[u32]) -> Option<Block> {
            let len = code.len() * 4;
            if self.used + len > CACHE { return None; }
            // SAFETY: zakres mieści się w mapowaniu; strony są RW tylko na czas zapisu.
            unsafe {
                let first = self.used & !(PAGE - 1);
                let span = (self.used + len - first + PAGE - 1) & !(PAGE - 1);
                let page = self.mem.add(first).cast();
                if mprotect(page, span, 3) != 0 { return None; }
                let dst = self.mem.add(self.used);
                core::ptr::copy_nonoverlapping(code.as_ptr().cast::<u8>(), dst, len);
                if mprotect(page, span, 5) != 0 { return None; }
                flush(dst, len);
                self.used += (len + 15) & !15;
                Some(core::mem::transmute::<*mut u8, Block>(dst))
            }
        }
    }

    enum Step {
        Next,
        End,
        Unsupported,
    }

    struct Asm {
        code: Vec<u32>,
        /// (pozycja `cbnz`, pc instrukcji)
        faults: Vec<(usize, u64)>,
        /// NZCV gospodarza zawiera flagi gościa.
        flags_live: bool,
    }

    fn bits(i: u32, hi: u32, lo: u32) -> u32 {
        (i >> lo) & ((1u32 << (hi - lo + 1)) - 1)
    }
    fn sext(v: u64, width: u32) -> u64 {
        (((v << (64 - width)) as i64) >> (64 - width)) as u64
    }

    const CPU: u32 = 0;
    // rejestry tymczasowe
    const RD: u32 = 9;
    const RN: u32 = 10;
    const RM: u32 = 11;
    const RA: u32 = 12;
    const T0: u32 = 13;
    const T1: u32 = 14;

    impl Asm {
        fn emit(&mut self, i: u32) {
            self.code.push(i);
        }
        fn ldr_cpu(&mut self, t: u32, off: usize) {
            self.emit(0xf940_0000 | ((off as u32 / 8) << 10) | (CPU << 5) | t);
        }
        fn str_cpu(&mut self, t: u32, off: usize) {
            self.emit(0xf900_0000 | ((off as u32 / 8) << 10) | (CPU << 5) | t);
        }
        /// Rejestr gościa (31 = XZR) do rejestru `h`.
        fn get(&mut self, h: u32, g: u32) {
            if g == 31 { self.emit(0xaa1f_03e0 | h) } else { self.ldr_cpu(h, offset_of!(Cpu, x) + 8 * g as usize) }
        }
        /// Rejestr gościa, gdzie 31 = SP.
        fn get_sp(&mut self, h: u32, g: u32) {
            if g == 31 { self.ldr_cpu(h, offset_of!(Cpu, sp)) } else { self.get(h, g) }
        }
        fn put(&mut self, h: u32, g: u32) {
            if g != 31 { self.str_cpu(h, offset_of!(Cpu, x) + 8 * g as usize) }
        }
        fn put_sp(&mut self, h: u32, g: u32) {
            if g == 31 { self.str_cpu(h, offset_of!(Cpu, sp)) } else { self.put(h, g) }
        }
        fn imm(&mut self, h: u32, v: u64) {
            self.emit(0xd280_0000 | ((v as u32 & 0xffff) << 5) | h);
            for k in 1..4 {
                let part = (v >> (16 * k)) as u32 & 0xffff;
                if part != 0 { self.emit(0xf280_0000 | (k << 21) | (part << 5) | h); }
            }
        }
        fn set_pc(&mut self, pc: u64) {
            self.imm(T0, pc);
            self.str_cpu(T0, offset_of!(Cpu, pc));
        }

        fn flag_offsets() -> [(usize, u32); 4] {
            [(offset_of!(Cpu, n), 31), (offset_of!(Cpu, z), 30), (offset_of!(Cpu, c), 29), (offset_of!(Cpu, vf), 28)]
        }
        fn need_flags(&mut self) {
            if self.flags_live { return; }
            self.emit(0xaa1f_03e0 | T0);
            for (off, bit) in Self::flag_offsets() {
                self.emit(0x3940_0000 | ((off as u32) << 10) | (CPU << 5) | T1); // ldrb
                self.emit(0xaa00_0000 | (T1 << 16) | (bit << 10) | (T0 << 5) | T0); // orr ..., lsl #bit
            }
            self.emit(0xd51b_4200 | T0); // msr nzcv
            self.flags_live = true;
        }
        fn save_flags(&mut self) {
            self.emit(0xd53b_4200 | T0); // mrs nzcv
            for (off, bit) in Self::flag_offsets() {
                self.emit(0xd340_0000 | (bit << 16) | (bit << 10) | (T0 << 5) | T1); // ubfx #bit, #1
                self.emit(0x3900_0000 | ((off as u32) << 10) | (CPU << 5) | T1); // strb
            }
            self.flags_live = true;
        }

        fn finish(&mut self, count: u64) {
            // licznik instrukcji (źródło czasu dla programu)
            self.ldr_cpu(T0, offset_of!(Cpu, count));
            self.emit(0x9100_0000 | ((count as u32) << 10) | (T0 << 5) | T0);
            self.str_cpu(T0, offset_of!(Cpu, count));
            self.emit(0xd280_0000); // mov x0, #0
            self.emit(0xd65f_03c0); // ret
            for (at, pc) in std::mem::take(&mut self.faults) {
                let off = (self.code.len() - at) as u32;
                self.code[at] |= off << 5;
                self.set_pc(pc);
                self.emit(0xd280_0020); // mov x0, #1
                self.emit(0xd65f_03c0);
            }
        }

        fn instruction(&mut self, i: u32, pc: u64) -> Step {
            match bits(i, 28, 25) {
                0b1000 | 0b1001 => self.dp_imm(i, pc),
                0b1010 | 0b1011 => self.branch(i, pc),
                0b0100 | 0b0110 | 0b1100 | 0b1110 => self.load_store(i, pc),
                0b0101 | 0b1101 => self.dp_reg(i),
                _ => Step::Unsupported,
            }
        }

        /// Ta sama instrukcja z rejestrami tymczasowymi w wybranych polach.
        fn same(&mut self, i: u32, rm: bool, ra: bool) {
            let mut host = (i & !0x3ff) | (RN << 5) | RD;
            if rm { host = (host & !(31 << 16)) | (RM << 16); }
            if ra { host = (host & !(31 << 10)) | (RA << 10); }
            self.emit(host);
        }

        fn dp_imm(&mut self, i: u32, pc: u64) -> Step {
            let (rd, rn, rm) = (bits(i, 4, 0), bits(i, 9, 5), bits(i, 20, 16));
            match bits(i, 25, 23) {
                0 | 1 => {
                    let imm = sext(((bits(i, 23, 5) << 2) | bits(i, 30, 29)) as u64, 21);
                    let v = if i >> 31 == 1 { (pc & !0xfff).wrapping_add(imm << 12) } else { pc.wrapping_add(imm) };
                    self.imm(RD, v);
                    self.put(RD, rd);
                }
                2 => {
                    let s = bits(i, 29, 29) == 1;
                    self.get_sp(RN, rn);
                    self.same(i, false, false);
                    if s {
                        self.save_flags();
                        self.put(RD, rd)
                    } else {
                        self.put_sp(RD, rd)
                    }
                }
                4 => {
                    let s = bits(i, 30, 29) == 3;
                    self.get(RN, rn);
                    self.same(i, false, false);
                    if s {
                        self.save_flags();
                        self.put(RD, rd)
                    } else {
                        self.put_sp(RD, rd)
                    }
                }
                5 => {
                    if bits(i, 30, 29) == 1 { return Step::Unsupported; }
                    if bits(i, 30, 29) == 3 { self.get(RD, rd); }
                    self.emit((i & !31) | RD);
                    self.put(RD, rd);
                }
                6 => {
                    if bits(i, 30, 29) == 1 { self.get(RD, rd); }
                    self.get(RN, rn);
                    self.same(i, false, false);
                    self.put(RD, rd);
                }
                7 => {
                    self.get(RN, rn);
                    self.get(RM, rm);
                    self.same(i, true, false);
                    self.put(RD, rd);
                }
                _ => return Step::Unsupported,
            }
            Step::Next
        }

        fn dp_reg(&mut self, i: u32) -> Step {
            let (rd, rn, rm, ra) = (bits(i, 4, 0), bits(i, 9, 5), bits(i, 20, 16), bits(i, 14, 10));
            let top = bits(i, 28, 24);
            let group = bits(i, 28, 21);
            if top == 0b01010 {
                self.get(RN, rn);
                self.get(RM, rm);
                let s = bits(i, 30, 29) == 3;
                self.same(i, true, false);
                if s { self.save_flags(); }
                self.put(RD, rd);
            } else if top == 0b01011 {
                let s = bits(i, 29, 29) == 1;
                let ext = bits(i, 21, 21) == 1;
                if ext { self.get_sp(RN, rn) } else { self.get(RN, rn) }
                self.get(RM, rm);
                self.same(i, true, false);
                if s { self.save_flags(); }
                if ext && !s { self.put_sp(RD, rd) } else { self.put(RD, rd) }
            } else if top == 0b11011 {
                self.get(RN, rn);
                self.get(RM, rm);
                // SMULH/UMULH mają w polu Ra same jedynki
                let high = matches!(bits(i, 23, 21), 2 | 6);
                if !high { self.get(RA, ra); }
                self.same(i, true, !high);
                self.put(RD, rd);
            } else if group == 0b1101_0000 {
                self.get(RN, rn);
                self.get(RM, rm);
                self.need_flags();
                self.same(i, true, false);
                if bits(i, 29, 29) == 1 { self.save_flags(); }
                self.put(RD, rd);
            } else if group == 0b1101_0010 {
                let immediate = bits(i, 11, 11) == 1;
                self.get(RN, rn);
                if !immediate { self.get(RM, rm); }
                self.need_flags();
                let mut host = (i & !(31 << 5)) | (RN << 5);
                if !immediate { host = (host & !(31 << 16)) | (RM << 16); }
                self.emit(host);
                self.save_flags();
            } else if group == 0b1101_0100 {
                self.get(RN, rn);
                self.get(RM, rm);
                self.need_flags();
                self.same(i, true, false);
                self.put(RD, rd);
            } else if group == 0b1101_0110 {
                let two = bits(i, 30, 30) == 0;
                if bits(i, 29, 29) == 1 { return Step::Unsupported; }
                self.get(RN, rn);
                if two {
                    self.get(RM, rm);
                } else if rm != 0 {
                    return Step::Unsupported; // instrukcje PAC
                }
                self.same(i, two, false);
                self.put(RD, rd);
            } else {
                return Step::Unsupported;
            }
            Step::Next
        }

        fn branch(&mut self, i: u32, pc: u64) -> Step {
            let rt = bits(i, 4, 0);
            let next = pc + 4;
            if i & 0x7c00_0000 == 0x1400_0000 {
                if i >> 31 == 1 {
                    self.imm(T0, next);
                    self.put(T0, 30);
                }
                self.set_pc(pc.wrapping_add(sext(bits(i, 25, 0) as u64, 26) << 2));
            } else if i & 0xff00_0010 == 0x5400_0000 {
                self.need_flags();
                self.imm(RD, next);
                self.imm(RN, pc.wrapping_add(sext(bits(i, 23, 5) as u64, 19) << 2));
                self.emit(0x9a80_0000 | (RD << 16) | (bits(i, 3, 0) << 12) | (RN << 5) | RD); // csel
                self.str_cpu(RD, offset_of!(Cpu, pc));
            } else if i & 0x7e00_0000 == 0x3400_0000 || i & 0x7e00_0000 == 0x3600_0000 {
                let test_bit = i & 0x7e00_0000 == 0x3600_0000;
                let target = if test_bit {
                    pc.wrapping_add(sext(bits(i, 18, 5) as u64, 14) << 2)
                } else {
                    pc.wrapping_add(sext(bits(i, 23, 5) as u64, 19) << 2)
                };
                self.get(RM, rt);
                self.imm(RD, target);
                // ten sam warunek przeskakuje nad ustawieniem adresu „bez skoku”
                let at = self.code.len();
                self.emit(0);
                self.imm(RD, next);
                let skip = (self.code.len() - at) as u32;
                let offset_mask = if test_bit { 0x3fff << 5 } else { 0x7ffff << 5 };
                self.code[at] = (i & !(offset_mask | 31)) | (skip << 5) | RM;
                self.str_cpu(RD, offset_of!(Cpu, pc));
            } else if i & 0xfe00_0000 == 0xd600_0000 {
                let kind = bits(i, 24, 21) & 7;
                if kind > 2 { return Step::Unsupported; }
                self.get(RN, bits(i, 9, 5));
                if kind == 1 {
                    self.imm(T0, next);
                    self.put(T0, 30);
                }
                self.str_cpu(RN, offset_of!(Cpu, pc));
            } else if i & 0xffff_f01f == 0xd503_201f || i & 0xffff_f000 == 0xd503_3000 {
                return Step::Next; // hinty i bariery
            } else {
                return Step::Unsupported;
            }
            Step::End
        }

        /// Sprawdza adres z `RN` i zostawia adres gospodarza w `T1`.
        fn check(&mut self, pc: u64) {
            self.emit(0xcb02_0000 | (RN << 5) | T0); // sub T0, RN, x2
            let shift = SIZE.trailing_zeros();
            self.emit(0xd340_fc00 | (shift << 16) | (T0 << 5) | T0); // lsr
            self.faults.push((self.code.len(), pc));
            self.emit(0xb500_0000 | T0); // cbnz
            self.emit(0x8b01_0000 | (RN << 5) | T1); // add T1, RN, x1
        }

        /// RN += imm (dowolne 64 bity).
        fn add_offset(&mut self, imm: u64) {
            if imm != 0 {
                self.imm(T0, imm);
                self.emit(0x8b00_0000 | (T0 << 16) | (RN << 5) | RN);
            }
        }

        fn access(&mut self, size: u32, opc: u32, offset: u32, t: u32) {
            self.emit(0x3900_0000 | (size << 30) | (opc << 22) | ((offset >> size) << 10) | (T1 << 5) | t);
        }

        fn load_store(&mut self, i: u32, pc: u64) -> Step {
            let (rt, rn) = (bits(i, 4, 0), bits(i, 9, 5));
            let size = bits(i, 31, 30);
            if bits(i, 26, 26) == 1 { return Step::Unsupported; } // SIMD: interpreter
            // LDAR / STLR (jeden wątek: zwykły dostęp)
            if i & 0x3f00_0000 == 0x0800_0000 {
                if bits(i, 23, 23) != 1 || bits(i, 21, 21) != 0 { return Step::Unsupported; }
                let load = bits(i, 22, 22);
                self.get_sp(RN, rn);
                self.check(pc);
                if load == 0 { self.get(RD, rt); }
                self.access(size, load, 0, RD);
                if load == 1 { self.put(RD, rt); }
                return Step::Next;
            }
            // pary
            if i & 0x3a00_0000 == 0x2800_0000 {
                let mode = bits(i, 24, 23);
                let load = bits(i, 22, 22) == 1;
                let rt2 = bits(i, 14, 10);
                if size == 3 || (size == 1 && !load) { return Step::Unsupported; }
                let scale = 2 + (size >> 1);
                let off = sext(bits(i, 21, 15) as u64, 7) << scale;
                let (sz, opc) = match size { 0 => (2, load as u32), 1 => (2, 2), _ => (3, load as u32) };
                self.get_sp(RN, rn);
                if mode != 1 { self.add_offset(off); }
                self.check(pc);
                if !load {
                    self.get(RD, rt);
                    self.get(RA, rt2);
                }
                self.access(sz, opc, 0, RD);
                self.access(sz, opc, 1 << sz, RA);
                if load {
                    self.put(RD, rt);
                    self.put(RA, rt2);
                }
                if mode == 1 { self.add_offset(off); }
                if mode == 1 || mode == 3 { self.put_sp(RN, rn); }
                return Step::Next;
            }
            if i & 0x3a00_0000 != 0x3800_0000 { return Step::Unsupported; }
            let opc = bits(i, 23, 22);
            if size == 3 && opc >= 2 { return Step::Unsupported; } // PRFM
            let mut post = None;
            let mut writeback = false;
            if bits(i, 24, 24) == 1 {
                self.get_sp(RN, rn);
                self.add_offset((bits(i, 21, 10) as u64) << size);
            } else if bits(i, 21, 21) == 0 {
                let imm = sext(bits(i, 20, 12) as u64, 9);
                let mode = bits(i, 11, 10);
                self.get_sp(RN, rn);
                if mode == 1 { post = Some(imm) } else { self.add_offset(imm) }
                writeback = mode == 1 || mode == 3;
            } else if bits(i, 11, 10) == 2 {
                let shift = if bits(i, 12, 12) == 1 { size } else { 0 };
                self.get_sp(RN, rn);
                self.get(RM, bits(i, 20, 16));
                // add RN, RN, RM, <rozszerzenie> #shift
                self.emit(0x8b20_0000 | (RM << 16) | (bits(i, 15, 13) << 13) | (shift << 10) | (RN << 5) | RN);
            } else {
                return Step::Unsupported;
            }
            self.check(pc);
            if opc == 0 {
                self.get(RD, rt);
                self.access(size, 0, 0, RD);
            } else {
                self.access(size, opc, 0, RD);
                self.put(RD, rt);
            }
            if writeback {
                if let Some(imm) = post { self.add_offset(imm); }
                self.put_sp(RN, rn);
            }
            Step::Next
        }
    }
}
