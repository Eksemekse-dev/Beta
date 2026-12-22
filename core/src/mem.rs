//! Pamięć gościa: jeden ciągły obszar od `BASE`. Każdy dostęp jest sprawdzany,
//! więc program nie może wyjść poza swoją piaskownicę.

pub const BASE: u64 = 0x1_4000_0000;
pub const SIZE: usize = 256 << 20;
pub const KUSER_SHARED_DATA: u64 = 0x7ffe_0000;
pub const BASE32: u64 = 0x0040_0000;

pub struct Mem {
    pub base: u64,
    data: Vec<u8>,
    kuser: [u8; 4096],
    /// Pierwszy błędny adres (sprawdzany po każdej instrukcji).
    pub fault: Option<u64>,
}

impl Mem {
    pub fn new() -> Self {
        Self::new_at(BASE)
    }

    pub fn new_at(base: u64) -> Self {
        let mut kuser = [0u8; 4096];
        // NtMajorVersion = 10, NtMinorVersion = 0, NtBuildNumber = 19045
        kuser[0x26c..0x270].copy_from_slice(&10u32.to_le_bytes());
        kuser[0x270..0x274].copy_from_slice(&0u32.to_le_bytes());
        kuser[0x260..0x264].copy_from_slice(&19045u32.to_le_bytes());
        // NtProductType = WinNt (1)
        kuser[0x264..0x268].copy_from_slice(&1u32.to_le_bytes());
        // NumberOfPhysicalPages (2 GB / 4 KB)
        kuser[0x2e8..0x2ec].copy_from_slice(&0x8_0000u32.to_le_bytes());
        // ActiveProcessorCount = 4
        kuser[0x3c0..0x3c4].copy_from_slice(&4u32.to_le_bytes());
        // zapas: JIT sprawdza tylko adres początkowy dostępu (do 16 bajtów)
        Mem { base, data: vec![0; SIZE + 64], kuser, fault: None }
    }

    /// Adres bloku pamięci w procesie (dla JIT).
    pub fn host_base(&mut self) -> *mut u8 {
        self.data.as_mut_ptr()
    }

    fn off(&mut self, addr: u64, len: usize) -> Option<usize> {
        let o = addr.wrapping_sub(self.base);
        if addr >= self.base && o <= (SIZE - len.min(SIZE)) as u64 && len <= SIZE {
            Some(o as usize)
        } else {
            self.fault.get_or_insert(addr);
            None
        }
    }

    /// Sprawdza bez wywoływania błędu `fault`, czy zakres należy do pamięci gościa.
    #[inline]
    pub fn is_valid_range(&self, addr: u64, len: usize) -> bool {
        if addr >= KUSER_SHARED_DATA && addr.saturating_add(len as u64) <= KUSER_SHARED_DATA + 4096 {
            return true;
        }
        let o = addr.wrapping_sub(self.base);
        addr >= self.base && len <= SIZE && o <= (SIZE - len) as u64
    }

    /// Odczyt bez wywoływania błędu `fault` (do bezpiecznej diagnostyki / IsBad*Ptr).
    #[inline]
    pub fn try_read(&self, addr: u64, n: usize) -> Option<u128> {
        if n > 16 { return None; }
        let mut b = [0u8; 16];
        if addr >= KUSER_SHARED_DATA && addr.saturating_add(n as u64) <= KUSER_SHARED_DATA + 4096 {
            let o = (addr - KUSER_SHARED_DATA) as usize;
            b[..n].copy_from_slice(&self.kuser[o..o + n]);
            return Some(u128::from_le_bytes(b));
        }
        let o = addr.wrapping_sub(self.base);
        if addr >= self.base && n <= SIZE && o <= (SIZE - n) as u64 {
            let oi = o as usize;
            b[..n].copy_from_slice(&self.data[oi..oi + n]);
            Some(u128::from_le_bytes(b))
        } else {
            None
        }
    }

    pub fn try_u8(&self, a: u64) -> Option<u8> { self.try_read(a, 1).map(|v| v as u8) }
    pub fn try_u16(&self, a: u64) -> Option<u16> { self.try_read(a, 2).map(|v| v as u16) }
    pub fn try_u32(&self, a: u64) -> Option<u32> { self.try_read(a, 4).map(|v| v as u32) }
    pub fn try_u64(&self, a: u64) -> Option<u64> { self.try_read(a, 8).map(|v| v as u64) }

    pub fn try_wstr(&self, mut a: u64) -> Option<String> {
        if a == 0 { return None; }
        let mut v = Vec::new();
        while v.len() < 32768 {
            let c = self.try_u16(a)?;
            if c == 0 { break; }
            v.push(c);
            a += 2;
        }
        Some(String::from_utf16_lossy(&v))
    }

    pub fn try_cstr(&self, mut a: u64) -> Option<String> {
        if a == 0 { return None; }
        let mut v = Vec::new();
        while v.len() < 4096 {
            let b = self.try_u8(a)?;
            if b == 0 { break; }
            v.push(b);
            a += 1;
        }
        Some(String::from_utf8_lossy(&v).into_owned())
    }

    pub fn bytes(&mut self, addr: u64, len: usize) -> &[u8] {
        match self.off(addr, len) {
            Some(o) => &self.data[o..o + len],
            None => &[],
        }
    }

    pub fn bytes_mut(&mut self, addr: u64, len: usize) -> Option<&mut [u8]> {
        let o = self.off(addr, len)?;
        Some(&mut self.data[o..o + len])
    }

    pub fn write_bytes(&mut self, addr: u64, b: &[u8]) {
        if let Some(o) = self.off(addr, b.len()) {
            self.data[o..o + b.len()].copy_from_slice(b);
        }
    }

    pub fn fill(&mut self, addr: u64, len: usize, v: u8) {
        if let Some(o) = self.off(addr, len) {
            self.data[o..o + len].fill(v);
        }
    }

    pub fn copy(&mut self, dst: u64, src: u64, len: usize) {
        if let (Some(d), Some(s)) = (self.off(dst, len), self.off(src, len)) {
            self.data.copy_within(s..s + len, d);
        }
    }

    /// Odczyt `n` bajtów (1..=16) jako liczby little-endian.
    #[inline(always)]
    pub fn read(&mut self, addr: u64, n: usize) -> u128 {
        let o = addr.wrapping_sub(self.base);
        if addr >= self.base && n <= SIZE && o <= (SIZE - n) as u64 {
            let oi = o as usize;
            let mut b = [0u8; 16];
            b[..n].copy_from_slice(&self.data[oi..oi + n]);
            return u128::from_le_bytes(b);
        }
        if addr >= KUSER_SHARED_DATA && addr.saturating_add(n as u64) <= KUSER_SHARED_DATA + 4096 {
            let ko = (addr - KUSER_SHARED_DATA) as usize;
            let mut b = [0u8; 16];
            b[..n].copy_from_slice(&self.kuser[ko..ko + n]);
            return u128::from_le_bytes(b);
        }
        self.fault.get_or_insert(addr);
        0
    }

    #[inline(always)]
    pub fn write(&mut self, addr: u64, n: usize, v: u128) {
        let o = addr.wrapping_sub(self.base);
        if addr >= self.base && n <= SIZE && o <= (SIZE - n) as u64 {
            let oi = o as usize;
            self.data[oi..oi + n].copy_from_slice(&v.to_le_bytes()[..n]);
        } else {
            self.fault.get_or_insert(addr);
        }
    }

    pub fn u8(&mut self, a: u64) -> u8 { self.read(a, 1) as u8 }
    pub fn w8(&mut self, a: u64, v: u8) { self.write(a, 1, v as u128) }
    pub fn u16(&mut self, a: u64) -> u16 { self.read(a, 2) as u16 }
    pub fn u32(&mut self, a: u64) -> u32 { self.read(a, 4) as u32 }
    pub fn u64(&mut self, a: u64) -> u64 { self.read(a, 8) as u64 }
    pub fn w16(&mut self, a: u64, v: u16) { self.write(a, 2, v as u128) }
    pub fn w32(&mut self, a: u64, v: u32) { self.write(a, 4, v as u128) }
    pub fn w64(&mut self, a: u64, v: u64) { self.write(a, 8, v as u128) }

    /// Napis UTF-16 zakończony zerem.
    pub fn wstr(&mut self, mut a: u64) -> String {
        let mut v = Vec::new();
        while a != 0 && v.len() < 32768 {
            let c = self.u16(a);
            if c == 0 { break; }
            v.push(c);
            a += 2;
        }
        String::from_utf16_lossy(&v)
    }

    /// Zapisuje napis UTF-16 do bufora o pojemności `cap` znaków; zwraca liczbę znaków bez zera.
    pub fn put_wstr(&mut self, a: u64, s: &str, cap: usize) -> usize {
        if a == 0 || cap == 0 { return 0; }
        let u: Vec<u16> = s.encode_utf16().take(cap - 1).collect();
        for (i, c) in u.iter().enumerate() {
            self.w16(a + 2 * i as u64, *c);
        }
        self.w16(a + 2 * u.len() as u64, 0);
        u.len()
    }
}
