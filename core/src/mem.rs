//! Pamięć gościa: jeden ciągły obszar od `BASE`. Każdy dostęp jest sprawdzany,
//! więc program nie może wyjść poza swoją piaskownicę.

pub const BASE: u64 = 0x1_4000_0000;
pub const SIZE: usize = 256 << 20;

pub struct Mem {
    data: Vec<u8>,
    /// Pierwszy błędny adres (sprawdzany po każdej instrukcji).
    pub fault: Option<u64>,
}

impl Mem {
    pub fn new() -> Self {
        // zapas: JIT sprawdza tylko adres początkowy dostępu (do 16 bajtów)
        Mem { data: vec![0; SIZE + 64], fault: None }
    }

    /// Adres bloku pamięci w procesie (dla JIT).
    pub fn host_base(&mut self) -> *mut u8 {
        self.data.as_mut_ptr()
    }

    fn off(&mut self, addr: u64, len: usize) -> Option<usize> {
        let o = addr.wrapping_sub(BASE);
        if addr >= BASE && o <= (SIZE - len.min(SIZE)) as u64 && len <= SIZE {
            Some(o as usize)
        } else {
            self.fault.get_or_insert(addr);
            None
        }
    }

    pub fn bytes(&mut self, addr: u64, len: usize) -> &[u8] {
        match self.off(addr, len) {
            Some(o) => &self.data[o..o + len],
            None => &[],
        }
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
    #[inline]
    pub fn read(&mut self, addr: u64, n: usize) -> u128 {
        let mut b = [0u8; 16];
        if let Some(o) = self.off(addr, n) {
            b[..n].copy_from_slice(&self.data[o..o + n]);
        }
        u128::from_le_bytes(b)
    }

    #[inline]
    pub fn write(&mut self, addr: u64, n: usize, v: u128) {
        if let Some(o) = self.off(addr, n) {
            self.data[o..o + n].copy_from_slice(&v.to_le_bytes()[..n]);
        }
    }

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
