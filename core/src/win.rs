//! Funkcje Windows, o które prosi program. Argumenty w x0..x7, wynik w x0.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use crate::cpu::Cpu;
use crate::jit::Jit;
use crate::mem::{Mem, BASE, SIZE};
use crate::pe::{self, Image, IMPORT_BASE};
use crate::ui::{self, Dialog, Kind};
use crate::{fs, Event, Host};

const HEAP_START: u64 = BASE + (16 << 20);
const HEAP_END: u64 = BASE + SIZE as u64 - (16 << 20);
const STACK_TOP: u64 = BASE + SIZE as u64 - (64 << 10);
const RETURN_SENTINEL: u64 = IMPORT_BASE - 4;
const INVALID: u64 = u64::MAX;
const HWND_DLG: u64 = 0x1_0000;

const ERR_FILE_NOT_FOUND: u32 = 2;
const ERR_ACCESS_DENIED: u32 = 5;
const ERR_NO_MORE_FILES: u32 = 18;
const ERR_ALREADY_EXISTS: u32 = 183;

enum Handle {
    File(File),
    Std,
    Find(VecDeque<(String, bool, u64)>),
}

struct Msg {
    hwnd: u64,
    msg: u32,
    wp: u64,
    lp: u64,
}

pub struct Machine<'a> {
    pub cpu: Cpu,
    pub mem: Mem,
    pub img: Image,
    host: &'a mut dyn Host,
    drive: PathBuf,
    exe_host: PathBuf,
    exe_win: String,
    exit: Option<u32>,
    last_error: u32,
    heap_next: u64,
    free: BTreeMap<u64, Vec<u64>>,
    sizes: HashMap<u64, u64>,
    handles: HashMap<u64, Handle>,
    next_handle: u64,
    tls: Vec<u64>,
    registry: HashMap<String, (u32, Vec<u8>)>,
    reg_keys: HashMap<u64, String>,
    pub dialog: Option<Dialog>,
    dlgproc: u64,
    queue: VecDeque<Msg>,
    static_strings: HashMap<&'static str, u64>,
    depth: u32,
    pub unknown: Vec<String>,
    jit: Option<Jit>,
}

impl<'a> Machine<'a> {
    pub fn new(exe: PathBuf, drive: PathBuf, args: &str, host: &'a mut dyn Host) -> Result<Self, String> {
        let file = std::fs::read(&exe).map_err(|e| format!("nie można otworzyć {}: {e}", exe.display()))?;
        let mut mem = Mem::new();
        let img = pe::load(&file, &mut mem)?;
        std::fs::create_dir_all(drive.join("Temp")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(drive.join("Program Files")).map_err(|e| e.to_string())?;
        let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or("app.exe".into());
        let exe_win = format!("C:\\Temp\\{name}");
        let mut m = Machine {
            cpu: Cpu::new(), mem, img, host, drive, exe_host: exe, exe_win,
            exit: None, last_error: 0, heap_next: HEAP_START, free: BTreeMap::new(), sizes: HashMap::new(),
            handles: HashMap::new(), next_handle: 0x100, tls: vec![0; 1088], registry: HashMap::new(),
            reg_keys: HashMap::new(), dialog: None, dlgproc: 0, queue: VecDeque::new(),
            static_strings: HashMap::new(), depth: 0, unknown: Vec::new(), jit: None,
        };
        for i in 1..=3 {
            m.handles.insert(i, Handle::Std);
        }
        let cmd = format!("\"{}\" {}", m.exe_win, args);
        let cmd = cmd.trim_end();
        let w = m.new_wstr(cmd);
        m.static_strings.insert("cmdw", w);
        let a = m.alloc(cmd.len() as u64 + 1);
        m.mem.write_bytes(a, cmd.as_bytes());
        m.static_strings.insert("cmda", a);
        let env = m.alloc(4);
        m.static_strings.insert("env", env);
        // TEB i PEB
        let teb = m.alloc(0x2000);
        let peb = m.alloc(0x1000);
        let tls_array = m.alloc(0x1000);
        m.mem.w64(teb + 8, STACK_TOP);
        m.mem.w64(teb + 0x10, STACK_TOP - (8 << 20));
        m.mem.w64(teb + 0x30, teb);
        m.mem.w64(teb + 0x40, 1000);
        m.mem.w64(teb + 0x48, 1001);
        m.mem.w64(teb + 0x58, tls_array);
        m.mem.w64(teb + 0x60, peb);
        m.mem.w64(peb + 0x10, BASE);
        // RTL_USER_PROCESS_PARAMETERS (CRT czyta z niej flagi przy wychodzeniu)
        let params = m.alloc(0x1000);
        m.mem.w64(peb + 0x20, params);
        let key = "80000002\\software\\microsoft\\windows\\currentversion\\programfilesdir";
        let value: Vec<u8> = "C:\\Program Files\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        m.registry.insert(key.into(), (1, value));
        m.cpu.x[18] = teb;
        m.cpu.sp = STACK_TOP;
        Ok(m)
    }

    pub fn log_mode(&mut self, jit: bool) {
        self.host.log(if jit { "tryb: JIT" } else { "tryb: interpreter" });
    }

    /// Włącza JIT, jeśli system na to pozwala.
    pub fn enable_jit(&mut self) -> bool {
        self.jit = Jit::new(self.img.size);
        self.jit.is_some()
    }

    /// Uruchamia program od punktu wejścia; zwraca kod wyjścia.
    pub fn run(&mut self) -> Result<u32, String> {
        let peb = self.mem.u64(self.cpu.x[18] + 0x60);
        let r = self.call(self.img.entry, &[peb])?;
        if let Some(j) = &self.jit {
            let line = format!("bloki JIT: {}", j.blocks);
            self.host.log(&line);
        }
        Ok(self.exit.unwrap_or(r as u32))
    }

    /// Wywołuje funkcję programu i czeka na powrót (także dla okien dialogowych).
    fn call(&mut self, addr: u64, args: &[u64]) -> Result<u64, String> {
        self.depth += 1;
        if self.depth > 32 { return Err("zbyt głęboka rekurencja wywołań".into()); }
        let saved = self.cpu.clone();
        self.cpu.x[..args.len()].copy_from_slice(args);
        self.cpu.x[30] = RETURN_SENTINEL;
        self.cpu.sp -= 0x100;
        self.cpu.pc = addr;
        while self.exit.is_none() && self.cpu.pc != RETURN_SENTINEL {
            if self.cpu.pc >= IMPORT_BASE {
                let k = ((self.cpu.pc - IMPORT_BASE) / 4) as usize;
                let name = self.img.imports.get(k).map(|i| i.1.clone()).ok_or("skok w nieznane miejsce")?;
                let ret = self.cpu.x[30];
                let a: [u64; 8] = self.cpu.x[..8].try_into().unwrap();
                let r = self.api(&name, a)?;
                self.cpu.x[0] = r;
                self.cpu.pc = ret;
            } else if !self.jit.as_mut().is_some_and(|j| j.run(&mut self.cpu, &mut self.mem)) {
                self.cpu.step(&mut self.mem)?;
            }
            if let Some(a) = self.mem.fault {
                return Err(format!("błędny dostęp do pamięci: {a:#x} (pc {:#x})", self.cpu.pc));
            }
        }
        let result = self.cpu.x[0];
        let count = self.cpu.count;
        self.cpu = saved;
        self.cpu.count = count;
        self.depth -= 1;
        Ok(result)
    }

    // ---- sterta ----

    fn alloc(&mut self, size: u64) -> u64 {
        if size > 1 << 30 { return 0; }
        let n = (size.max(1) + 15) & !15;
        let n = if n > 4096 { (n + 4095) & !4095 } else { n };
        let p = match self.free.get_mut(&n).and_then(|v| v.pop()) {
            Some(p) => p,
            None => {
                if self.heap_next + n > HEAP_END { return 0; }
                let p = self.heap_next;
                self.heap_next += n;
                p
            }
        };
        self.sizes.insert(p, n);
        self.mem.fill(p, n as usize, 0);
        p
    }

    fn release(&mut self, p: u64) {
        if let Some(n) = self.sizes.remove(&p) {
            self.free.entry(n).or_default().push(p);
        }
    }

    fn realloc(&mut self, p: u64, size: u64) -> u64 {
        let old = self.sizes.get(&p).copied().unwrap_or(0);
        if size <= old { return p; }
        let q = self.alloc(size);
        if q != 0 && p != 0 {
            self.mem.copy(q, p, old as usize);
            self.release(p);
        }
        q
    }

    fn new_wstr(&mut self, s: &str) -> u64 {
        let n = s.encode_utf16().count() + 1;
        let p = self.alloc(2 * n as u64);
        self.mem.put_wstr(p, s, n);
        p
    }

    // ---- pliki ----

    fn path(&mut self, p: u64) -> (String, PathBuf) {
        let s = self.mem.wstr(p);
        let w = fs::normalize(&s, "C:\\Temp");
        let h = if w.eq_ignore_ascii_case(&self.exe_win) { self.exe_host.clone() } else { fs::host_path(&self.drive, &w) };
        (w, h)
    }

    fn add_handle(&mut self, h: Handle) -> u64 {
        self.next_handle += 4;
        self.handles.insert(self.next_handle, h);
        self.next_handle
    }

    fn fail(&mut self, code: u32, ret: u64) -> u64 {
        self.last_error = code;
        ret
    }

    fn io_fail(&mut self, e: std::io::Error, ret: u64) -> u64 {
        let code = match e.kind() {
            std::io::ErrorKind::NotFound => ERR_FILE_NOT_FOUND,
            std::io::ErrorKind::AlreadyExists => ERR_ALREADY_EXISTS,
            _ => ERR_ACCESS_DENIED,
        };
        self.fail(code, ret)
    }

    fn create_file(&mut self, a: [u64; 8]) -> u64 {
        let (win, path) = self.path(a[0]);
        let write = a[1] & (0x4000_0000 | 0x1000_0000) != 0;
        let disposition = a[4] as u32;
        if write && path == self.exe_host { return self.fail(ERR_ACCESS_DENIED, INVALID); }
        let existed = path.exists();
        let mut o = OpenOptions::new();
        o.read(true).write(write);
        match disposition {
            1 => { o.write(true).create_new(true); }
            2 => { o.write(true).create(true).truncate(true); }
            4 => { o.write(true).create(true); }
            5 => { o.write(true).truncate(true); }
            _ => {}
        }
        match o.open(&path) {
            Ok(f) => {
                if write { self.host.log(&format!("zapis: {win}")); }
                self.last_error = if existed && matches!(disposition, 2 | 4) { ERR_ALREADY_EXISTS } else { 0 };
                self.add_handle(Handle::File(f))
            }
            Err(e) => self.io_fail(e, INVALID),
        }
    }

    fn write_handle(&mut self, h: u64, data: &[u8]) -> bool {
        match self.handles.get_mut(&h) {
            Some(Handle::File(f)) => f.write_all(data).is_ok(),
            Some(Handle::Std) => {
                let s = String::from_utf8_lossy(data).into_owned();
                self.host.log(&s);
                true
            }
            _ => false,
        }
    }

    fn seek(&mut self, h: u64, off: i64, method: u64) -> Option<u64> {
        let Some(Handle::File(f)) = self.handles.get_mut(&h) else { return None };
        let from = match method {
            0 => SeekFrom::Start(off as u64),
            1 => SeekFrom::Current(off),
            _ => SeekFrom::End(off),
        };
        f.seek(from).ok()
    }

    fn find_data(&mut self, out: u64, e: (String, bool, u64)) {
        self.mem.fill(out, 592, 0);
        self.mem.w32(out, if e.1 { 0x10 } else { 0x80 });
        self.mem.w32(out + 28, (e.2 >> 32) as u32);
        self.mem.w32(out + 32, e.2 as u32);
        self.mem.put_wstr(out + 44, &e.0, 260);
    }

    fn find_first(&mut self, pattern: u64, out: u64) -> u64 {
        let s = self.mem.wstr(pattern);
        let win = fs::normalize(&s, "C:\\Temp");
        let (dir, pat) = win.rsplit_once('\\').unwrap_or(("C:", "*"));
        let host = fs::host_path(&self.drive, &format!("{dir}\\"));
        let pat = pat.to_lowercase();
        let mut found: VecDeque<_> = std::fs::read_dir(host).into_iter().flatten().flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let meta = e.metadata().ok()?;
                let low = name.to_lowercase();
                let ok = match pat.split_once('*') {
                    Some((a, b)) => pat == "*.*" || (low.starts_with(a) && low.ends_with(b.trim_start_matches('*'))),
                    None => low == pat,
                };
                ok.then(|| (name, meta.is_dir(), meta.len()))
            })
            .collect();
        match found.pop_front() {
            Some(first) => {
                self.find_data(out, first);
                self.add_handle(Handle::Find(found))
            }
            None => self.fail(ERR_FILE_NOT_FOUND, INVALID),
        }
    }

    // ---- okna ----

    fn control(&mut self, id: u64) -> Option<&mut ui::Control> {
        self.dialog.as_mut()?.controls.iter_mut().find(|c| c.id == id as u32)
    }

    fn hwnd_to_id(&self, hwnd: u64) -> Option<u32> {
        let k = hwnd.checked_sub(HWND_DLG + 1)? as usize;
        self.dialog.as_ref()?.controls.get(k).map(|c| c.id)
    }

    fn id_to_hwnd(&self, id: u64) -> u64 {
        self.dialog.as_ref()
            .and_then(|d| d.controls.iter().position(|c| c.id == id as u32))
            .map_or(0, |k| HWND_DLG + 1 + k as u64)
    }

    fn refresh(&mut self) {
        if let Some(d) = &self.dialog { self.host.update(d); }
    }

    fn send(&mut self, hwnd: u64, msg: u32, wp: u64, lp: u64) -> Result<u64, String> {
        if hwnd != HWND_DLG || self.dlgproc == 0 { return Ok(0); }
        let handled = self.call(self.dlgproc, &[hwnd, msg as u64, wp, lp])?;
        // domyślna obsługa WM_CLOSE w oknie dialogowym
        if msg == 0x10 && handled as u32 == 0 {
            self.queue.push_back(Msg { hwnd, msg: 0x111, wp: 2, lp: 0 });
        }
        Ok(handled)
    }

    fn create_dialog(&mut self, a: [u64; 8]) -> Result<u64, String> {
        let Some((addr, _)) = pe::resource(&mut self.mem, self.img.resources, 5, a[1] as u32) else {
            return Ok(0);
        };
        self.dialog = Some(ui::parse_dialog(&mut self.mem, addr));
        self.dlgproc = a[3];
        self.send(HWND_DLG, 0x110, 0, a[4])?;
        self.refresh();
        Ok(HWND_DLG)
    }

    fn write_msg(&mut self, p: u64, m: &Msg) {
        self.mem.fill(p, 48, 0);
        self.mem.w64(p, m.hwnd);
        self.mem.w32(p + 8, m.msg);
        self.mem.w64(p + 16, m.wp);
        self.mem.w64(p + 24, m.lp);
    }

    fn get_message(&mut self, p: u64) -> u64 {
        if self.queue.is_empty() {
            let Some(d) = &self.dialog else { return 0 };
            match self.host.wait_event(d) {
                Event::Click { id, edits } => {
                    for (eid, text) in edits {
                        if let Some(c) = self.control(eid as u64) {
                            if c.kind == Kind::Edit { c.text = text; }
                        }
                    }
                    let lp = self.id_to_hwnd(id as u64);
                    self.queue.push_back(Msg { hwnd: HWND_DLG, msg: 0x111, wp: id as u64, lp });
                }
                Event::Close => self.queue.push_back(Msg { hwnd: HWND_DLG, msg: 0x10, wp: 0, lp: 0 }),
                Event::Quit => {
                    self.exit = Some(1);
                    return 0;
                }
            }
        }
        match self.queue.pop_front() {
            Some(m) if m.msg != 0x12 => {
                self.write_msg(p, &m);
                1
            }
            _ => 0,
        }
    }

    fn message_box(&mut self, text: u64, caption: u64, flags: u64) -> u64 {
        let (t, c) = (self.mem.wstr(text), self.mem.wstr(caption));
        self.host.message_box(&t, &c, flags as u32) as u64
    }

    // ---- rejestr ----

    fn reg_path(&mut self, root: u64, sub: u64) -> String {
        let base = self.reg_keys.get(&root).cloned().unwrap_or_else(|| format!("{:x}", root as u32));
        let sub = self.mem.wstr(sub);
        format!("{base}\\{sub}").to_lowercase()
    }

    fn reg_open(&mut self, path: String, out: u64) -> u64 {
        self.next_handle += 4;
        self.reg_keys.insert(self.next_handle, path);
        self.mem.w64(out, self.next_handle);
        0
    }

    fn api(&mut self, name: &str, a: [u64; 8]) -> Result<u64, String> {
        Ok(match name {
            // ---- proces ----
            "ExitProcess" | "TerminateProcess" => {
                self.exit = Some(if name == "ExitProcess" { a[0] } else { a[1] } as u32);
                0
            }
            "GetCommandLineW" => self.static_strings["cmdw"],
            "GetCommandLineA" => self.static_strings["cmda"],
            "GetEnvironmentStringsW" => self.static_strings["env"],
            "FreeEnvironmentStringsW" => 1,
            "GetStartupInfoW" => {
                self.mem.fill(a[0], 104, 0);
                self.mem.w32(a[0], 104);
                0
            }
            "GetCurrentProcess" => INVALID,
            "GetCurrentProcessId" => 1000,
            "GetCurrentThreadId" => 1001,
            "GetModuleHandleW" => if a[0] == 0 { BASE } else { 0 },
            "GetModuleHandleExW" => {
                self.mem.w64(a[2], BASE);
                1
            }
            "GetModuleFileNameW" => {
                let s = self.exe_win.clone();
                self.mem.put_wstr(a[1], &s, a[2] as u32 as usize) as u64
            }
            "LoadLibraryW" | "LoadLibraryExW" => self.fail(126, 0),
            "GetProcAddress" => self.fail(127, 0),
            "FreeLibrary" => 1,
            "GetLastError" => self.last_error as u64,
            "SetLastError" => {
                self.last_error = a[0] as u32;
                0
            }
            "SetUnhandledExceptionFilter" => 0,
            "IsProcessorFeaturePresent" => 0,
            "IsDebuggerPresent" => 0,
            "RtlUnwindEx" => return Err("program zgłosił wyjątek (SEH nie jest obsługiwany)".into()),
            "GetVersion" => (19045u64 << 16) | 10,
            "VerSetConditionMask" => a[0],
            "VerifyVersionInfoW" => 1,
            "InitializeSListHead" => {
                self.mem.fill(a[0], 16, 0);
                0
            }
            "InitializeCriticalSectionAndSpinCount" | "InitializeCriticalSectionEx" => {
                self.mem.fill(a[0], 40, 0);
                1
            }
            "EnterCriticalSection" | "LeaveCriticalSection" | "DeleteCriticalSection" => 0,
            "TlsAlloc" | "FlsAlloc" => {
                let k = (1..self.tls.len()).find(|&k| self.tls[k] == 0).unwrap_or(0);
                self.tls[k] = INVALID; // zajęte, wartość jeszcze nieustawiona
                k as u64
            }
            "TlsGetValue" | "FlsGetValue" => {
                self.last_error = 0;
                self.tls.get(a[0] as usize).map_or(0, |&v| if v == INVALID { 0 } else { v })
            }
            "TlsSetValue" | "FlsSetValue" => {
                if let Some(s) = self.tls.get_mut(a[0] as usize) { *s = a[1]; }
                1
            }
            "TlsFree" | "FlsFree" => {
                if let Some(s) = self.tls.get_mut(a[0] as usize) { *s = 0; }
                1
            }
            // ---- pamięć ----
            "GetProcessHeap" => 0x5000,
            "HeapAlloc" => self.alloc(a[2]),
            "HeapReAlloc" => self.realloc(a[2], a[3]),
            "HeapFree" => {
                self.release(a[2]);
                1
            }
            "HeapSize" => self.sizes.get(&a[2]).copied().unwrap_or(INVALID),
            "LocalFree" => {
                self.release(a[0]);
                0
            }
            // ---- czas ----
            "QueryPerformanceCounter" => {
                self.mem.w64(a[0], self.cpu.count);
                1
            }
            "GetSystemTimeAsFileTime" => {
                let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                self.mem.w64(a[0], (t.as_nanos() / 100) as u64 + 116_444_736_000_000_000);
                0
            }
            // ---- teksty ----
            "lstrlenW" => self.mem.wstr(a[0]).encode_utf16().count() as u64,
            "lstrcpyW" | "lstrcatW" => {
                let s = self.mem.wstr(a[1]);
                let at = if name == "lstrcatW" { a[0] + 2 * self.mem.wstr(a[0]).encode_utf16().count() as u64 } else { a[0] };
                self.mem.put_wstr(at, &s, 32768);
                a[0]
            }
            "GetACP" | "GetOEMCP" => 65001,
            "GetConsoleOutputCP" => 65001,
            "IsValidCodePage" => 1,
            "GetCPInfo" => {
                self.mem.fill(a[1], 18, 0);
                self.mem.w32(a[1], 4);
                self.mem.write(a[1] + 4, 1, b'?' as u128);
                1
            }
            "MultiByteToWideChar" => {
                let src = self.bytes_arg(a[2], a[3] as i32);
                let wide: Vec<u16> = String::from_utf8_lossy(&src).encode_utf16().collect();
                if a[5] as u32 != 0 {
                    if wide.len() > a[5] as u32 as usize { return Ok(self.fail(122, 0)); }
                    for (i, c) in wide.iter().enumerate() { self.mem.w16(a[4] + 2 * i as u64, *c); }
                }
                wide.len() as u64
            }
            "WideCharToMultiByte" => {
                let src = self.wide_arg(a[2], a[3] as i32);
                let out = String::from_utf16_lossy(&src).into_bytes();
                if a[5] as u32 != 0 {
                    if out.len() > a[5] as u32 as usize { return Ok(self.fail(122, 0)); }
                    self.mem.write_bytes(a[4], &out);
                }
                out.len() as u64
            }
            "LCMapStringW" => {
                let src = self.wide_arg(a[2], a[3] as i32);
                if a[5] as u32 != 0 {
                    for (i, &c) in src.iter().take(a[5] as u32 as usize).enumerate() {
                        let c = match (a[1] & 0x300, u8::try_from(c)) {
                            (0x100, Ok(b)) => b.to_ascii_lowercase() as u16,
                            (0x200, Ok(b)) => b.to_ascii_uppercase() as u16,
                            _ => c,
                        };
                        self.mem.w16(a[4] + 2 * i as u64, c);
                    }
                }
                src.len() as u64
            }
            "GetStringTypeW" => {
                let src = self.wide_arg(a[1], a[2] as i32);
                for (i, &c) in src.iter().enumerate() {
                    let ch = char::from_u32(c as u32).unwrap_or(' ');
                    let mut t = 0u16;
                    if ch.is_uppercase() { t |= 1 | 0x100; }
                    if ch.is_lowercase() { t |= 2 | 0x100; }
                    if ch.is_ascii_digit() { t |= 4; }
                    if ch.is_whitespace() { t |= 8; }
                    if ch.is_ascii_punctuation() { t |= 0x10; }
                    if ch.is_control() { t |= 0x20; }
                    self.mem.w16(a[3] + 2 * i as u64, t);
                }
                1
            }
            "FormatMessageW" => {
                let s = format!("Błąd Windows {}", a[2] as u32);
                if a[0] & 0x100 != 0 {
                    let p = self.new_wstr(&s);
                    self.mem.w64(a[4], p);
                } else {
                    self.mem.put_wstr(a[4], &s, a[5] as u32 as usize);
                }
                s.encode_utf16().count() as u64
            }
            // ---- pliki ----
            "CreateFileW" => self.create_file(a),
            "ReadFile" => {
                let mut buf = vec![0; (a[2] as u32 as usize).min(64 << 20)];
                let n = match self.handles.get_mut(&a[0]) {
                    Some(Handle::File(f)) => f.read(&mut buf),
                    _ => Ok(0),
                };
                match n {
                    Ok(n) => {
                        self.mem.write_bytes(a[1], &buf[..n]);
                        if a[3] != 0 { self.mem.w32(a[3], n as u32); }
                        1
                    }
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "WriteFile" | "WriteConsoleW" => {
                let len = a[2] as u32 as usize;
                let data = if name == "WriteFile" {
                    self.mem.bytes(a[1], len).to_vec()
                } else {
                    String::from_utf16_lossy(&self.wide_arg(a[1], len as i32)).into_bytes()
                };
                let ok = self.write_handle(a[0], &data);
                if a[3] != 0 { self.mem.w32(a[3], if ok { len as u32 } else { 0 }); }
                ok as u64
            }
            "SetFilePointer" => {
                let high = if a[2] != 0 { self.mem.u32(a[2]) as i32 as i64 } else { (a[1] as u32 as i32 as i64) >> 32 };
                match self.seek(a[0], (high << 32) | a[1] as u32 as i64, a[3]) {
                    Some(p) => {
                        if a[2] != 0 { self.mem.w32(a[2], (p >> 32) as u32); }
                        self.last_error = 0;
                        p & 0xffff_ffff
                    }
                    None => self.fail(ERR_ACCESS_DENIED, 0xffff_ffff),
                }
            }
            "SetFilePointerEx" => match self.seek(a[0], a[1] as i64, a[3]) {
                Some(p) => {
                    if a[2] != 0 { self.mem.w64(a[2], p); }
                    1
                }
                None => self.fail(ERR_ACCESS_DENIED, 0),
            },
            "CloseHandle" | "FindClose" => self.handles.remove(&a[0]).is_some() as u64,
            "FlushFileBuffers" => 1,
            "SetFileTime" | "SetFileAttributesW" => 1,
            "GetFileType" => match self.handles.get(&a[0]) {
                Some(Handle::File(_)) => 1,
                _ => 2,
            },
            "GetStdHandle" => match a[0] as u32 as i32 { -10 => 1, -11 => 2, -12 => 3, _ => INVALID },
            "SetStdHandle" => 1,
            "GetConsoleMode" => 0,
            "GetFileAttributesW" => {
                let (_, p) = self.path(a[0]);
                match std::fs::metadata(p) {
                    Ok(m) => if m.is_dir() { 0x10 } else { 0x80 },
                    Err(e) => self.io_fail(e, 0xffff_ffff),
                }
            }
            "CreateDirectoryW" => {
                let (_, p) = self.path(a[0]);
                match std::fs::create_dir(p) {
                    Ok(()) => 1,
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "DeleteFileW" => {
                let (_, p) = self.path(a[0]);
                if p == self.exe_host { return Ok(self.fail(ERR_ACCESS_DENIED, 0)); }
                match std::fs::remove_file(p) {
                    Ok(()) => 1,
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "MoveFileExW" => {
                let (_, from) = self.path(a[0]);
                if a[1] == 0 || from == self.exe_host { return Ok(1); } // usunięcie po restarcie: pomijamy
                let (_, to) = self.path(a[1]);
                match std::fs::rename(from, to) {
                    Ok(()) => 1,
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "FindFirstFileExW" => self.find_first(a[0], a[2]),
            "FindNextFileW" => {
                let next = match self.handles.get_mut(&a[0]) {
                    Some(Handle::Find(q)) => q.pop_front(),
                    _ => None,
                };
                match next {
                    Some(e) => {
                        self.find_data(a[1], e);
                        1
                    }
                    None => self.fail(ERR_NO_MORE_FILES, 0),
                }
            }
            "GetSystemDirectoryW" => self.mem.put_wstr(a[0], "C:\\Windows\\System32", a[1] as u32 as usize) as u64,
            // ---- powłoka i COM ----
            "SHGetFolderPathW" => {
                let s = match a[1] & 0xff {
                    0x26 | 0x2a => "C:\\Program Files",
                    0x02 | 0x17 => "C:\\Users\\Public\\Start Menu\\Programs",
                    _ => "C:\\Users\\Public",
                };
                self.mem.put_wstr(a[4], s, 260);
                0
            }
            "SHBrowseForFolderW" => 0,
            "SHGetPathFromIDListW" => 0,
            "CoInitialize" => 0,
            "CoCreateInstance" => {
                self.mem.w64(a[4], 0);
                0x8004_0154 // REGDB_E_CLASSNOTREG: skróty w menu Start są pomijane
            }
            // ---- rejestr (w pamięci) ----
            "RegOpenKeyExW" => {
                let p = self.reg_path(a[0], a[1]);
                let prefix = format!("{p}\\");
                if self.registry.keys().any(|k| k.starts_with(&prefix)) { self.reg_open(p, a[4]) } else { 2 }
            }
            "RegCreateKeyExW" => {
                let p = self.reg_path(a[0], a[1]);
                self.reg_open(p, a[7])
            }
            "RegSetValueExW" => {
                let key = self.reg_path(a[0], a[1]);
                let data = self.mem.bytes(a[4], (a[5] as u32 as usize).min(1 << 20)).to_vec();
                self.registry.insert(key, (a[3] as u32, data));
                0
            }
            "RegQueryValueExW" => {
                let key = self.reg_path(a[0], a[1]);
                match self.registry.get(&key).cloned() {
                    Some((kind, data)) => {
                        if a[3] != 0 { self.mem.w32(a[3], kind); }
                        let cap = if a[5] != 0 { self.mem.u32(a[5]) as usize } else { 0 };
                        if a[5] != 0 { self.mem.w32(a[5], data.len() as u32); }
                        if a[4] != 0 && data.len() > cap { 234 } else {
                            if a[4] != 0 { self.mem.write_bytes(a[4], &data); }
                            0
                        }
                    }
                    None => 2,
                }
            }
            "RegCloseKey" => 0,
            "OpenProcessToken" => {
                self.mem.w64(a[2], 0x200);
                1
            }
            "LookupPrivilegeValueW" | "AdjustTokenPrivileges" => 1,
            // ---- okna ----
            "CreateDialogParamW" => self.create_dialog(a)?,
            "DestroyWindow" => {
                if a[0] == HWND_DLG {
                    self.dialog = None;
                    self.queue.clear();
                }
                1
            }
            "GetDlgItem" => self.id_to_hwnd(a[1]),
            "SetDlgItemTextW" => {
                let s = self.mem.wstr(a[2]);
                if let Some(c) = self.control(a[1]) { c.text = s; }
                self.refresh();
                1
            }
            "GetDlgItemTextW" => {
                let s = self.control(a[1]).map(|c| c.text.clone()).unwrap_or_default();
                self.mem.put_wstr(a[2], &s, a[3] as u32 as usize) as u64
            }
            "SetWindowTextW" => {
                let s = self.mem.wstr(a[1]);
                if a[0] == HWND_DLG {
                    if let Some(d) = self.dialog.as_mut() { d.title = s; }
                } else if let Some(id) = self.hwnd_to_id(a[0]) {
                    if let Some(c) = self.control(id as u64) { c.text = s; }
                }
                self.refresh();
                1
            }
            "EnableWindow" | "ShowWindow" => {
                if let Some(id) = self.hwnd_to_id(a[0]) {
                    if let Some(c) = self.control(id as u64) {
                        if name == "EnableWindow" { c.enabled = a[1] != 0 } else { c.visible = a[1] != 0 }
                    }
                    self.refresh();
                }
                0
            }
            "SendMessageW" => self.send(a[0], a[1] as u32, a[2], a[3])?,
            "GetMessageW" => self.get_message(a[0]),
            "PeekMessageW" => 0,
            "IsDialogMessageW" => 0,
            "TranslateMessage" => 0,
            "DispatchMessageW" => {
                let (hwnd, msg) = (self.mem.u64(a[0]), self.mem.u32(a[0] + 8));
                let (wp, lp) = (self.mem.u64(a[0] + 16), self.mem.u64(a[0] + 24));
                self.send(hwnd, msg, wp, lp)?
            }
            "MessageBoxW" => self.message_box(a[1], a[2], a[3]),
            "LoadIconW" => 1,
            "ExitWindowsEx" => 1,
            _ => {
                if !self.unknown.iter().any(|u| u == name) {
                    self.host.log(&format!("brak funkcji: {name}"));
                    self.unknown.push(name.into());
                }
                0
            }
        })
    }

    fn bytes_arg(&mut self, p: u64, len: i32) -> Vec<u8> {
        if len >= 0 { return self.mem.bytes(p, len as usize).to_vec(); }
        let mut v = Vec::new();
        while v.len() < 65536 {
            let c = self.mem.read(p + v.len() as u64, 1) as u8;
            v.push(c);
            if c == 0 { break; }
        }
        v
    }

    fn wide_arg(&mut self, p: u64, len: i32) -> Vec<u16> {
        if len >= 0 {
            return (0..(len as u64).min(1 << 20)).map(|i| self.mem.u16(p + 2 * i)).collect();
        }
        let mut v = Vec::new();
        while v.len() < 65536 {
            let c = self.mem.u16(p + 2 * v.len() as u64);
            v.push(c);
            if c == 0 { break; }
        }
        v
    }
}
