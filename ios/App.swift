import SwiftUI
import UIKit
import UniformTypeIdentifiers
import CoreGraphics

struct ToolbarButton: Identifiable {
    let id: Int
    let text: String
    let enabled: Bool
    let isSeparator: Bool
}

struct ListRow: Identifiable {
    let id: Int
    let cols: [String]
    let isDir: Bool
    let selected: Bool
}

struct MenuNode: Identifiable {
    let id = UUID()
    let path: String
    let cmdId: Int
    let isPopup: Bool
    let isSeparator: Bool
    let enabled: Bool
    let checked: Bool
    let text: String
    var children: [MenuNode] = []
}

struct Control: Identifiable {
    let id: Int
    let kind: String
    let x, y, w, h: CGFloat
    let enabled, visible: Bool
    var text: String
    var checked = false
    var progMin: Double = 0
    var progMax: Double = 100
    var progPos: Double = 0
    var toolbarButtons: [ToolbarButton] = []
    var statusParts: [String] = []
    var listColumns: [String] = []
    var listItems: [ListRow] = []
    var selectedIndex: Int = -1
    var multiline = false
    var readonly = false
}

struct Dialog {
    var title = ""
    var w: CGFloat = 1
    var h: CGFloat = 1
    var isPixels = false
    var hasGdi = false
    var gdiW = 0
    var gdiH = 0
    var controls: [Control] = []
    var menu: [MenuNode] = []

    init(_ raw: String) {
        let lines = raw.split(separator: "\n", omittingEmptySubsequences: true)
        var rawMenus: [(path: String, node: MenuNode)] = []

        for (n, line) in lines.enumerated() {
            let f = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            if n == 0, f.count >= 3 {
                title = f[0]
                w = CGFloat(Double(f[1]) ?? 1)
                h = CGFloat(Double(f[2]) ?? 1)
                if f.count >= 7 {
                    isPixels = f[3] == "1"
                    hasGdi = f[4] == "1"
                    gdiW = Int(f[5]) ?? 0
                    gdiH = Int(f[6]) ?? 0
                }
            } else if f.first == "chk", f.count >= 3, !controls.isEmpty {
                controls[controls.count - 1].checked = f[2] == "1"
            } else if f.first == "prog", f.count >= 5, !controls.isEmpty {
                let idx = controls.count - 1
                controls[idx].progMin = Double(f[2]) ?? 0
                controls[idx].progMax = max(Double(f[3]) ?? 100, controls[idx].progMin + 1)
                controls[idx].progPos = Double(f[4]) ?? 0
            } else if f.first == "tb", f.count >= 6, !controls.isEmpty {
                controls[controls.count - 1].toolbarButtons.append(ToolbarButton(
                    id: Int(f[2]) ?? 0,
                    text: f[5],
                    enabled: f[3] == "1",
                    isSeparator: f[4] == "1"))
            } else if f.first == "sb", f.count >= 3, !controls.isEmpty {
                controls[controls.count - 1].statusParts.append(f[2])
            } else if f.first == "sel", f.count >= 3, !controls.isEmpty {
                controls[controls.count - 1].selectedIndex = Int(f[2]) ?? -1
            } else if f.first == "multi", f.count >= 3, !controls.isEmpty {
                controls[controls.count - 1].multiline = f[2] == "1"
            } else if f.first == "ro", f.count >= 3, !controls.isEmpty {
                controls[controls.count - 1].readonly = f[2] == "1"
            } else if f.first == "col", f.count >= 3, !controls.isEmpty {
                controls[controls.count - 1].listColumns.append(f[2])
            } else if f.first == "item", f.count >= 6, !controls.isEmpty {
                let cols = f[5].split(separator: "\u{1f}", omittingEmptySubsequences: false).map(String.init)
                controls[controls.count - 1].listItems.append(ListRow(
                    id: Int(f[2]) ?? 0,
                    cols: cols,
                    isDir: f[3] == "1",
                    selected: f[4] == "1"))
            } else if f.first == "menu", f.count >= 8 {
                rawMenus.append((f[1], MenuNode(
                    path: f[1],
                    cmdId: Int(f[2]) ?? 0,
                    isPopup: f[3] == "1",
                    isSeparator: f[4] == "1",
                    enabled: f[5] == "1",
                    checked: f[6] == "1",
                    text: f[7])))
            } else if f.count == 9 {
                let v = { (i: Int) in CGFloat(Double(f[i]) ?? 0) }
                let cid = Int(f[0]) ?? 0
                controls.append(Control(
                    id: cid,
                    kind: f[1],
                    x: v(2), y: v(3), w: v(4), h: v(5),
                    enabled: f[6] == "1",
                    visible: f[7] == "1",
                    text: f[8]))
            }
        }
        menu = Dialog.buildMenuTree(rawMenus, prefix: "")
    }

    private static func buildMenuTree(_ flat: [(path: String, node: MenuNode)], prefix: String) -> [MenuNode] {
        var result: [MenuNode] = []
        for entry in flat {
            let parts = entry.path.split(separator: ".").map(String.init)
            let parent = parts.dropLast().joined(separator: ".")
            if parent == prefix {
                var n = entry.node
                if n.isPopup {
                    n.children = buildMenuTree(flat, prefix: entry.path)
                }
                result.append(n)
            }
        }
        return result
    }
}

/// Łączy wątek programu z interfejsem.
final class Session: ObservableObject {
    @Published var dialog: Dialog?
    @Published var gdiImage: CGImage?
    @Published var lines: [String] = []
    @Published var showLog = false
    @Published var running = false
    @Published var box: (title: String, text: String, flags: UInt32)?
    @Published var useJit = Session.env("WINLITE_JIT") == "1" || Session.jitAvailable
    @Published var installed7Zip: URL? = Session.findInstalled7Zip()

    static var jitAvailable: Bool { winlite_jit_available() != 0 }
    static func env(_ key: String) -> String? { ProcessInfo.processInfo.environment[key] }

    private let lock = NSLock()
    private var waiting = false

    private let logQueue = DispatchQueue(label: "dev.eksemekse.winlite.log", qos: .utility)
    private var logHandle: FileHandle?
    private let uiLogLock = NSLock()
    private var pendingLogLines: [String] = []
    private var uiFlushScheduled = false

    private let eventReady = DispatchSemaphore(value: 0)
    private let boxReady = DispatchSemaphore(value: 0)
    private var pendingEvent = "quit"
    private var boxResult: UInt32 = 1
    private var cString: UnsafeMutablePointer<CChar>?
    private var autoSteps = Session.env("WINLITE_AUTO") == "1" ? 1 : 0

    static let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    static var drive: URL { documents.appendingPathComponent("drive_c") }

    static func findInstalled7Zip() -> URL? {
        let candidate = drive.appendingPathComponent("Program Files/7-Zip/7zFM.exe")
        return FileManager.default.fileExists(atPath: candidate.path) ? candidate : nil
    }

    func refreshInstalled() {
        installed7Zip = Session.findInstalled7Zip()
    }

    func start(_ exe: URL, args: String = "", arch: String = "") {
        guard !running else { return }
        running = true
        uiLogLock.lock()
        pendingLogLines.removeAll(keepingCapacity: true)
        uiFlushScheduled = false
        uiLogLock.unlock()
        lines = []
        dialog = nil
        gdiImage = nil
        log("--- Uruchomienie: \(exe.lastPathComponent) ---")
        let jit: Int32 = useJit ? 1 : 0
        let archVal = arch
        let thread = Thread { [self] in
            var callbacks = WinliteCallbacks(
                ctx: Unmanaged.passUnretained(self).toOpaque(),
                log: { ctx, line in Session.from(ctx).log(String(cString: line!)) },
                update: { ctx, d in Session.from(ctx).show(String(cString: d!)) },
                wait_event: { ctx, d in Session.from(ctx).wait(String(cString: d!)) },
                message_box: { ctx, text, caption, flags in
                    Session.from(ctx).ask(String(cString: caption!), String(cString: text!), flags)
                })
            let code = args.withCString { cArgs in
                if archVal.isEmpty {
                    return winlite_run_args(exe.path, Session.drive.path, cArgs, jit, &callbacks)
                }
                return archVal.withCString { cArch in
                    winlite_run_with_arch(exe.path, Session.drive.path, cArgs, cArch, jit, &callbacks)
                }
            }
            log("kod wyjścia \(code)")
            flushLogNow()
            DispatchQueue.main.async {
                self.running = false
                self.dialog = nil
                self.gdiImage = nil
                self.refreshInstalled()
                if code == -1 {
                    self.showLog = true
                }
            }
        }
        thread.stackSize = 8 << 20
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    static func from(_ p: UnsafeMutableRawPointer?) -> Session {
        Unmanaged<Session>.fromOpaque(p!).takeUnretainedValue()
    }

    private func appendFileLog(_ line: String) {
        logQueue.async { [weak self] in
            guard let self = self else { return }
            if self.logHandle == nil {
                let file = Session.documents.appendingPathComponent("winlite.log")
                if !FileManager.default.fileExists(atPath: file.path) {
                    FileManager.default.createFile(atPath: file.path, contents: nil)
                }
                if let h = try? FileHandle(forWritingTo: file) {
                    h.seekToEndOfFile()
                    self.logHandle = h
                }
            }
            if let data = (line + "\n").data(using: .utf8) {
                self.logHandle?.write(data)
            }
        }
    }

    private func flushLogNow() {
        logQueue.sync { [weak self] in
            try? self?.logHandle?.synchronize()
        }
        uiLogLock.lock()
        let batch = pendingLogLines
        pendingLogLines.removeAll(keepingCapacity: true)
        uiFlushScheduled = false
        uiLogLock.unlock()
        if !batch.isEmpty {
            DispatchQueue.main.async {
                self.lines.append(contentsOf: batch)
                if self.lines.count > 1000 {
                    self.lines.removeFirst(self.lines.count - 1000)
                }
            }
        }
    }

    func log(_ line: String) {
        print(line)
        appendFileLog(line)
        uiLogLock.lock()
        pendingLogLines.append(line)
        if pendingLogLines.count > 1000 {
            pendingLogLines.removeFirst(pendingLogLines.count - 1000)
        }
        let shouldSchedule = !uiFlushScheduled
        if shouldSchedule { uiFlushScheduled = true }
        uiLogLock.unlock()
        if shouldSchedule {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.06) { [weak self] in
                guard let self = self else { return }
                self.uiLogLock.lock()
                let batch = self.pendingLogLines
                self.pendingLogLines.removeAll(keepingCapacity: true)
                self.uiFlushScheduled = false
                self.uiLogLock.unlock()
                if !batch.isEmpty {
                    self.lines.append(contentsOf: batch)
                    if self.lines.count > 1000 {
                        self.lines.removeFirst(self.lines.count - 1000)
                    }
                }
            }
        }
    }

    func clearLog() {
        lines = []
    }

    func copyLog() {
        UIPasteboard.general.string = lines.joined(separator: "\n")
    }

    private func fetchGdiImage() -> CGImage? {
        var w: UInt32 = 0
        var h: UInt32 = 0
        let needed = winlite_framebuffer(&w, &h, nil, 0)
        guard needed > 0, w > 0, h > 0, needed == Int(w) * Int(h) * 4 else { return nil }
        var buf = [UInt8](repeating: 0, count: needed)
        let copied = buf.withUnsafeMutableBytes { raw -> Int in
            guard let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return 0 }
            return winlite_framebuffer(&w, &h, ptr, needed)
        }
        guard copied == needed else { return nil }
        let data = Data(buf)
        guard let provider = CGDataProvider(data: data as CFData) else { return nil }
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        return CGImage(
            width: Int(w),
            height: Int(h),
            bitsPerComponent: 8,
            bitsPerPixel: 32,
            bytesPerRow: Int(w) * 4,
            space: colorSpace,
            bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue),
            provider: provider,
            decode: nil,
            shouldInterpolate: false,
            intent: .defaultIntent)
    }

    private func show(_ raw: String) {
        let parsed = Dialog(raw)
        let img = parsed.hasGdi ? fetchGdiImage() : nil
        DispatchQueue.main.async {
            self.dialog = parsed
            self.gdiImage = img
        }
    }

    private func wait(_ raw: String) -> UnsafePointer<CChar>? {
        show(raw)
        var event: String
        if autoSteps == 1 {
            autoSteps = 2
            event = "click\n1"
        } else {
            if autoSteps == 2 { log("WINLITE_DONE") }
            lock.lock()
            waiting = true
            lock.unlock()
            eventReady.wait()
            event = pendingEvent
        }
        free(cString)
        cString = strdup(event)
        return UnsafePointer(cString)
    }

    func send(_ event: String) {
        lock.lock()
        defer { lock.unlock() }
        guard waiting else { return }
        waiting = false
        pendingEvent = event
        eventReady.signal()
    }

    func stop() {
        if box != nil { answer(2) }
        send("quit")
    }

    func click(_ id: Int) {
        let edits = (dialog?.controls ?? []).filter { $0.kind == "edit" }.map { "\($0.id)=\($0.text)" }
        send((["click", "\(id)"] + edits).joined(separator: "\n"))
    }

    func menuCommand(_ id: Int) {
        send("menu\n\(id)")
    }

    func selectItem(_ id: Int, index: Int) {
        send("select\n\(id)\n\(index)")
    }

    func activateItem(_ id: Int, index: Int) {
        send("activate\n\(id)\n\(index)")
    }

    private func ask(_ title: String, _ text: String, _ flags: UInt32) -> UInt32 {
        log("[\(title)] \(text)")
        DispatchQueue.main.async { self.box = (title, text, flags) }
        boxReady.wait()
        return boxResult
    }

    func answer(_ result: UInt32) {
        guard box != nil else { return }
        box = nil
        boxResult = result
        boxReady.signal()
    }
}

struct MenuBarView: View {
    @ObservedObject var session: Session
    let items: [MenuNode]

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 2) {
                ForEach(items) { node in
                    let label = node.text.replacingOccurrences(of: "&", with: "")
                    if node.isPopup {
                        Menu {
                            MenuChildren(session: session, children: node.children)
                        } label: {
                            Text(label)
                                .font(.caption)
                                .foregroundColor(.black)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                        }
                    } else if !node.isSeparator && !label.isEmpty {
                        Button(label) { session.menuCommand(node.cmdId) }
                            .font(.caption)
                            .foregroundColor(.black)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .disabled(!node.enabled)
                    }
                }
            }
            .padding(.horizontal, 4)
        }
        .frame(height: 24)
        .background(Color(white: 0.96))
        .overlay(Divider(), alignment: .bottom)
    }
}

struct MenuChildren: View {
    @ObservedObject var session: Session
    let children: [MenuNode]

    var body: some View {
        ForEach(children) { ch in
            let label = ch.text.replacingOccurrences(of: "&", with: "")
            if ch.isSeparator {
                Divider()
            } else if ch.isPopup {
                Menu(label) { MenuChildren(session: session, children: ch.children) }
            } else {
                Button {
                    session.menuCommand(ch.cmdId)
                } label: {
                    if ch.checked {
                        Label(label, systemImage: "checkmark")
                    } else {
                        Text(label)
                    }
                }
                .disabled(!ch.enabled)
            }
        }
    }
}

/// Renderuje prawdziwe okno utworzone przez `CreateWindowExW` (menu, pasek narzędzi, lista, pasek stanu i bufor GDI32).
struct AppWindowView: View {
    @ObservedObject var session: Session
    let dialog: Dialog
    let size: CGSize

    private var toolbars: [Control] { dialog.controls.filter { $0.visible && $0.kind == "toolbar" && !$0.toolbarButtons.isEmpty } }
    private var combos: [Control] { dialog.controls.filter { $0.visible && $0.kind == "combobox" } }
    private var listViews: [Control] { dialog.controls.filter { $0.visible && $0.kind == "listview" } }
    private var statusBars: [Control] { dialog.controls.filter { $0.visible && $0.kind == "statusbar" } }
    private var hasStructuredChrome: Bool { !toolbars.isEmpty || !listViews.isEmpty || !statusBars.isEmpty || !dialog.menu.isEmpty }

    var body: some View {
        let winW = min(max(dialog.w, 300), max(size.width - 16, 300))
        let winH = min(max(dialog.h, 240), max(size.height - 64, 240))
        VStack(spacing: 0) {
            if !dialog.menu.isEmpty {
                MenuBarView(session: session, items: dialog.menu)
            }
            if !hasStructuredChrome, let img = session.gdiImage {
                // Okno rysowane bezpośrednio przez GDI32 (nieznana aplikacja z własnym WM_PAINT)
                Image(decorative: img, scale: 1.0)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: winW, height: winH)
                    .background(Color.white)
            } else {
                ForEach(toolbars) { tb in
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 4) {
                            ForEach(tb.toolbarButtons) { b in
                                if b.isSeparator {
                                    Divider().frame(height: 18)
                                } else {
                                    Button {
                                        session.click(b.id)
                                    } label: {
                                        Text(b.text.isEmpty ? "#\(b.id)" : b.text)
                                            .font(.system(size: 11, weight: .medium))
                                            .padding(.horizontal, 7)
                                            .padding(.vertical, 4)
                                            .background(Color(white: 0.90))
                                            .border(Color(white: 0.65))
                                    }
                                    .buttonStyle(.plain)
                                    .disabled(!b.enabled)
                                }
                            }
                        }
                        .padding(.horizontal, 6)
                        .padding(.vertical, 4)
                    }
                    .background(Color(white: 0.93))
                    .overlay(Divider(), alignment: .bottom)
                }
                ForEach(combos) { cb in
                    HStack(spacing: 6) {
                        Image(systemName: "folder").font(.caption2).foregroundColor(.secondary)
                        Text(cb.text.isEmpty ? "\\" : cb.text)
                            .font(.caption)
                            .lineLimit(1)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.white)
                    .overlay(Divider(), alignment: .bottom)
                }
                if let lv = listViews.first {
                    ListViewWidget(session: session, control: lv)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if let img = session.gdiImage {
                    Image(decorative: img, scale: 1.0)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(Color.white)
                } else {
                    DialogView(session: session, dialog: dialog, scale: 1.0, canvasSize: CGSize(width: winW, height: winH))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                ForEach(statusBars) { sb in
                    HStack(spacing: 8) {
                        let nonEmpty = sb.statusParts.filter { !$0.isEmpty }
                        Text(nonEmpty.isEmpty ? sb.text : nonEmpty.joined(separator: "  |  "))
                            .font(.caption2)
                            .lineLimit(1)
                        Spacer()
                    }
                    .padding(.horizontal, 8)
                    .frame(height: 22)
                    .background(Color(white: 0.92))
                    .overlay(Divider(), alignment: .top)
                }
            }
        }
        .frame(width: winW, height: winH)
    }
}

struct ListViewWidget: View {
    @ObservedObject var session: Session
    let control: Control

    var body: some View {
        VStack(spacing: 0) {
            if !control.listColumns.isEmpty {
                HStack(spacing: 6) {
                    ForEach(control.listColumns.indices, id: \.self) { i in
                        Text(control.listColumns[i])
                            .font(.caption2.bold())
                            .lineLimit(1)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Color(white: 0.91))
                .overlay(Divider(), alignment: .bottom)
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(control.listItems) { row in
                        Button {
                            session.activateItem(control.id, index: row.id)
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: row.isDir ? "folder.fill" : "doc")
                                    .font(.caption)
                                    .foregroundColor(row.isDir ? Color(red: 0.85, green: 0.65, blue: 0.15) : .secondary)
                                ForEach(row.cols.indices, id: \.self) { ci in
                                    Text(row.cols[ci])
                                        .font(.caption)
                                        .lineLimit(1)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .background(row.selected ? Color.blue.opacity(0.18) : Color.white)
                            .overlay(Divider().opacity(0.4), alignment: .bottom)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .background(Color.white)
        }
    }
}

struct DialogView: View {
    @ObservedObject var session: Session
    let dialog: Dialog
    let scale: CGFloat
    var canvasSize: CGSize? = nil

    init(session: Session, dialog: Dialog, scale: CGFloat, canvasSize: CGSize? = nil) {
        self.session = session
        self.dialog = dialog
        self.scale = scale
        self.canvasSize = canvasSize
    }

    var body: some View {
        let size = canvasSize ?? CGSize(width: max(dialog.w * scale, 160), height: max(dialog.h * scale, 60))
        ZStack(alignment: .topLeading) {
            ForEach(dialog.controls.indices, id: \.self) { i in
                let c = dialog.controls[i]
                if c.visible {
                    let rawW = max(c.w * scale, 12)
                    let rawH = c.kind == "combobox"
                        ? min(max(c.h * scale, 22), max(28, 16 * scale))
                        : max(c.h * scale, 12)
                    control(i, c)
                        .font(.system(size: max(min(7.5 * scale, 15), 10)))
                        .disabled(!c.enabled)
                        .opacity(c.enabled ? 1 : 0.45)
                        .frame(width: rawW, height: rawH, alignment: .leading)
                        .offset(x: max(c.x * scale, 0), y: max(c.y * scale, 0))
                }
            }
        }
        .frame(width: size.width, height: size.height, alignment: .topLeading)
    }

    @ViewBuilder
    private func control(_ i: Int, _ c: Control) -> some View {
        let label = c.text.replacingOccurrences(of: "&", with: "")
        switch c.kind {
        case "button":
            Button { session.click(c.id) } label: { WinButtonLabel(text: label) }
                .buttonStyle(.plain)
        case "checkbox":
            Button { session.click(c.id) } label: {
                HStack(spacing: 4) {
                    Image(systemName: c.checked ? "checkmark.square.fill" : "square")
                    Text(label).lineLimit(1)
                }
            }
            .buttonStyle(.plain)
        case "radio":
            Button { session.click(c.id) } label: {
                HStack(spacing: 4) {
                    Image(systemName: c.checked ? "largecircle.fill.circle" : "circle")
                    Text(label).lineLimit(1)
                }
            }
            .buttonStyle(.plain)
        case "groupbox":
            ZStack(alignment: .topLeading) {
                RoundedRectangle(cornerRadius: 2).stroke(Color(white: 0.7), lineWidth: 1).padding(.top, 5)
                Text(" \(label) ").background(Color(white: 0.94)).padding(.leading, 6)
            }
        case "progress":
            ProgressView(value: min(max(c.progPos, c.progMin), c.progMax), total: c.progMax)
                .progressViewStyle(.linear)
        case "edit":
            if c.readonly && (c.multiline || c.h > 30) {
                ScrollView {
                    Text(c.text)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(4)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.white)
                .border(Color.gray)
            } else if c.multiline {
                TextEditor(text: Binding(
                    get: { session.dialog.flatMap { $0.controls.indices.contains(i) ? $0.controls[i].text : nil } ?? "" },
                    set: { if !c.readonly, session.dialog?.controls.indices.contains(i) == true { session.dialog?.controls[i].text = $0 } }))
                    .padding(2)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color.white)
                    .border(Color.gray)
                    .disableAutocorrection(true)
            } else {
                TextField("", text: Binding(
                    get: { session.dialog.flatMap { $0.controls.indices.contains(i) ? $0.controls[i].text : nil } ?? "" },
                    set: { if !c.readonly, session.dialog?.controls.indices.contains(i) == true { session.dialog?.controls[i].text = $0 } }))
                    .padding(.horizontal, 3)
                    .frame(maxHeight: .infinity)
                    .background(Color.white)
                    .border(Color.gray)
                    .disableAutocorrection(true)
            }
        case "listbox", "treeview":
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 1) {
                    ForEach(c.listItems) { row in
                        let sel = row.selected || row.id == c.selectedIndex
                        Text(row.cols.first ?? "")
                            .lineLimit(1)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 4)
                            .padding(.vertical, 2)
                            .background(sel ? Color.accentColor.opacity(0.22) : Color.clear)
                            .contentShape(Rectangle())
                            .onTapGesture(count: 2) {
                                session.activateItem(c.id, index: row.id)
                            }
                            .onTapGesture {
                                session.selectItem(c.id, index: row.id)
                            }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color.white)
            .border(Color.gray)
        case "combobox":
            Menu {
                ForEach(c.listItems) { row in
                    Button(row.cols.first ?? "") {
                        session.selectItem(c.id, index: row.id)
                    }
                }
            } label: {
                HStack {
                    Text(c.listItems.first(where: { $0.id == c.selectedIndex || $0.selected })?.cols.first ?? label)
                        .lineLimit(1)
                        .foregroundColor(.black)
                    Spacer()
                    Image(systemName: "chevron.down").foregroundColor(.gray)
                }
                .padding(.horizontal, 4)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.white)
                .border(Color.gray)
            }
        case "tab":
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 2) {
                    ForEach(c.listItems) { row in
                        let sel = row.selected || row.id == c.selectedIndex
                        Button {
                            session.selectItem(c.id, index: row.id)
                        } label: {
                            Text(row.cols.first ?? "")
                                .lineLimit(1)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(sel ? Color.white : Color(white: 0.85))
                                .border(Color.gray)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        default:
            Text(label)
        }
    }
}

struct WinButtonLabel: View {
    let text: String
    var body: some View {
        Text(text)
            .lineLimit(1)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(white: 0.88))
            .border(Color(white: 0.55))
    }
}

/// Okno pulpitu z paskiem tytułu, które można przeciągać.
struct DesktopWindow<Content: View>: View {
    let title: String
    var onClose: (() -> Void)?
    @ViewBuilder let content: Content
    @State private var offset = CGSize.zero
    @GestureState private var drag = CGSize.zero

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(title).font(.footnote.bold()).lineLimit(1)
                Spacer(minLength: 8)
                if let close = onClose {
                    Button(action: close) {
                        Image(systemName: "xmark").font(.footnote.bold()).frame(width: 34, height: 28)
                    }
                }
            }
            .padding(.leading, 8)
            .frame(height: 30)
            .background(Color.white)
            .contentShape(Rectangle())
            .gesture(DragGesture(coordinateSpace: .global)
                .updating($drag) { value, state, _ in state = value.translation }
                .onEnded { value in
                    offset.width += value.translation.width
                    offset.height += value.translation.height
                })
            content
        }
        .fixedSize()
        .background(Color(white: 0.94))
        .foregroundColor(.black)
        .border(Color(white: 0.4))
        .shadow(radius: 12)
        .offset(x: offset.width + drag.width, y: offset.height + drag.height)
    }
}

/// Przeglądarka wirtualnego dysku C:.
struct Explorer: View {
    @ObservedObject var session: Session
    let size: CGSize
    @State private var path: [String] = []

    private var folder: URL { path.reduce(Session.drive) { $0.appendingPathComponent($1) } }

    private var items: [(name: String, isDir: Bool)] {
        let urls = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: [.isDirectoryKey])) ?? []
        return urls.map { ($0.lastPathComponent, (try? $0.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true) }
            .sorted { $0.isDir != $1.isDir ? $0.isDir : $0.name.lowercased() < $1.name.lowercased() }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Button { if !path.isEmpty { path.removeLast() } } label: { Image(systemName: "arrow.up") }
                    .disabled(path.isEmpty)
                Text("C:\\" + path.joined(separator: "\\")).font(.caption).lineLimit(1)
            }
            .padding(6)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(items, id: \.name) { item in
                        Button {
                            if item.isDir {
                                path.append(item.name)
                            } else if item.name.lowercased().hasSuffix(".exe") {
                                session.start(folder.appendingPathComponent(item.name))
                            }
                        } label: {
                            Label(item.name, systemImage: item.isDir ? "folder.fill" : (item.name.lowercased().hasSuffix(".exe") ? "app.fill" : "doc"))
                                .font(.footnote)
                                .frame(maxWidth: .infinity, minHeight: 30, alignment: .leading)
                        }
                        .buttonStyle(.plain)
                        .padding(.horizontal, 8)
                    }
                }
            }
            .background(Color.white)
        }
        .frame(width: size.width, height: size.height)
    }
}

struct DesktopIcon: View {
    let name: String
    let symbol: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 4) {
                Image(systemName: symbol).font(.system(size: 34))
                Text(name).font(.caption2).multilineTextAlignment(.center)
            }
            .foregroundColor(.white)
            .shadow(radius: 2)
            .frame(width: 76)
        }
    }
}


struct LogView: View {
    @ObservedObject var session: Session
    let size: CGSize
    @State private var copied = false

    private func lineColor(_ line: String) -> Color {
        if line.hasPrefix("BŁĄD:") || line.hasPrefix("[err]") || line.contains("kod wyjścia -1") || line.hasPrefix("obsługiwane są tylko") {
            return Color(red: 0.78, green: 0.1, blue: 0.1)
        }
        if line.hasPrefix("brak funkcji") || line.contains("-> brak") || line.contains("(nieobsługiwane)") {
            return Color(red: 0.72, green: 0.38, blue: 0.0)
        }
        if line.hasPrefix("[win]") || line.hasPrefix("[dlg]") || line.hasPrefix("[menu]") || line.hasPrefix("[gdi]") || line.hasPrefix("[class]") || line.hasPrefix("[dll]") || line.hasPrefix("[load]") || line.hasPrefix("[proc]") || line.hasPrefix("[exit]") {
            return Color(red: 0.05, green: 0.3, blue: 0.65)
        }
        if line.hasPrefix("zapis:") {
            return Color(white: 0.42)
        }
        return Color(white: 0.1)
    }

    private func isHeader(_ line: String) -> Bool {
        line.hasPrefix("=== WinLite PE") || line.hasPrefix("--- Uruchomienie:")
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Text("\(session.lines.count) linii")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(.secondary)
                Spacer()
                Button(copied ? "Skopiowano" : "Kopiuj") {
                    session.copyLog()
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copied = false
                    }
                }
                .font(.system(size: 11, weight: .medium))
                .disabled(session.lines.isEmpty)
                Button("Wyczyść") {
                    session.clearLog()
                }
                .font(.system(size: 11, weight: .medium))
                .disabled(session.lines.isEmpty)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(Color(white: 0.92))
            Divider()
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        if session.lines.isEmpty {
                            Text("Brak wpisów w dzienniku.")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(.secondary)
                                .padding(.vertical, 4)
                        } else {
                            ForEach(Array(session.lines.enumerated()), id: \.offset) { idx, line in
                                Text(line)
                                    .font(.system(size: 10, weight: isHeader(line) ? .bold : .regular, design: .monospaced))
                                    .foregroundColor(lineColor(line))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .textSelection(.enabled)
                                    .id(idx)
                            }
                        }
                        Color.clear.frame(height: 1).id("log_bottom")
                    }
                    .padding(6)
                }
                .background(Color(white: 0.97))
                .onChange(of: session.lines.count) { _ in
                    proxy.scrollTo("log_bottom", anchor: .bottom)
                }
                .onAppear {
                    proxy.scrollTo("log_bottom", anchor: .bottom)
                }
            }
        }
        .frame(width: size.width, height: size.height)
    }
}

struct Desktop: View {
    @ObservedObject var session: Session
    let program: URL
    let selectedArch: String
    let exit: () -> Void
    @State private var showFiles = false

    private var programLabel: String {
        let lower = program.lastPathComponent.lowercased()
        if lower.hasPrefix("7z") && lower.contains("arm64") {
            return "7-Zip Setup"
        }
        return program.deletingPathExtension().lastPathComponent
    }

    var body: some View {
        VStack(spacing: 0) {
            GeometryReader { geo in
                ZStack(alignment: .topLeading) {
                    LinearGradient(colors: [Color(red: 0.0, green: 0.35, blue: 0.62), Color(red: 0.02, green: 0.55, blue: 0.7)],
                                   startPoint: .topLeading, endPoint: .bottomTrailing)
                    VStack(spacing: 16) {
                        if let fm = session.installed7Zip {
                            DesktopIcon(name: "7-Zip", symbol: "archivebox.fill") { session.start(fm) }
                        }
                        DesktopIcon(name: programLabel, symbol: "shippingbox.fill") { session.start(program, arch: selectedArch) }
                        DesktopIcon(name: "Dysk C:", symbol: "internaldrive.fill") { showFiles = true }
                        DesktopIcon(name: "Dziennik", symbol: "doc.text.fill") { session.showLog = true }
                    }
                    .padding(10)
                    windows(geo.size)
                        .frame(width: geo.size.width, height: geo.size.height)
                }
            }
            .clipped()
            taskbar
        }
        .environment(\.colorScheme, .light)
        .background(Color.black.ignoresSafeArea())
        .onAppear { session.refreshInstalled() }
    }

    @ViewBuilder
    private func windows(_ size: CGSize) -> some View {
        ZStack {
            if showFiles {
                DesktopWindow(title: "Dysk C:", onClose: { showFiles = false }) {
                    Explorer(session: session, size: CGSize(width: min(size.width * 0.9, 420), height: size.height * 0.5))
                }
            }
            if session.showLog {
                DesktopWindow(title: "Dziennik", onClose: { session.showLog = false }) {
                    LogView(session: session, size: CGSize(width: min(size.width * 0.94, 460), height: min(size.height * 0.52, 460)))
                }
            }
            if let d = session.dialog {
                if d.isPixels {
                    DesktopWindow(title: d.title, onClose: { session.send("close") }) {
                        AppWindowView(session: session, dialog: d, size: size)
                    }
                } else {
                    let visControls = d.controls.filter { $0.visible }
                    let ctrlMaxW = visControls.map { $0.x + $0.w }.max() ?? 0
                    let ctrlMaxH = visControls.map { $0.y + ($0.kind == "combobox" ? min($0.h, 20) : $0.h) }.max() ?? 0
                    let baseW = min(max(d.w > 20 ? d.w : 220, ctrlMaxW + 8, 160), 640)
                    let baseH = min(max(d.h > 20 ? d.h : 100, ctrlMaxH + 10, 80), 480)
                    let maxWinW = max(size.width - 24, 240)
                    let maxWinH = max(size.height - 96, 200)
                    let scale = max(min(maxWinW / baseW, maxWinH / baseH, 2.1), 0.7)
                    let canvasW = min(baseW * scale, maxWinW)
                    let canvasH = min(baseH * scale, maxWinH)
                    DesktopWindow(title: d.title, onClose: { session.send("close") }) {
                        DialogView(session: session, dialog: d, scale: scale, canvasSize: CGSize(width: canvasW, height: canvasH))
                            .padding(4)
                    }
                }
            }
            if let box = session.box {
                Color.black.opacity(0.25)
                DesktopWindow(title: box.title) {
                    VStack(spacing: 14) {
                        Text(box.text).font(.footnote).fixedSize(horizontal: false, vertical: true)
                        HStack {
                            if box.flags & 0xf == 4 {
                                boxButton("Tak", 6)
                                boxButton("Nie", 7)
                            } else {
                                boxButton("OK", 1)
                                if box.flags & 0xf == 1 { boxButton("Anuluj", 2) }
                            }
                        }
                    }
                    .padding(14)
                    .frame(width: min(size.width * 0.8, 320))
                }
            }
        }
    }

    private func boxButton(_ title: String, _ result: UInt32) -> some View {
        Button { session.answer(result) } label: {
            WinButtonLabel(text: title).font(.footnote).frame(width: 90, height: 30)
        }
        .buttonStyle(.plain)
    }

    private var taskbar: some View {
        HStack(spacing: 12) {
            Menu {
                Button("Zamknij pulpit") {
                    session.stop()
                    exit()
                }
            } label: {
                Image(systemName: "square.grid.2x2.fill").frame(width: 40, height: 36)
            }
            Text(session.running ? "Program działa" : "Gotowe").font(.caption)
            Spacer()
            Text(session.useJit && Session.jitAvailable ? "JIT" : "interpreter").font(.caption.bold())
            TimelineView(.periodic(from: .now, by: 10)) { context in
                Text(context.date, style: .time).font(.caption)
            }
        }
        .padding(.horizontal, 10)
        .frame(height: 40)
        .foregroundColor(.white)
        .background(Color(white: 0.12))
    }
}

enum WinLiteArchitecture: String, CaseIterable, Identifiable {
    case all = "Wszystkie"
    case x86 = "x86"
    case x64 = "x64"
    case arm64 = "ARM64"
    var id: String { rawValue }
    var cliValue: String {
        switch self {
        case .all: return ""
        case .x86: return "x86"
        case .x64: return "x64"
        case .arm64: return "arm64"
        }
    }
    func matches(_ machine: UInt16?) -> Bool {
        switch self {
        case .all: return true
        case .x86: return machine == 0x014C
        case .x64: return machine == 0x8664
        case .arm64: return machine == 0xAA64
        }
    }
}

struct ContentView: View {
    @StateObject private var session = Session()
    @State private var importing = false
    @State private var selectedTab = 0
    @State private var selectedArchitecture: WinLiteArchitecture = .arm64
    @State private var programArchFilter: WinLiteArchitecture = .all
    @State private var launchError: String?
    @State private var copyingFile = false
    @State private var installedPrograms: [URL] = []

    private var bundled: [URL] { Bundle.main.urls(forResourcesWithExtension: "exe", subdirectory: nil) ?? [] }

    var body: some View {
        Group {
            if let exe = activeProgram {
                Desktop(session: session, program: exe, selectedArch: selectedArchitecture.cliValue) {
                    activeProgram = nil
                    refreshPrograms()
                }
            } else {
                launcher
            }
        }
        .onAppear {
            session.refreshInstalled()
            refreshPrograms()
            if Session.env("WINLITE_AUTO") == "1", let exe = bundled.first { open(exe) }
        }
        .alert("Błąd uruchamiania", isPresented: Binding(
            get: { launchError != nil },
            set: { if !$0 { launchError = nil } }
        )) {
            Button("OK", role: .cancel) { launchError = nil }
        } message: {
            Text(launchError ?? "")
        }
    }

    @State private var activeProgram: URL?

    private func open(_ exe: URL, arch: String = "") {
        activeProgram = exe
        session.start(exe, arch: arch)
    }

    private func refreshPrograms() {
        var roots = [
            Session.drive.appendingPathComponent("Program Files"),
            Session.drive.appendingPathComponent("Program Files (x86)")
        ]
        if let topEntries = try? FileManager.default.contentsOfDirectory(
            at: Session.drive,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) {
            for dir in topEntries {
                let name = dir.lastPathComponent.lowercased()
                if name != "windows" && name != "temp" && name != "program files" && name != "program files (x86)" {
                    roots.append(dir)
                }
            }
        }
        var seen = Set<String>()
        var found: [URL] = []
        for root in roots where FileManager.default.fileExists(atPath: root.path) {
            if let enumerator = FileManager.default.enumerator(
                at: root,
                includingPropertiesForKeys: [.isRegularFileKey],
                options: [.skipsHiddenFiles, .skipsPackageDescendants]
            ) {
                for case let url as URL in enumerator {
                    if url.pathExtension.lowercased() == "exe" {
                        let key = url.standardizedFileURL.path
                        if seen.insert(key).inserted {
                            found.append(url)
                        }
                    }
                }
            }
        }
        installedPrograms = found.sorted {
            $0.lastPathComponent.localizedCaseInsensitiveCompare($1.lastPathComponent) == .orderedAscending
        }
    }

    private func peMachine(_ url: URL) -> UInt16? {
        guard let h = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? h.close() }
        guard let data = try? h.read(upToCount: 4096), data.count >= 64 else { return nil }
        let offset = Int(data[0x3c]) | (Int(data[0x3d]) << 8) |
                     (Int(data[0x3e]) << 16) | (Int(data[0x3f]) << 24)
        guard offset >= 0, offset + 6 <= data.count,
              data[offset] == 0x50, data[offset + 1] == 0x45,
              data[offset + 2] == 0, data[offset + 3] == 0 else { return nil }
        return UInt16(data[offset + 4]) | (UInt16(data[offset + 5]) << 8)
    }

    private var filteredPrograms: [URL] {
        installedPrograms.filter { programArchFilter.matches(peMachine($0)) }
    }

    private var launcher: some View {
        VStack(spacing: 0) {
            HStack {
                Text("WinLite").font(.largeTitle.bold())
                Spacer()
                Toggle("JIT", isOn: $session.useJit)
                    .labelsHidden()
                    .disabled(!Session.jitAvailable)
                Text("JIT").font(.caption)
            }
            .padding(.horizontal)
            .padding(.top, 12)

            Picker("Sekcja", selection: $selectedTab) {
                Text("Instalacje").tag(0)
                Text("Programy").tag(1)
            }
            .pickerStyle(.segmented)
            .padding()

            if selectedTab == 0 {
                installationsTab
            } else {
                programsTab
            }
        }
        .overlay {
            if copyingFile {
                ZStack {
                    Color.black.opacity(0.35).ignoresSafeArea()
                    VStack(spacing: 12) {
                        ProgressView()
                        Text("Kopiowanie instalatora…").font(.subheadline.bold())
                    }
                    .padding(20)
                    .background(Color(.systemBackground))
                    .cornerRadius(12)
                }
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            guard case .success(let url) = result else { return }
            let chosenArch = selectedArchitecture
            let copy = Session.documents.appendingPathComponent(url.lastPathComponent)
            copyingFile = true
            DispatchQueue.global(qos: .userInitiated).async {
                let access = url.startAccessingSecurityScopedResource()
                defer { if access { url.stopAccessingSecurityScopedResource() } }
                if copy.path != url.path {
                    try? FileManager.default.removeItem(at: copy)
                    do {
                        try FileManager.default.copyItem(at: url, to: copy)
                    } catch {
                        DispatchQueue.main.async {
                            copyingFile = false
                            launchError = "Nie udało się skopiować pliku: \(error.localizedDescription)"
                        }
                        return
                    }
                }
                DispatchQueue.main.async {
                    copyingFile = false
                    // Wybrana architektura jest bezwzględna — nie sprawdzamy jej z nagłówkiem PE.
                    open(copy, arch: chosenArch.cliValue)
                }
            }
        }
    }

    private var installationsTab: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Wybierz architekturę instalatora").font(.headline)
            Picker("Architektura", selection: $selectedArchitecture) {
                ForEach([WinLiteArchitecture.x86, .x64, .arm64]) { arch in
                    Text(arch.rawValue).tag(arch)
                }
            }
            .pickerStyle(.segmented)

            Text("Wybrana architektura jest przekazywana bezpośrednio do środowiska instalatora bez sprawdzania ani odrzucania pliku.")
                .font(.footnote)
                .foregroundColor(.secondary)

            Button {
                importing = true
            } label: {
                Label("Wybierz instalator .exe", systemImage: "plus.app")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(session.running || copyingFile)

            ForEach(bundled, id: \.self) { exe in
                Button {
                    open(exe, arch: selectedArchitecture.cliValue)
                } label: {
                    Label(exe.deletingPathExtension().lastPathComponent, systemImage: "shippingbox")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.bordered)
                .disabled(session.running || copyingFile)
            }
            Spacer()
        }
        .padding()
    }

    private var programsTab: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Zainstalowane programy").font(.headline)
            Picker("Architektura", selection: $programArchFilter) {
                ForEach(WinLiteArchitecture.allCases) { arch in
                    Text(arch.rawValue).tag(arch)
                }
            }
            .pickerStyle(.segmented)

            if filteredPrograms.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "app.dashed").font(.largeTitle).foregroundColor(.secondary)
                    Text("Brak programów").font(.headline)
                    Text("Nie znaleziono programów (\(programArchFilter.rawValue)) na dysku C:.")
                        .font(.footnote).foregroundColor(.secondary).multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(filteredPrograms, id: \.self) { exe in
                    Button {
                        open(exe)
                    } label: {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(exe.deletingPathExtension().lastPathComponent)
                                .foregroundColor(.primary)
                            Text(exe.deletingLastPathComponent().path.replacingOccurrences(of: Session.drive.path, with: "C:"))
                                .font(.caption2)
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                    }
                    .disabled(session.running || copyingFile)
                }
                .listStyle(.plain)
            }
            Button {
                refreshPrograms()
                session.refreshInstalled()
            } label: {
                Label("Odśwież listę", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
        }
        .padding(.horizontal)
        .padding(.bottom)
    }
}

@main
struct WinLiteApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}
