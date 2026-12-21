import SwiftUI
import UniformTypeIdentifiers

struct Control: Identifiable {
    let id: Int
    let kind: String
    let x, y, w, h: CGFloat
    let enabled, visible: Bool
    var text: String
}

struct Dialog {
    var title = ""
    var w: CGFloat = 1
    var h: CGFloat = 1
    var controls: [Control] = []

    init(_ raw: String) {
        let lines = raw.split(separator: "\n", omittingEmptySubsequences: true)
        for (n, line) in lines.enumerated() {
            let f = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            if n == 0, f.count == 3 {
                title = f[0]
                w = CGFloat(Double(f[1]) ?? 1)
                h = CGFloat(Double(f[2]) ?? 1)
            } else if f.count == 9 {
                let v = { (i: Int) in CGFloat(Double(f[i]) ?? 0) }
                controls.append(Control(id: Int(f[0]) ?? 0, kind: f[1], x: v(2), y: v(3), w: v(4), h: v(5),
                                        enabled: f[6] == "1", visible: f[7] == "1", text: f[8]))
            }
        }
    }
}

/// Łączy wątek programu z interfejsem.
final class Session: ObservableObject {
    @Published var dialog: Dialog?
    @Published var lines: [String] = []
    @Published var running = false
    @Published var box: (title: String, text: String, flags: UInt32)?
    @Published var useJit = Session.env("WINLITE_JIT") == "1" || Session.jitAvailable

    static var jitAvailable: Bool { winlite_jit_available() != 0 }
    static func env(_ key: String) -> String? { ProcessInfo.processInfo.environment[key] }

    private let lock = NSLock()
    private var waiting = false

    private let eventReady = DispatchSemaphore(value: 0)
    private let boxReady = DispatchSemaphore(value: 0)
    private var pendingEvent = "quit"
    private var boxResult: UInt32 = 1
    private var cString: UnsafeMutablePointer<CChar>?
    private var autoSteps = Session.env("WINLITE_AUTO") == "1" ? 1 : 0

    static let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    static var drive: URL { documents.appendingPathComponent("drive_c") }

    func start(_ exe: URL) {
        guard !running else { return }
        running = true
        lines = []
        dialog = nil
        let jit: Int32 = useJit ? 1 : 0
        let thread = Thread { [self] in
            var callbacks = WinliteCallbacks(
                ctx: Unmanaged.passUnretained(self).toOpaque(),
                log: { ctx, line in Session.from(ctx).log(String(cString: line!)) },
                update: { ctx, d in Session.from(ctx).show(String(cString: d!)) },
                wait_event: { ctx, d in Session.from(ctx).wait(String(cString: d!)) },
                message_box: { ctx, text, caption, flags in
                    Session.from(ctx).ask(String(cString: caption!), String(cString: text!), flags)
                })
            let code = winlite_run(exe.path, Session.drive.path, jit, &callbacks)
            log("kod wyjścia \(code)")
            DispatchQueue.main.async {
                self.running = false
                self.dialog = nil
            }
        }
        thread.stackSize = 8 << 20
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    static func from(_ p: UnsafeMutableRawPointer?) -> Session {
        Unmanaged<Session>.fromOpaque(p!).takeUnretainedValue()
    }

    func log(_ line: String) {
        print(line)
        let file = Session.documents.appendingPathComponent("winlite.log")
        if !FileManager.default.fileExists(atPath: file.path) {
            FileManager.default.createFile(atPath: file.path, contents: nil)
        }
        if let h = try? FileHandle(forWritingTo: file) {
            h.seekToEndOfFile()
            h.write(Data((line + "\n").utf8))
            h.closeFile()
        }
        DispatchQueue.main.async { self.lines.append(line) }
    }

    private func show(_ raw: String) {
        DispatchQueue.main.async { self.dialog = Dialog(raw) }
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

    /// Przekazuje zdarzenie, tylko jeśli program na nie czeka.
    func send(_ event: String) {
        lock.lock()
        defer { lock.unlock() }
        guard waiting else { return }
        waiting = false
        pendingEvent = event
        eventReady.signal()
    }

    /// Zamyka działający program (przy wychodzeniu z pulpitu).
    func stop() {
        if box != nil { answer(2) }
        send("quit")
    }

    func click(_ id: Int) {
        let edits = (dialog?.controls ?? []).filter { $0.kind == "edit" }.map { "\($0.id)=\($0.text)" }
        send((["click", "\(id)"] + edits).joined(separator: "\n"))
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

struct DialogView: View {
    @ObservedObject var session: Session
    let dialog: Dialog
    let scale: CGFloat

    var body: some View {
        ZStack(alignment: .topLeading) {
            ForEach(dialog.controls.indices, id: \.self) { i in
                let c = dialog.controls[i]
                if c.visible {
                    control(i, c)
                        .font(.system(size: 7 * scale))
                        .disabled(!c.enabled)
                        .opacity(c.enabled ? 1 : 0.45)
                        .frame(width: c.w * scale, height: c.h * scale, alignment: .leading)
                        .offset(x: c.x * scale, y: c.y * scale)
                }
            }
        }
        .frame(width: dialog.w * scale, height: dialog.h * scale, alignment: .topLeading)
    }

    @ViewBuilder
    private func control(_ i: Int, _ c: Control) -> some View {
        let label = c.text.replacingOccurrences(of: "&", with: "")
        switch c.kind {
        case "button":
            Button { session.click(c.id) } label: { WinButtonLabel(text: label) }
                .buttonStyle(.plain)
        case "edit":
            TextField("", text: Binding(
                get: { session.dialog.flatMap { $0.controls.indices.contains(i) ? $0.controls[i].text : nil } ?? "" },
                set: { if session.dialog?.controls.indices.contains(i) == true { session.dialog?.controls[i].text = $0 } }))
                .padding(.horizontal, 3)
                .frame(maxHeight: .infinity)
                .background(Color.white)
                .border(Color.gray)
                .disableAutocorrection(true)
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
                            Label(item.name, systemImage: item.isDir ? "folder.fill" : "doc")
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

struct Desktop: View {
    @ObservedObject var session: Session
    let program: URL
    let exit: () -> Void
    @State private var showFiles = false
    @State private var showLog = false

    var body: some View {
        VStack(spacing: 0) {
            GeometryReader { geo in
                ZStack(alignment: .topLeading) {
                    LinearGradient(colors: [Color(red: 0.0, green: 0.35, blue: 0.62), Color(red: 0.02, green: 0.55, blue: 0.7)],
                                   startPoint: .topLeading, endPoint: .bottomTrailing)
                    VStack(spacing: 16) {
                        DesktopIcon(name: "7-Zip Setup", symbol: "shippingbox.fill") { session.start(program) }
                        DesktopIcon(name: "Dysk C:", symbol: "internaldrive.fill") { showFiles = true }
                        DesktopIcon(name: "Dziennik", symbol: "doc.text.fill") { showLog = true }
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
    }

    @ViewBuilder
    private func windows(_ size: CGSize) -> some View {
        ZStack {
            if showFiles {
                DesktopWindow(title: "Dysk C:", onClose: { showFiles = false }) {
                    Explorer(session: session, size: CGSize(width: min(size.width * 0.9, 420), height: size.height * 0.5))
                }
            }
            if showLog {
                DesktopWindow(title: "Dziennik", onClose: { showLog = false }) {
                    ScrollView {
                        Text(session.lines.suffix(200).joined(separator: "\n"))
                            .font(.system(size: 10, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(6)
                    }
                    .frame(width: min(size.width * 0.9, 420), height: size.height * 0.4)
                }
            }
            if let d = session.dialog {
                let scale = min((size.width - 16) / d.w, (size.height - 40) / d.h, 2.4)
                DesktopWindow(title: d.title, onClose: { session.send("close") }) {
                    DialogView(session: session, dialog: d, scale: scale)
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

struct ContentView: View {
    @StateObject private var session = Session()
    @State private var importing = false
    @State private var program: URL?

    private var bundled: [URL] { Bundle.main.urls(forResourcesWithExtension: "exe", subdirectory: nil) ?? [] }

    var body: some View {
        Group {
            if let exe = program {
                Desktop(session: session, program: exe) { program = nil }
            } else {
                launcher
            }
        }
        .onAppear {
            if Session.env("WINLITE_AUTO") == "1", let exe = bundled.first { open(exe) }
        }
    }

    private func open(_ exe: URL) {
        program = exe
        session.start(exe)
    }

    private var launcher: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("WinLite").font(.largeTitle.bold())
            ForEach(bundled, id: \.self) { exe in
                Button("Zainstaluj 7-Zip") { open(exe) }
                    .buttonStyle(.borderedProminent)
                    .disabled(session.running)
            }
            Button("Wybierz plik .exe (ARM64)…") { importing = true }
                .disabled(session.running)
            Toggle("JIT", isOn: $session.useJit)
                .disabled(!Session.jitAvailable)
            Text(Session.jitAvailable
                 ? "Na iOS 26 włączony debugger może nie wystarczyć. Jeśli aplikacja się zamyka, wyłącz JIT."
                 : "JIT niedostępny: włącz go dla WinLite (np. w StikDebug) i wróć tutaj. Działa interpreter.")
                .font(.footnote)
                .foregroundColor(.secondary)
            Spacer()
        }
        .padding()
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            guard case .success(let url) = result else { return }
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            let copy = Session.documents.appendingPathComponent(url.lastPathComponent)
            if copy.path != url.path {
                try? FileManager.default.removeItem(at: copy)
                try? FileManager.default.copyItem(at: url, to: copy)
            }
            open(copy)
        }
    }
}

@main
struct WinLiteApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}
