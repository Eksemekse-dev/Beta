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

    private let eventReady = DispatchSemaphore(value: 0)
    private let boxReady = DispatchSemaphore(value: 0)
    private var pendingEvent = "quit"
    private var boxResult: UInt32 = 1
    private var cString: UnsafeMutablePointer<CChar>?
    private var autoSteps = ProcessInfo.processInfo.environment["WINLITE_AUTO"] == "1" ? 1 : 0

    static let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    static var drive: URL { documents.appendingPathComponent("drive_c") }

    func start(_ exe: URL) {
        guard !running else { return }
        running = true
        lines = []
        dialog = nil
        let thread = Thread { [self] in
            var callbacks = WinliteCallbacks(
                ctx: Unmanaged.passUnretained(self).toOpaque(),
                log: { ctx, line in Session.from(ctx).log(String(cString: line!)) },
                update: { ctx, d in Session.from(ctx).show(String(cString: d!)) },
                wait_event: { ctx, d in Session.from(ctx).wait(String(cString: d!)) },
                message_box: { ctx, text, caption, flags in
                    Session.from(ctx).ask(String(cString: caption!), String(cString: text!), flags)
                })
            let code = winlite_run(exe.path, Session.drive.path, &callbacks)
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
            eventReady.wait()
            event = pendingEvent
        }
        free(cString)
        cString = strdup(event)
        return UnsafePointer(cString)
    }

    func send(_ event: String) {
        pendingEvent = event
        eventReady.signal()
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
        box = nil
        boxResult = result
        boxReady.signal()
    }
}

struct DialogView: View {
    @ObservedObject var session: Session
    let dialog: Dialog

    var body: some View {
        GeometryReader { geo in
            let s = min(geo.size.width / dialog.w, 2.4)
            ZStack(alignment: .topLeading) {
                ForEach(dialog.controls.indices, id: \.self) { i in
                    let c = dialog.controls[i]
                    if c.visible {
                        control(i, c)
                            .font(.system(size: 7 * s))
                            .disabled(!c.enabled)
                            .frame(width: c.w * s, height: c.h * s, alignment: .leading)
                            .offset(x: c.x * s, y: c.y * s)
                    }
                }
            }
            .frame(width: dialog.w * s, height: dialog.h * s, alignment: .topLeading)
        }
        .aspectRatio(dialog.w / dialog.h, contentMode: .fit)
    }

    @ViewBuilder
    private func control(_ i: Int, _ c: Control) -> some View {
        let label = c.text.replacingOccurrences(of: "&", with: "")
        switch c.kind {
        case "button":
            Button { session.click(c.id) } label: {
                Text(label).frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color.accentColor.opacity(0.15)).cornerRadius(5)
            }
        case "edit":
            TextField("", text: Binding(get: { session.dialog?.controls[i].text ?? "" },
                                        set: { session.dialog?.controls[i].text = $0 }))
                .textFieldStyle(.roundedBorder)
        default:
            Text(label)
        }
    }
}

struct ContentView: View {
    @StateObject private var session = Session()
    @State private var importing = false

    private var bundled: [URL] { Bundle.main.urls(forResourcesWithExtension: "exe", subdirectory: nil) ?? [] }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("WinLite").font(.largeTitle.bold())
            if !session.running {
                ForEach(bundled, id: \.self) { exe in
                    Button("Uruchom \(exe.lastPathComponent)") { session.start(exe) }
                        .buttonStyle(.borderedProminent)
                }
                Button("Wybierz plik .exe (ARM64)…") { importing = true }
            }
            if let d = session.dialog {
                VStack(spacing: 8) {
                    HStack {
                        Text(d.title).font(.headline)
                        Spacer()
                        Button("✕") { session.send("close") }
                    }
                    DialogView(session: session, dialog: d)
                }
                .padding()
                .background(Color(.secondarySystemBackground))
                .cornerRadius(12)
            }
            ScrollView {
                Text(session.lines.suffix(200).joined(separator: "\n"))
                    .font(.system(size: 11, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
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
            session.start(copy)
        }
        .alert(session.box?.title ?? "", isPresented: Binding(get: { session.box != nil }, set: { _ in })) {
            if (session.box?.flags ?? 0) & 0xf == 4 {
                Button("Tak") { session.answer(6) }
                Button("Nie") { session.answer(7) }
            } else {
                Button("OK") { session.answer(1) }
                if (session.box?.flags ?? 0) & 0xf == 1 { Button("Anuluj") { session.answer(2) } }
            }
        } message: {
            Text(session.box?.text ?? "")
        }
        .onAppear {
            if ProcessInfo.processInfo.environment["WINLITE_AUTO"] == "1", let exe = bundled.first {
                session.start(exe)
            }
        }
    }
}

@main
struct WinLiteApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}
