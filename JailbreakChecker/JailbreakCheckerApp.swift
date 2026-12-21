import SwiftUI
import UIKit
import Darwin
import MachO

// MARK: - Model

enum Severity: Int, Comparable {
    case info = 0, low = 1, medium = 2, high = 3, critical = 4
    static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }
    var label: String {
        switch self {
        case .info: return "信息"
        case .low: return "低"
        case .medium: return "中"
        case .high: return "高"
        case .critical: return "确凿"
        }
    }
}

struct Finding: Identifiable {
    let id = UUID()
    let category: String
    let title: String
    let evidence: String
    let reason: String
    let severity: Severity
}

struct CheckResult {
    var findings: [Finding] = []
    var passedChecks: [String] = []
    var score: Int {
        findings.reduce(0) { $0 + [0, 5, 15, 35, 60][$1.severity.rawValue] }
    }
    var verdict: String {
        if findings.contains(where: { $0.severity == .critical }) || score >= 60 {
            return "高度疑似越狱 / 沙盒已被突破"
        } else if score >= 35 {
            return "存在明显越狱风险信号"
        } else if score >= 15 {
            return "存在可疑痕迹（也可能是历史残留）"
        } else if score > 0 {
            return "仅有弱信号"
        }
        return "未检测到越狱信号"
    }
}

// MARK: - Engine

enum JailbreakEngine {

    // -- helpers ------------------------------------------------------------
    /// lstat 不跟随符号链接；区分 ENOENT（不存在）与 EPERM/EACCES（沙盒拒绝）
    enum Probe { case exists, absent, denied(Int32) }
    static func probe(_ path: String) -> Probe {
        var st = stat()
        if lstat(path, &st) == 0 { return .exists }
        let e = errno
        if e == ENOENT || e == ENOTDIR { return .absent }
        return .denied(e)
    }
    static func canOpen(_ path: String) -> Bool {
        let fd = open(path, O_RDONLY)
        if fd >= 0 { close(fd); return true }
        return false
    }

    static func run() -> CheckResult {
        var r = CheckResult()
        checkURLSchemes(&r)
        checkSuspiciousPaths(&r)
        checkPreferencePlists(&r)
        checkCFPrefsProbe(&r)
        checkSandboxWrite(&r)
        checkFork(&r)
        checkDyldImages(&r)
        checkEnvironment(&r)
        checkSymlinks(&r)
        checkMounts(&r)
        checkPorts(&r)
        checkObjCClasses(&r)
        checkDebugger(&r)
        return r
    }

    // -- 1. URL schemes ------------------------------------------------------
    static func checkURLSchemes(_ r: inout CheckResult) {
        let schemes = ["cydia", "sileo", "zbra", "filza", "undecimus", "dopamine",
                       "palera1n", "activator", "trollstore", "installer", "apt"]
        var hit = false
        for s in schemes {
            if let url = URL(string: "\(s)://"), UIApplication.shared.canOpenURL(url) {
                hit = true
                r.findings.append(Finding(
                    category: "URL Scheme", title: "可打开 \(s)://",
                    evidence: "canOpenURL(\"\(s)://\") == true",
                    reason: "系统里注册了越狱工具的 URL Scheme，说明对应 App（商店/文件管理器/越狱工具）已安装。正常 iOS 不会有这些 Scheme。",
                    severity: .high))
            }
        }
        if !hit { r.passedChecks.append("URL Scheme：未发现越狱工具 Scheme") }
    }

    // -- 2. Suspicious paths (rootful + rootless) ----------------------------
    static func checkSuspiciousPaths(_ r: inout CheckResult) {
        let paths: [(String, Severity, String)] = [
            ("/var/jb", .critical, "rootless 越狱（Dopamine/palera1n）的 bootstrap 根目录，正常 iOS 不存在。"),
            ("/var/jb/Applications/Sileo.app", .critical, "rootless 越狱的 Sileo 商店。"),
            ("/var/jb/usr/lib/ellekit.dylib", .critical, "ElleKit 注入框架，rootless 越狱的 tweak 加载器。"),
            ("/var/jb/usr/bin/sshd", .high, "rootless 环境下的 SSH 服务端。"),
            ("/Applications/Cydia.app", .critical, "rootful 越狱的 Cydia 商店。"),
            ("/Applications/Sileo.app", .critical, "rootful 越狱的 Sileo 商店。"),
            ("/Applications/Zebra.app", .critical, "Zebra 越狱商店。"),
            ("/Applications/Filza.app", .high, "Filza 文件管理器（越狱版）。"),
            ("/Library/MobileSubstrate/MobileSubstrate.dylib", .critical, "MobileSubstrate 注入框架。"),
            ("/usr/lib/libsubstitute.dylib", .critical, "Substitute 注入框架。"),
            ("/usr/lib/libhooker.dylib", .critical, "libhooker 注入框架。"),
            ("/usr/sbin/sshd", .high, "SSH 服务端，正常 iOS 不提供。"),
            ("/usr/bin/ssh", .medium, "SSH 客户端，正常 iOS 不提供。"),
            ("/bin/bash", .high, "bash shell，正常 iOS 不提供。"),
            ("/etc/apt", .high, "APT 包管理目录，越狱包管理器痕迹。"),
            ("/private/var/lib/cydia", .high, "Cydia 数据目录。"),
            ("/private/var/lib/apt", .medium, "APT 数据目录。"),
            ("/private/var/stash", .medium, "老越狱 stash 目录。"),
            ("/cores/binpack", .critical, "palera1n rootful 的 binpack。"),
            ("/.bootstrapped", .critical, "越狱 bootstrap 标记文件。"),
            ("/var/mobile/Library/SBSettings", .low, "SBSettings 老插件痕迹，可能是历史残留。"),
            ("/private/var/tmp/cydia.log", .low, "Cydia 日志，可能是历史残留。"),
        ]
        var hit = false
        for (path, sev, why) in paths {
            switch probe(path) {
            case .exists:
                hit = true
                r.findings.append(Finding(
                    category: "特征文件", title: "存在 \(path)",
                    evidence: "lstat(\(path)) 成功\(canOpen(path) ? "，且可打开读取" : "")",
                    reason: why, severity: sev))
            case .absent, .denied:
                break
            }
        }
        if !hit { r.passedChecks.append("特征文件：rootful/rootless 特征路径均未命中") }
    }

    // -- 3. Preferences plists ----------------------------------------------
    static func checkPreferencePlists(_ r: inout CheckResult) {
        let names = [
            "com.saurik.Cydia", "com.opa334.Dopamine", "org.coolstar.SileoStore",
            "xyz.willy.Zebra", "com.tigisoftware.Filza", "com.tigisoftware.Filza000",
            "com.tigisoftware.ADManager", "ws.hbang.Terminal", "wiki.qaq.TrollFools",
            "com.serena.Antoine", "com.samiiau.loader", "pisshill.usprebooter",
            "com.xxtouch.XXTExplorer", "ru.domo.cocoatop64",
            "com.opa334.choicyprefs", "com.opa334.craneprefs", "com.opa334.sandyd",
            "com.spark.snowboardprefs", "kr.xsf1re.vnodebypass",
            "com.ichitaso.otadisablerts", "com.ichitaso.powerselector11", "chaoge.ChargeLimiter", "us.diatr.shshd",
            "me.jjolano.shadow", "me.jjolano.shadow.blacklist",
            "me.jjolano.shadow.apps", "me.jjolano.shadow.apps.compat.tweak",
            "me.jjolano.shadow.apps.lockdown", "me.jjolano.shadow.apps.dlfcn",
        ]
        var hit = false
        for base in ["/var/mobile/Library/Preferences", "/var/root/Library/Preferences"] {
            for name in names {
                let path = "\(base)/\(name).plist"
                if case .exists = probe(path) {
                    hit = true
                    r.findings.append(Finding(
                        category: "偏好设置痕迹", title: "存在 \(name).plist",
                        evidence: "lstat(\(path)) 成功",
                        reason: "正常 iOS 上第三方 App 的偏好存在各自沙盒容器里，\(base) 里只应有系统 plist。出现越狱工具/插件的 plist，说明有进程突破沙盒往这里写过——当前越狱或历史残留。",
                        severity: .medium))
                }
            }
        }
        if !hit { r.passedChecks.append("偏好设置痕迹：已知越狱 plist 清单未命中（沙盒可能拒绝探测，未命中不等于不存在）") }
    }

    // -- 4. cfprefsd suite probe ---------------------------------------------
    static func checkCFPrefsProbe(_ r: inout CheckResult) {
        let names = [
            "com.saurik.Cydia", "com.opa334.Dopamine", "org.coolstar.SileoStore",
            "xyz.willy.Zebra", "com.tigisoftware.Filza", "com.tigisoftware.Filza000",
            "com.tigisoftware.ADManager", "ws.hbang.Terminal", "wiki.qaq.TrollFools",
            "com.serena.Antoine", "com.samiiau.loader", "pisshill.usprebooter",
            "com.xxtouch.XXTExplorer", "ru.domo.cocoatop64",
            "com.opa334.choicyprefs", "com.opa334.craneprefs", "com.opa334.sandyd",
            "com.spark.snowboardprefs", "kr.xsf1re.vnodebypass",
            "com.ichitaso.otadisablerts", "com.ichitaso.powerselector11", "chaoge.ChargeLimiter", "us.diatr.shshd",
            "me.jjolano.shadow", "me.jjolano.shadow.blacklist",
            "me.jjolano.shadow.apps", "me.jjolano.shadow.apps.compat.tweak",
            "me.jjolano.shadow.apps.lockdown", "me.jjolano.shadow.apps.dlfcn",
        ]
        // Probe each domain both as a bundle-id suite and as a full plist path
        // suite; a stock cfprefsd answers neither for jailbreak tools.
        let suites = names + names.map { "/var/mobile/Library/Preferences/\($0)" }
        var hit = false
        for suite in suites {
            let value = CFPreferencesCopyAppValue("enabled" as CFString, suite as CFString)
                ?? CFPreferencesCopyAppValue("isEnabled" as CFString, suite as CFString)
            if value != nil {
                hit = true
                r.findings.append(Finding(
                    category: "cfprefsd 探针", title: "偏好域 \(suite) 有应答",
                    evidence: "CFPreferencesCopyAppValue 对该域返回了值",
                    reason: "正常设备的 cfprefsd 对越狱工具的偏好域应返回空；有应答说明该偏好域真实存在于系统偏好服务中。",
                    severity: .medium))
            }
        }
        if !hit { r.passedChecks.append("cfprefsd 探针：越狱偏好域无应答") }
    }

    // -- 5. Sandbox write -----------------------------------------------------
    static func checkSandboxWrite(_ r: inout CheckResult) {
        let targets = ["/private/jbcheck_test.txt", "/var/mobile/jbcheck_test.txt",
                       "/jbcheck_test.txt", "/var/jb/jbcheck_test.txt"]
        var hit = false
        for path in targets {
            if FileManager.default.createFile(atPath: path, contents: Data("x".utf8)) {
                hit = true
                try? FileManager.default.removeItem(atPath: path)
                r.findings.append(Finding(
                    category: "沙盒逃逸", title: "可写沙盒外路径 \(path)",
                    evidence: "createFile 成功（已删除测试文件）",
                    reason: "正常 App 被沙盒限制，只能写自己容器。能写沙盒外路径说明沙盒已被削弱或绕过，是越狱的直接证据。",
                    severity: .critical))
            }
        }
        if !hit { r.passedChecks.append("沙盒逃逸：沙盒外写入均被拒绝") }
    }

    // -- 6. fork ---------------------------------------------------------------
    static func checkFork(_ r: inout CheckResult) {
        // fork is marked unavailable in the iOS SDK; resolve it at runtime.
        typealias ForkFn = @convention(c) () -> Int32
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "fork") else {
            r.passedChecks.append("沙盒逃逸：fork 符号不可用")
            return
        }
        let forkFn = unsafeBitCast(sym, to: ForkFn.self)
        let pid = forkFn()
        if pid == 0 {
            _exit(0)
        } else if pid > 0 {
            var status: Int32 = 0
            waitpid(pid, &status, 0)
            r.findings.append(Finding(
                category: "沙盒逃逸", title: "fork() 成功",
                evidence: "fork 返回子进程 pid=\(pid)",
                reason: "正常 iOS App 禁止 fork 创建子进程。能 fork 说明沙盒策略已被修改。",
                severity: .critical))
        } else {
            r.passedChecks.append("沙盒逃逸：fork() 被拒绝（errno=\(errno)）")
        }
    }

    // -- 7. dyld injected images ------------------------------------------------
    static func checkDyldImages(_ r: inout CheckResult) {
        let keywords = ["substrate", "substitute", "ellekit", "libhooker", "cycript",
                        "frida", "shadow", "liberty", "choicy", "tweakinject",
                        "rocketbootstrap", "cephei", "unsub", "flyjb", "abypass"]
        var hit = false
        let count = _dyld_image_count()
        for i in 0..<count {
            guard let cname = _dyld_get_image_name(i) else { continue }
            let name = String(cString: cname)
            let lower = name.lowercased()
            if keywords.contains(where: { lower.contains($0) }) {
                hit = true
                r.findings.append(Finding(
                    category: "注入检测", title: "进程内存在注入库",
                    evidence: name,
                    reason: "当前进程加载了注入/隐藏框架的动态库，说明有 tweak 注入进了本 App——设备处于越狱注入环境。",
                    severity: .critical))
            }
        }
        if !hit { r.passedChecks.append("注入检测：进程内未发现注入框架库") }
    }

    // -- 8. Environment ----------------------------------------------------------
    static func checkEnvironment(_ r: inout CheckResult) {
        if let v = getenv("DYLD_INSERT_LIBRARIES") {
            r.findings.append(Finding(
                category: "注入检测", title: "DYLD_INSERT_LIBRARIES 被设置",
                evidence: String(cString: v),
                reason: "通过环境变量注入动态库是越狱/逆向工具的典型手法，正常 App 启动不会有这个变量。",
                severity: .high))
        } else {
            r.passedChecks.append("注入检测：DYLD_INSERT_LIBRARIES 未设置")
        }
    }

    // -- 9. Symlinks ---------------------------------------------------------------
    static func checkSymlinks(_ r: inout CheckResult) {
        var hit = false
        for path in ["/var/jb", "/Applications", "/var/mobile/Library/Preferences"] {
            var st = stat()
            if lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK {
                var buf = [CChar](repeating: 0, count: 1024)
                let n = readlink(path, &buf, buf.count - 1)
                let dest = n > 0 ? String(cString: buf) : "?"
                // /var 本身是系统符号链接；/Applications 在正常系统不是链接
                if path == "/Applications" || path == "/var/jb" {
                    hit = true
                    r.findings.append(Finding(
                        category: "符号链接", title: "\(path) 是符号链接",
                        evidence: "\(path) -> \(dest)",
                        reason: path == "/var/jb"
                            ? "/var/jb 链接到 bootstrap 目录，是 rootless 越狱的标志。"
                            : "正常 iOS 的 /Applications 不是符号链接，老越狱会把它链接到数据分区。",
                        severity: .high))
                }
            }
        }
        if !hit { r.passedChecks.append("符号链接：未发现越狱特征链接") }
    }

    // -- 10. Mounts ------------------------------------------------------------------
    static func checkMounts(_ r: inout CheckResult) {
        var st = statfs()
        if statfs("/", &st) == 0 {
            let flags = st.f_flags
            if flags & UInt32(MNT_RDONLY) == 0 {
                r.findings.append(Finding(
                    category: "文件系统", title: "根文件系统可写",
                    evidence: "statfs(\"/\") 未带 MNT_RDONLY",
                    reason: "正常 iOS 系统卷是只读签名卷（SSV）。根目录可写说明系统卷保护已被解除，常见于 rootful 越狱。",
                    severity: .critical))
            } else {
                r.passedChecks.append("文件系统：根文件系统只读")
            }
        }
    }

    // -- 11. Ports ---------------------------------------------------------------------
    static func checkPorts(_ r: inout CheckResult) {
        let ports: [(UInt16, String)] = [(22, "SSH"), (44, "checkra1n SSH"), (27042, "Frida"), (4444, "Frida/调试")]
        var hit = false
        for (port, name) in ports {
            if tcpConnectable(port: port) {
                hit = true
                r.findings.append(Finding(
                    category: "开放端口", title: "本机端口 \(port) 可连接（\(name)）",
                    evidence: "connect(127.0.0.1:\(port)) 成功",
                    reason: "正常 iOS 不监听 \(port) 端口。\(name) 服务在运行是越狱/逆向环境的强信号。",
                    severity: .high))
            }
        }
        if !hit { r.passedChecks.append("开放端口：22/44/27042/4444 均未监听") }
    }

    static func tcpConnectable(port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        if fd < 0 { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        // 非阻塞 + 短超时，避免卡住
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc == 0 { return true }
        if errno != EINPROGRESS { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        if poll(&pfd, 1, 300) > 0 {
            var err: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
            return err == 0
        }
        return false
    }

    // -- 12. Suspicious ObjC classes ------------------------------------------------------
    static func checkObjCClasses(_ r: inout CheckResult) {
        let classes = ["ShadowRuleset", "UnSub", "Choicy", "Liberty", "FlyJB",
                       "ABypass", "VnodeBypass", "HideJB", "TweakInject"]
        var hit = false
        for name in classes where objc_getClass(name) != nil {
            hit = true
            r.findings.append(Finding(
                category: "注入检测", title: "存在隐藏插件类 \(name)",
                evidence: "objc_getClass(\"\(name)\") != nil",
                reason: "越狱隐藏插件的类被注入到了本进程。装了隐藏插件本身就是越狱证据，且说明它在对本 App 生效。",
                severity: .critical))
        }
        if !hit { r.passedChecks.append("注入检测：未发现隐藏插件类") }
    }

    // -- 13. Debugger ------------------------------------------------------------------------
    static func checkDebugger(_ r: inout CheckResult) {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        if sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0) == 0 {
            if info.kp_proc.p_flag & P_TRACED != 0 {
                r.findings.append(Finding(
                    category: "调试检测", title: "进程正被调试器附加",
                    evidence: "sysctl KERN_PROC 显示 P_TRACED",
                    reason: "有调试器（lldb/Frida 等）附加在本进程上。本身不等于越狱，但属于逆向环境信号。",
                    severity: .low))
                return
            }
        }
        r.passedChecks.append("调试检测：无调试器附加")
    }
}

// MARK: - UI

struct ContentView: View {
    @State private var result: CheckResult? = nil
    @State private var running = false

    var body: some View {
        NavigationView {
            List {
                Section {
                    Button(action: runCheck) {
                        HStack {
                            if running { ProgressView() }
                            Text(running ? "检测中…" : "开始检测").bold()
                        }
                    }
                    .disabled(running)
                    if let r = result {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(r.verdict).font(.headline)
                            Text("风险分：\(r.score)　命中：\(r.findings.count) 项　通过：\(r.passedChecks.count) 项")
                                .font(.subheadline).foregroundColor(.secondary)
                            Text("说明：本工具模拟普通 App 的检测视角。装了隐藏插件时可能测不出；历史残留可能误报。")
                                .font(.caption).foregroundColor(.secondary)
                        }
                        Button("复制完整报告") {
                            UIPasteboard.general.string = reportText(r)
                        }
                    }
                }
                if let r = result, !r.findings.isEmpty {
                    Section(header: Text("命中项与原因")) {
                        ForEach(r.findings.sorted { $0.severity > $1.severity }) { f in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text("[\(f.severity.label)]").bold()
                                        .foregroundColor(color(f.severity))
                                    Text(f.title).bold()
                                }
                                Text("类别：\(f.category)").font(.caption).foregroundColor(.secondary)
                                Text("证据：\(f.evidence)").font(.caption)
                                Text("原因：\(f.reason)").font(.caption).foregroundColor(.secondary)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }
                if let r = result, !r.passedChecks.isEmpty {
                    Section(header: Text("已通过的检查")) {
                        ForEach(r.passedChecks, id: \.self) { line in
                            Text("✓ \(line)").font(.caption)
                        }
                    }
                }
            }
            .navigationTitle("越狱检测")
        }
    }

    func color(_ s: Severity) -> Color {
        switch s {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .low, .info: return .secondary
        }
    }

    func runCheck() {
        running = true
        DispatchQueue.global(qos: .userInitiated).async {
            let r = JailbreakEngine.run()
            DispatchQueue.main.async {
                result = r
                running = false
            }
        }
    }

    func reportText(_ r: CheckResult) -> String {
        var lines = ["越狱检测报告", "结论：\(r.verdict)", "风险分：\(r.score)", ""]
        for f in r.findings.sorted(by: { $0.severity > $1.severity }) {
            lines.append("[\(f.severity.label)][\(f.category)] \(f.title)")
            lines.append("  证据：\(f.evidence)")
            lines.append("  原因：\(f.reason)")
        }
        lines.append("")
        lines.append("已通过：")
        lines.append(contentsOf: r.passedChecks.map { "✓ \($0)" })
        return lines.joined(separator: "\n")
    }
}

@main
struct JailbreakCheckerApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}
