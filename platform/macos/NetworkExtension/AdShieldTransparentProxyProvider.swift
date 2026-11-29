import Darwin
import Foundation
import Network
import NetworkExtension
import ObjectiveC.runtime
import Security
import SystemConfiguration
import os.log

/// XPC protocol exposed by the macOS `NETransparentProxyProvider` System Extension over its
/// `NEMachServiceName` Mach service to the verified Main App and Helper Daemon.
@objc(AdShieldNetExtXpcProtocol)
protocol AdShieldNetExtXpcProtocol {
    func ping(reply: @escaping (Bool, String) -> Void)
    func applyConfigJson(_ cfgJson: String, hostCtxJson: String, reply: @escaping (Bool, String?) -> Void)
    func reloadSnapshot(atPath stagedPath: String, reply: @escaping (Bool, String?) -> Void)
    func installIntermediateCa(
        _ intermediateDer: Data,
        rootDer: Data,
        keyPkcs8Der: Data,
        ttlSecs: UInt64,
        reply: @escaping (Bool, String?) -> Void
    )
    func stopProtection(reply: @escaping (Bool) -> Void)
}

private struct ComputedNeRuleSetDTO: Decodable {
    let included: [NeNetworkRuleSpecDTO]
    let excluded: [NeNetworkRuleSpecDTO]
    let excluded_domains: [String]
}

private struct ReconfigPlanDTO: Decodable {
    let udp_epoch: UInt64
    let close_active_udp_flows: Bool
    let ne_rules: ComputedNeRuleSetDTO
}

private struct NeNetworkRuleSpecDTO: Decodable {
    let cidr: String
    let port: UInt16?
    let `protocol`: String
    let applies_to_loopback: Bool
    let label: String
}

/// Thin Swift `NETransparentProxyProvider` shell statically linked against `libadshield_netext_ffi.a`.
///
/// Key architectural invariants:
/// - Overrides BOTH TCP (`handleNewFlow(_:)`) AND UDP (`handleNewUDPFlow` for macOS 15+ and
///   macOS 13/14 legacy APIs via `handleNewFlow`) with per-datagram routing for unconnected UDP flows.
/// - Stores container artifacts in `.userDomainMask` inside the SysExt's own sandbox container
///   (writable under `com.apple.security.app-sandbox`, zero main UI dependency at boot).
/// - Guards EVERY FFI call against `stopProxy` teardown via `engineLock` + `engineStopping` +
///   `engineInFlightGroup` so `adshield_netext_destroy` never frees `NetExtEngine` while any
///   concurrent queue holds an in-flight pointer.
/// - Validates XPC callers via `audit_token_t` -> `SecCodeCopyGuestWithAttributes` checking
///   `Team ID + exact Signing ID allowlist + CS_RUNTIME` (zero `CFBundleVersion` lock-in).
final class AdShieldTransparentProxyProvider: NETransparentProxyProvider, NSXPCListenerDelegate, AdShieldNetExtXpcProtocol {
    private let log = OSLog(subsystem: "com.adshield.app.network-extension", category: "proxy")
    private let engineLock = NSLock()
    private var engine: OpaquePointer?
    private var engineStopping: Bool = false
    private var engineInFlightCount: Int = 0
    private let engineInFlightGroup = DispatchGroup()

    private var xpcListener: NSXPCListener?
    private var dynamicStore: SCDynamicStore?

    private let dnsQueue = DispatchQueue(label: "com.adshield.app.netext.dns", attributes: .concurrent)
    private let tcpWriteQueue = DispatchQueue(label: "com.adshield.app.netext.tcp.write", attributes: .concurrent)
    private let tcpReadQueue = DispatchQueue(label: "com.adshield.app.netext.tcp.read", attributes: .concurrent)
    private let udpRelayQueue = DispatchQueue(label: "com.adshield.app.netext.udp.relay", attributes: .concurrent)
    private let h3ReadQueue = DispatchQueue(label: "com.adshield.app.netext.h3.read", attributes: .concurrent)
    private let scStoreQueue = DispatchQueue(label: "com.adshield.app.netext.scstore")

    private let flowRegistryLock = NSLock()
    private var activeTcpSlots: Int = 0
    private var activeTcpSessions: [ObjectIdentifier: (NEAppProxyTCPFlow, TcpFlowBridgeState)] = [:]
    private let maxConcurrentTcpFlows: Int = 512
    private var activeUdpBridges: [ObjectIdentifier: UdpFlowBridge] = [:]

    private static let csRuntimeFlag: UInt32 = 0x0001_0000
    private static let allowedXpcSigningIds: Set<String> = [
        "com.adshield.app",
        "com.adshield.app.helper",
    ]

    override func startProxy(
        options: [String: Any]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let containerURL = resolveSandboxContainerURL()
        try? FileManager.default.createDirectory(
            at: containerURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        let created = containerURL.path.withCString { adshield_netext_create($0) }
        guard let created else {
            os_log("Failed to initialize Rust NetExtEngine at %{public}@", log: log, type: .error, containerURL.path)
            completionHandler(NSError(domain: "com.adshield.app.netext", code: 1))
            return
        }

        engineLock.lock()
        engine = created
        engineStopping = false
        engineLock.unlock()

        startXpcListener()
        startSCDynamicStoreObserver()
        applyInitialNetworkSettings(completionHandler: completionHandler)
    }

    override func stopProxy(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        if let store = dynamicStore {
            SCDynamicStoreSetDispatchQueue(store, nil)
            dynamicStore = nil
        }
        xpcListener?.invalidate()
        xpcListener = nil

        // 1. Prevent any new FFI calls from entering `withEngine`.
        engineLock.lock()
        engineStopping = true
        engineLock.unlock()

        // 2. Actively close all TCP & UDP/H3 bridges so any blocked Rust readers
        // (`read_tcp_server_bytes` / `read_h3_server_datagram`) wake immediately via `close_tx`.
        closeAllTcpSessions()
        closeAllUdpBridges()

        // 3. Wait asynchronously off the main queue for ALL in-flight FFI calls across every queue
        // (`dnsQueue`, `tcpReadQueue`, `tcpWriteQueue`, `h3ReadQueue`, XPC, `scStoreQueue`) to exit
        // before freeing `Box<NetExtEngine>` via `adshield_netext_destroy`.
        drainAndDestroyEngine(completionHandler: completionHandler)
    }

    private func drainAndDestroyEngine(completionHandler: @escaping () -> Void) {
        engineInFlightGroup.notify(queue: DispatchQueue.global(qos: .userInitiated)) { [weak self] in
            guard let self else {
                completionHandler()
                return
            }
            self.engineLock.lock()
            if self.engineInFlightCount > 0 {
                // Another teardown call (`withEngineForTeardown`) entered after the previous
                // group drain scheduled this notification. Re-arm until count == 0 under `engineLock`.
                self.engineLock.unlock()
                self.drainAndDestroyEngine(completionHandler: completionHandler)
                return
            }
            let eng = self.engine
            self.engine = nil
            self.engineLock.unlock()

            if let eng {
                adshield_netext_destroy(eng)
            }
            completionHandler()
        }
    }

    private func isEngineActive() -> Bool {
        engineLock.lock()
        defer { engineLock.unlock() }
        return !engineStopping && engine != nil
    }

    /// Executes `body` with a guaranteed-live `NetExtEngine` pointer, tracking the call inside
    /// `engineInFlightCount` + `engineInFlightGroup` under `engineLock` so `stopProxy` will
    /// NEVER destroy `engine` while `body` is running.
    @discardableResult
    private func withEngine<T>(_ body: (OpaquePointer) -> T) -> T? {
        engineLock.lock()
        guard !engineStopping, let eng = engine else {
            engineLock.unlock()
            return nil
        }
        engineInFlightCount += 1
        engineInFlightGroup.enter()
        engineLock.unlock()
        defer {
            engineLock.lock()
            engineInFlightCount -= 1
            engineInFlightGroup.leave()
            engineLock.unlock()
        }
        return body(eng)
    }

    /// Teardown-only variant used strictly for `adshield_netext_close_tcp_flow` /
    /// `adshield_netext_close_h3_session`, permitted while `engineStopping == true` (before
    /// `drainAndDestroyEngine` observes `engineInFlightCount == 0` under `engineLock` and frees `engine`).
    private func withEngineForTeardown(_ body: (OpaquePointer) -> Void) {
        engineLock.lock()
        guard let eng = engine else {
            engineLock.unlock()
            return
        }
        engineInFlightCount += 1
        engineInFlightGroup.enter()
        engineLock.unlock()
        defer {
            engineLock.lock()
            engineInFlightCount -= 1
            engineInFlightGroup.leave()
            engineLock.unlock()
        }
        body(eng)
    }

    /// Resolves a writable container path strictly inside the sandboxed SysExt's own container
    /// (`.userDomainMask` Application Support — NOT `.localDomainMask` `/Library/Application Support`,
    /// which is read-only under `com.apple.security.app-sandbox`).
    private func resolveSandboxContainerURL() -> URL {
        if let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first {
            return appSupport.appendingPathComponent("com.adshield.app.netext", isDirectory: true)
        }
        return FileManager.default.temporaryDirectory
            .appendingPathComponent("com.adshield.app.netext", isDirectory: true)
    }

    // MARK: - XPC Control Listener (Main App & Helper Daemon -> SysExt)

    private func startXpcListener() {
        let neDict = Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any]
        guard let machName = neDict?["NEMachServiceName"] as? String,
              !machName.isEmpty,
              !machName.contains("$(")
        else {
            os_log("Skipping XPC listener: NEMachServiceName missing or unresolved", log: log, type: .info)
            return
        }
        let listener = NSXPCListener(machServiceName: machName)
        listener.delegate = self
        listener.resume()
        xpcListener = listener
        os_log("Listening on XPC MachService %{public}@", log: log, type: .info, machName)
    }

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
        guard verifyXpcCaller(connection: newConnection) else {
            os_log("Rejected unauthorized XPC caller pid=%d", log: log, type: .fault, newConnection.processIdentifier)
            return false
        }
        newConnection.exportedInterface = NSXPCInterface(with: AdShieldNetExtXpcProtocol.self)
        newConnection.exportedObject = self
        newConnection.resume()
        return true
    }

    private func verifyXpcCaller(connection: NSXPCConnection) -> Bool {
        guard let selfTeam = currentProcessTeamIdentifier(), !selfTeam.isEmpty else {
            return false
        }
        var guestCode: SecCode?
        let attrs: NSMutableDictionary = [:]
        if connection.responds(to: NSSelectorFromString("auditToken")),
           let tokenValue = connection.value(forKey: "auditToken") as? NSValue
        {
            var token = audit_token_t()
            tokenValue.getValue(&token, size: MemoryLayout<audit_token_t>.size)
            let tokenData = withUnsafeBytes(of: token) { Data($0) }
            attrs[kSecGuestAttributeAudit as String] = tokenData
        } else {
            attrs[kSecGuestAttributePid as String] = NSNumber(value: connection.processIdentifier)
        }

        let guestStatus = SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, SecCSFlags(), &guestCode)
        guard guestStatus == errSecSuccess, let guest = guestCode else {
            return false
        }

        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(guest, SecCSFlags(), &staticCode) == errSecSuccess,
              let sCode = staticCode
        else {
            return false
        }

        var infoCF: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(sCode, infoFlags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any]
        else {
            return false
        }

        let callerTeam = info[kSecCodeInfoTeamIdentifier as String] as? String ?? ""
        let callerSigningId = info[kSecCodeInfoIdentifier as String] as? String ?? ""
        let csFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0

        return callerTeam == selfTeam
            && Self.allowedXpcSigningIds.contains(callerSigningId)
            && (csFlags & Self.csRuntimeFlag) != 0
    }

    private func currentProcessTeamIdentifier() -> String? {
        var selfCode: SecCode?
        guard SecCodeCopySelf(SecCSFlags(), &selfCode) == errSecSuccess,
              let code = selfCode
        else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, SecCSFlags(), &staticCode) == errSecSuccess,
              let sCode = staticCode
        else {
            return nil
        }
        var infoCF: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(sCode, infoFlags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any]
        else {
            return nil
        }
        return info[kSecCodeInfoTeamIdentifier as String] as? String
    }

    func ping(reply: @escaping (Bool, String) -> Void) {
        let ready = isEngineActive()
        reply(ready, ready ? "ready" : "stopped")
    }

    func applyConfigJson(
        _ cfgJson: String,
        hostCtxJson: String,
        reply: @escaping (Bool, String?) -> Void
    ) {
        let effectiveHostCtx = hostCtxJson.isEmpty ? queryHostNetworkContextJson() : hostCtxJson
        let planStr: String? = withEngine { eng in
            let planPtr: UnsafeMutablePointer<CChar>? = cfgJson.withCString { cfgPtr in
                effectiveHostCtx.withCString { hostPtr in
                    adshield_netext_apply_config_json(eng, cfgPtr, hostPtr)
                }
            }
            guard let planPtr else { return nil }
            let result = String(cString: planPtr)
            adshield_netext_string_free(planPtr)
            return result
        } ?? nil

        guard let planStr else {
            reply(false, "NetExtEngine unavailable or failed to apply ServiceConfig JSON")
            return
        }

        if let data = planStr.data(using: .utf8),
           let plan = try? JSONDecoder().decode(ReconfigPlanDTO.self, from: data)
        {
            if plan.close_active_udp_flows {
                closeAllUdpBridges()
            }
            applyComputedNeRules(plan.ne_rules) { err in
                reply(err == nil, err?.localizedDescription)
            }
        } else {
            reply(true, nil)
        }
    }

    func reloadSnapshot(atPath stagedPath: String, reply: @escaping (Bool, String?) -> Void) {
        guard let rc = withEngine({ eng in
            stagedPath.withCString { adshield_netext_reload_snapshot(eng, $0) }
        }) else {
            reply(false, "NetExtEngine not initialized")
            return
        }
        if rc == 0 {
            reply(true, nil)
        } else {
            reply(false, "Snapshot verification or reload failed")
        }
    }

    func installIntermediateCa(
        _ intermediateDer: Data,
        rootDer: Data,
        keyPkcs8Der: Data,
        ttlSecs: UInt64,
        reply: @escaping (Bool, String?) -> Void
    ) {
        guard let rc: Int32 = withEngine({ eng in
            intermediateDer.withUnsafeBytes { interRaw in
                rootDer.withUnsafeBytes { rootRaw in
                    keyPkcs8Der.withUnsafeBytes { keyRaw in
                        adshield_netext_install_intermediate_ca(
                            eng,
                            interRaw.bindMemory(to: UInt8.self).baseAddress,
                            intermediateDer.count,
                            rootRaw.bindMemory(to: UInt8.self).baseAddress,
                            rootDer.count,
                            keyRaw.bindMemory(to: UInt8.self).baseAddress,
                            keyPkcs8Der.count,
                            ttlSecs
                        )
                    }
                }
            }
        }) else {
            reply(false, "NetExtEngine not initialized")
            return
        }
        if rc == 0 {
            reply(true, nil)
        } else {
            reply(false, "Failed to install intermediate CA material")
        }
    }

    func stopProtection(reply: @escaping (Bool) -> Void) {
        closeAllTcpSessions()
        closeAllUdpBridges()
        setTunnelNetworkSettings(nil) { _ in
            reply(true)
        }
    }

    // MARK: - TCP Entry Point (Gate 0 -> Gate 1 -> Gate 2)

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if let udpFlow = flow as? NEAppProxyUDPFlow {
            if #available(macOS 15.0, *) {
                return startUdpFlowPump(udpFlow)
            } else {
                return startLegacyUdpFlowPump(udpFlow)
            }
        }
        guard let tcpFlow = flow as? NEAppProxyTCPFlow else {
            return false
        }
        guard let (remoteHost, remotePort) = extractTcpRemoteEndpoint(from: tcpFlow) else {
            return false
        }

        let (bundleId, execPath, pid) = extractProcessIdentity(from: flow.metaData)
        guard let decisionInt: Int = withEngine({ eng in
            Int(remoteHost.withCString { ipPtr in
                (bundleId ?? "").withCString { bidPtr in
                    (execPath ?? "").withCString { pathPtr in
                        adshield_netext_evaluate_tcp_flow(
                            eng,
                            ipPtr,
                            remotePort,
                            bundleId == nil ? nil : bidPtr,
                            execPath == nil ? nil : pathPtr,
                            pid
                        )
                    }
                }
            })
        }) else {
            return false
        }

        switch decisionInt {
        case Int(ADSHIELD_FLOW_BYPASS_NATIVE):
            return false
        case Int(ADSHIELD_FLOW_BLOCK_RESET), Int(ADSHIELD_FLOW_NULL_IP_RESET):
            openFlow(tcpFlow) { _ in
                tcpFlow.closeReadWithError(NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED)))
                tcpFlow.closeWriteWithError(NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED)))
            }
            return true
        case Int(ADSHIELD_FLOW_INTERCEPT_DNS):
            pumpTcpDnsFlow(tcpFlow)
            return true
        case Int(ADSHIELD_FLOW_INTERCEPT_PROXY):
            guard tryAcquireTcpFlowSlot() else {
                os_log("TCP flow concurrency cap reached; bypassing flow to %{public}@:%u", log: log, type: .default, remoteHost, remotePort)
                return false
            }
            pumpTcpProxyFlow(
                tcpFlow,
                remoteHost: remoteHost,
                remotePort: remotePort,
                appName: bundleId
            )
            return true
        default:
            return false
        }
    }

    private func tryAcquireTcpFlowSlot() -> Bool {
        flowRegistryLock.lock()
        defer { flowRegistryLock.unlock() }
        guard activeTcpSlots < maxConcurrentTcpFlows else {
            return false
        }
        activeTcpSlots += 1
        return true
    }

    private func releaseTcpFlowSlot() {
        flowRegistryLock.lock()
        if activeTcpSlots > 0 {
            activeTcpSlots -= 1
        }
        flowRegistryLock.unlock()
    }

    private func registerTcpSession(_ tcpFlow: NEAppProxyTCPFlow, state: TcpFlowBridgeState) {
        flowRegistryLock.lock()
        activeTcpSessions[ObjectIdentifier(state)] = (tcpFlow, state)
        flowRegistryLock.unlock()
    }

    private func unregisterTcpSession(_ state: TcpFlowBridgeState) {
        flowRegistryLock.lock()
        activeTcpSessions.removeValue(forKey: ObjectIdentifier(state))
        flowRegistryLock.unlock()
    }

    private func closeAllTcpSessions() {
        flowRegistryLock.lock()
        let sessions = Array(activeTcpSessions.values)
        activeTcpSessions.removeAll()
        flowRegistryLock.unlock()

        for (tcpFlow, state) in sessions {
            abortTcpFlow(tcpFlow, state: state, error: nil)
        }
    }

    // MARK: - Bidirectional TCP Proxy Bridge (256 KiB Bounded Window, Split Read/Write)

    private final class TcpFlowBridgeState {
        private let lock = NSLock()
        let flowId: UInt64
        private var clientReadDone = false
        private var serverWriteDone = false
        private var rustClosed = false
        private var slotReleased = false

        init(flowId: UInt64) {
            self.flowId = flowId
        }

        var isClosed: Bool {
            lock.lock()
            defer { lock.unlock() }
            return rustClosed
        }

        func markClientReadDone() -> (shouldCloseRust: Bool, shouldReleaseSlot: Bool) {
            lock.lock()
            defer { lock.unlock() }
            clientReadDone = true
            return finalizeIfBothDoneLocked()
        }

        func markServerWriteDone() -> (shouldCloseRust: Bool, shouldReleaseSlot: Bool) {
            lock.lock()
            defer { lock.unlock() }
            serverWriteDone = true
            return finalizeIfBothDoneLocked()
        }

        func forceClose() -> (shouldCloseRust: Bool, shouldReleaseSlot: Bool) {
            lock.lock()
            defer { lock.unlock() }
            clientReadDone = true
            serverWriteDone = true
            return finalizeIfBothDoneLocked()
        }

        private func finalizeIfBothDoneLocked() -> (Bool, Bool) {
            guard clientReadDone && serverWriteDone else {
                return (false, false)
            }
            let closeRust = !rustClosed
            rustClosed = true
            let releaseSlot = !slotReleased
            slotReleased = true
            return (closeRust, releaseSlot)
        }
    }

    private func pumpTcpProxyFlow(
        _ tcpFlow: NEAppProxyTCPFlow,
        remoteHost: String,
        remotePort: UInt16,
        appName: String?
    ) {
        openFlow(tcpFlow) { [weak self] error in
            guard let self else { return }
            guard error == nil else {
                tcpFlow.closeReadWithError(error)
                tcpFlow.closeWriteWithError(error)
                self.releaseTcpFlowSlot()
                return
            }

            let flowId: UInt64 = self.withEngine { eng in
                remoteHost.withCString { hostPtr in
                    (appName ?? "").withCString { appPtr in
                        adshield_netext_open_tcp_flow(
                            eng,
                            hostPtr,
                            remotePort,
                            appName == nil ? nil : appPtr
                        )
                    }
                }
            } ?? 0
            guard flowId != 0 else {
                let err = NSError(domain: "com.adshield.app.netext", code: 2)
                tcpFlow.closeReadWithError(err)
                tcpFlow.closeWriteWithError(err)
                self.releaseTcpFlowSlot()
                return
            }

            let state = TcpFlowBridgeState(flowId: flowId)
            self.registerTcpSession(tcpFlow, state: state)
            if !self.isEngineActive() {
                self.abortTcpFlow(tcpFlow, state: state, error: nil)
                return
            }
            self.pumpTcpClientToRust(tcpFlow: tcpFlow, state: state)
            self.pumpTcpRustToClient(tcpFlow: tcpFlow, state: state)
        }
    }

    private func finalizeTcpFlow(
        _ state: TcpFlowBridgeState,
        _ decision: (shouldCloseRust: Bool, shouldReleaseSlot: Bool)
    ) {
        if decision.shouldCloseRust {
            unregisterTcpSession(state)
            withEngineForTeardown { eng in
                adshield_netext_close_tcp_flow(eng, state.flowId)
            }
        }
        if decision.shouldReleaseSlot {
            releaseTcpFlowSlot()
        }
    }

    private func abortTcpFlow(_ tcpFlow: NEAppProxyTCPFlow, state: TcpFlowBridgeState, error: Error?) {
        let decision = state.forceClose()
        finalizeTcpFlow(state, decision)
        tcpFlow.closeReadWithError(error)
        tcpFlow.closeWriteWithError(error)
    }

    private func pumpTcpClientToRust(tcpFlow: NEAppProxyTCPFlow, state: TcpFlowBridgeState) {
        if state.isClosed || !isEngineActive() { return }
        tcpFlow.readData { [weak self] data, readErr in
            guard let self else { return }
            if let readErr {
                self.abortTcpFlow(tcpFlow, state: state, error: readErr)
                return
            }
            guard let data, !data.isEmpty else {
                // Clean client FIN (half-close): signal EOF to Rust write half while allowing
                // server->client response bytes to finish draining!
                self.tcpWriteQueue.async { [weak self] in
                    guard let self else { return }
                    _ = self.withEngine { eng in
                        adshield_netext_finish_tcp_client_write(eng, state.flowId)
                    }
                    tcpFlow.closeReadWithError(nil)
                    let decision = state.markClientReadDone()
                    self.finalizeTcpFlow(state, decision)
                }
                return
            }

            self.tcpWriteQueue.async { [weak self] in
                guard let self else { return }
                let rc: Int32 = self.withEngine { eng in
                    data.withUnsafeBytes { rawBuf in
                        adshield_netext_push_tcp_client_bytes(
                            eng,
                            state.flowId,
                            rawBuf.bindMemory(to: UInt8.self).baseAddress,
                            data.count
                        )
                    }
                } ?? -1
                if rc == 0 && !state.isClosed {
                    self.pumpTcpClientToRust(tcpFlow: tcpFlow, state: state)
                } else {
                    self.abortTcpFlow(tcpFlow, state: state, error: nil)
                }
            }
        }
    }

    private func pumpTcpRustToClient(tcpFlow: NEAppProxyTCPFlow, state: TcpFlowBridgeState) {
        tcpReadQueue.async { [weak self] in
            guard let self else { return }
            var buf = [UInt8](repeating: 0, count: 32 * 1024)
            while !state.isClosed {
                guard let n: Int64 = self.withEngine({ eng in
                    adshield_netext_read_tcp_server_bytes(eng, state.flowId, &buf, buf.count, 5000)
                }) else {
                    self.abortTcpFlow(tcpFlow, state: state, error: nil)
                    return
                }
                if n == Int64(ADSHIELD_IO_TIMEOUT) {
                    continue
                }
                if n == Int64(ADSHIELD_IO_EOF) {
                    tcpFlow.closeWriteWithError(nil)
                    let decision = state.markServerWriteDone()
                    self.finalizeTcpFlow(state, decision)
                    return
                }
                if n < 0 {
                    self.abortTcpFlow(tcpFlow, state: state, error: nil)
                    return
                }

                let chunk = Data(buf.prefix(Int(n)))
                // Backpressure: wait for NEAppProxyTCPFlow.write completion before reading the
                // next chunk from Rust's 256 KiB duplex window.
                tcpFlow.write(chunk) { [weak self] writeErr in
                    guard let self else { return }
                    if let writeErr {
                        self.abortTcpFlow(tcpFlow, state: state, error: writeErr)
                        return
                    }
                    self.pumpTcpRustToClient(tcpFlow: tcpFlow, state: state)
                }
                return
            }
        }
    }

    // MARK: - RFC 7766 Persistent TCP DNS Framing (Fragmentation + Pipelined Queries + Half-Close)

    private func pumpTcpDnsFlow(_ tcpFlow: NEAppProxyTCPFlow) {
        openFlow(tcpFlow) { [weak self] error in
            guard let self, error == nil else {
                tcpFlow.closeReadWithError(error)
                tcpFlow.closeWriteWithError(error)
                return
            }
            let writeSerialQueue = DispatchQueue(label: "com.adshield.app.netext.tcpdns.write")
            let pendingQueries = DispatchGroup()
            self.readTcpDnsFrames(
                tcpFlow,
                buffer: Data(),
                writeSerialQueue: writeSerialQueue,
                pendingQueries: pendingQueries
            )
        }
    }

    private func readTcpDnsFrames(
        _ tcpFlow: NEAppProxyTCPFlow,
        buffer existingBuffer: Data,
        writeSerialQueue: DispatchQueue,
        pendingQueries: DispatchGroup
    ) {
        tcpFlow.readData { [weak self] data, error in
            guard let self, self.isEngineActive() else {
                tcpFlow.closeReadWithError(error)
                tcpFlow.closeWriteWithError(error)
                return
            }
            if let error {
                tcpFlow.closeReadWithError(error)
                tcpFlow.closeWriteWithError(error)
                return
            }
            guard let chunk = data, !chunk.isEmpty else {
                // Clean client FIN (half-close, e.g. `dig +tcp` / `mDNSResponder`):
                // wait for ALL in-flight `dnsQueue` queries to finish resolving AND writing their
                // framed replies before closing the write half!
                tcpFlow.closeReadWithError(nil)
                pendingQueries.notify(queue: writeSerialQueue) {
                    tcpFlow.closeWriteWithError(nil)
                }
                return
            }

            var buffer = existingBuffer
            if buffer.count + chunk.count > 128 * 1024 {
                tcpFlow.closeReadWithError(NSError(domain: NSPOSIXErrorDomain, code: Int(EMSGSIZE)))
                tcpFlow.closeWriteWithError(NSError(domain: NSPOSIXErrorDomain, code: Int(EMSGSIZE)))
                return
            }
            buffer.append(chunk)

            // Drain all complete 2-byte length-prefixed RFC 7766 DNS frames currently buffered.
            while buffer.count >= 2 {
                let firstIdx = buffer.startIndex
                let secondIdx = buffer.index(after: firstIdx)
                let wireLen = (Int(buffer[firstIdx]) << 8) | Int(buffer[secondIdx])
                if wireLen < 12 {
                    tcpFlow.closeReadWithError(NSError(domain: NSPOSIXErrorDomain, code: Int(EINVAL)))
                    tcpFlow.closeWriteWithError(NSError(domain: NSPOSIXErrorDomain, code: Int(EINVAL)))
                    return
                }
                let frameTotal = 2 + wireLen
                if buffer.count < frameTotal {
                    break
                }
                let payloadStart = buffer.index(firstIdx, offsetBy: 2)
                let payloadEnd = buffer.index(firstIdx, offsetBy: frameTotal)
                let query = Data(buffer[payloadStart..<payloadEnd])
                buffer.removeSubrange(firstIdx..<payloadEnd)

                pendingQueries.enter()
                self.dnsQueue.async { [weak self] in
                    guard let self else {
                        pendingQueries.leave()
                        return
                    }
                    var outBuf = [UInt8](repeating: 0, count: 65535)
                    var written = 0
                    let rc: Int32 = self.withEngine { eng in
                        query.withUnsafeBytes { rawBuf -> Int32 in
                            adshield_netext_resolve_dns_wire(
                                eng,
                                rawBuf.bindMemory(to: UInt8.self).baseAddress,
                                query.count,
                                &outBuf,
                                outBuf.count,
                                &written
                            )
                        }
                    } ?? -1
                    if rc == 0 && written > 0 && written <= 65535 {
                        var framed = Data(capacity: 2 + written)
                        framed.append(UInt8((written >> 8) & 0xFF))
                        framed.append(UInt8(written & 0xFF))
                        framed.append(contentsOf: outBuf.prefix(written))
                        writeSerialQueue.async {
                            tcpFlow.write(framed) { _ in
                                pendingQueries.leave()
                            }
                        }
                    } else {
                        pendingQueries.leave()
                    }
                }
            }

            // Continue reading remaining fragmented bytes and subsequent queries on this connection.
            self.readTcpDnsFrames(
                tcpFlow,
                buffer: buffer,
                writeSerialQueue: writeSerialQueue,
                pendingQueries: pendingQueries
            )
        }
    }

    // MARK: - UDP Flow Reader (macOS 15+ and macOS 13/14 Legacy APIs)

    private enum UdpReplyEndpoint {
        case modern(Any) // Holds `Network.NWEndpoint` on macOS 15+
        case legacy(NWHostEndpoint)
    }

    private final class UdpFlowBridge {
        private let lock = NSLock()
        private weak var provider: AdShieldTransparentProxyProvider?
        private let flow: NEAppProxyUDPFlow
        private var rawConnections: [String: NWConnection] = [:]
        private var h3Sessions: [String: UInt64] = [:]
        private var closed = false
        private let maxRawConnections = 64

        init(provider: AdShieldTransparentProxyProvider, flow: NEAppProxyUDPFlow) {
            self.provider = provider
            self.flow = flow
        }

        var isClosed: Bool {
            lock.lock()
            defer { lock.unlock() }
            return closed
        }

        func existingH3Session(for key: String) -> UInt64? {
            lock.lock()
            defer { lock.unlock() }
            return h3Sessions[key]
        }

        func registerH3Session(_ sessionId: UInt64, for key: String) {
            lock.lock()
            let shouldCloseNew = closed
            if !closed {
                h3Sessions[key] = sessionId
            }
            lock.unlock()

            if shouldCloseNew {
                provider?.withEngineForTeardown { eng in
                    adshield_netext_close_h3_session(eng, sessionId)
                }
            }
        }

        func removeH3Session(for key: String, matching sessionId: UInt64) {
            lock.lock()
            if h3Sessions[key] == sessionId {
                h3Sessions.removeValue(forKey: key)
            }
            lock.unlock()
        }

        func sendRawDatagram(
            _ payload: Data,
            host: String,
            port: UInt16,
            replyEndpoint: UdpReplyEndpoint
        ) {
            guard let nwPort = Network.NWEndpoint.Port(rawValue: port) else { return }
            let key = "\(host):\(port)"

            var connToStart: NWConnection?
            let conn: NWConnection? = {
                lock.lock()
                defer { lock.unlock() }
                if closed { return nil }
                if let existing = rawConnections[key] {
                    return existing
                }
                if rawConnections.count >= maxRawConnections,
                   let firstKey = rawConnections.keys.first,
                   let evicted = rawConnections.removeValue(forKey: firstKey)
                {
                    evicted.cancel()
                }
                let created = NWConnection(
                    host: Network.NWEndpoint.Host(host),
                    port: nwPort,
                    using: .udp
                )
                rawConnections[key] = created
                connToStart = created
                return created
            }()

            guard let conn else { return }
            if let newlyCreated = connToStart, let provider {
                newlyCreated.stateUpdateHandler = { [weak self] state in
                    if case .failed = state {
                        self?.dropRawConnection(key: key, conn: newlyCreated)
                    } else if case .cancelled = state {
                        self?.dropRawConnection(key: key, conn: newlyCreated)
                    }
                }
                newlyCreated.start(queue: provider.udpRelayQueue)
                receiveRawResponses(from: newlyCreated, key: key, replyEndpoint: replyEndpoint)
            }

            conn.send(content: payload, completion: .contentProcessed { _ in })
        }

        private func receiveRawResponses(
            from conn: NWConnection,
            key: String,
            replyEndpoint: UdpReplyEndpoint
        ) {
            conn.receiveMessage { [weak self] content, _, _, error in
                guard let self, !self.isClosed else { return }
                if let content, !content.isEmpty {
                    self.writeReply(content, to: replyEndpoint)
                }
                if error != nil {
                    self.dropRawConnection(key: key, conn: conn)
                    return
                }
                self.receiveRawResponses(from: conn, key: key, replyEndpoint: replyEndpoint)
            }
        }

        private func dropRawConnection(key: String, conn: NWConnection) {
            lock.lock()
            if rawConnections[key] === conn {
                rawConnections.removeValue(forKey: key)
            }
            lock.unlock()
            conn.cancel()
        }

        func writeReply(_ payload: Data, to replyEndpoint: UdpReplyEndpoint) {
            guard !isClosed else { return }
            switch replyEndpoint {
            case .modern(let boxed):
                if #available(macOS 15.0, *), let ep = boxed as? Network.NWEndpoint {
                    flow.writeDatagrams([(payload, ep)]) { _ in }
                }
            case .legacy(let ep):
                flow.writeDatagrams([payload], sentBy: [ep]) { _ in }
            }
        }

        func closeAll() {
            lock.lock()
            if closed {
                lock.unlock()
                return
            }
            closed = true
            let conns = Array(rawConnections.values)
            rawConnections.removeAll()
            let sessions = Array(h3Sessions.values)
            h3Sessions.removeAll()
            lock.unlock()

            for c in conns {
                c.cancel()
            }
            if !sessions.isEmpty {
                provider?.withEngineForTeardown { eng in
                    for sid in sessions {
                        adshield_netext_close_h3_session(eng, sid)
                    }
                }
            }
        }
    }

    private func registerUdpBridge(_ bridge: UdpFlowBridge) {
        flowRegistryLock.lock()
        activeUdpBridges[ObjectIdentifier(bridge)] = bridge
        flowRegistryLock.unlock()
    }

    private func unregisterUdpBridge(_ bridge: UdpFlowBridge) {
        bridge.closeAll()
        flowRegistryLock.lock()
        activeUdpBridges.removeValue(forKey: ObjectIdentifier(bridge))
        flowRegistryLock.unlock()
    }

    private func closeAllUdpBridges() {
        flowRegistryLock.lock()
        let bridges = Array(activeUdpBridges.values)
        activeUdpBridges.removeAll()
        flowRegistryLock.unlock()
        for bridge in bridges {
            bridge.closeAll()
        }
    }

    @available(macOS 15.0, *)
    fileprivate func startUdpFlowPump(_ flow: NEAppProxyUDPFlow) -> Bool {
        guard isEngineActive() else { return false }
        let (bundleId, execPath, _) = extractProcessIdentity(from: flow.metaData)
        let bridge = UdpFlowBridge(provider: self, flow: flow)
        registerUdpBridge(bridge)
        if !isEngineActive() {
            unregisterUdpBridge(bridge)
            return false
        }

        openFlow(flow) { [weak self] error in
            guard let self, error == nil else {
                self?.unregisterUdpBridge(bridge)
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            self.readNextModernUdpDatagrams(
                flow: flow,
                bridge: bridge,
                bundleId: bundleId,
                execPath: execPath
            )
        }
        return true
    }

    @available(macOS 15.0, *)
    private func readNextModernUdpDatagrams(
        flow: NEAppProxyUDPFlow,
        bridge: UdpFlowBridge,
        bundleId: String?,
        execPath: String?
    ) {
        flow.readDatagrams { [weak self] pairs, error in
            guard let self else { return }
            if let error {
                self.unregisterUdpBridge(bridge)
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            guard let pairs, !pairs.isEmpty else {
                self.unregisterUdpBridge(bridge)
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }

            for (payload, ep) in pairs {
                guard case .hostPort(let host, let port) = ep else { continue }
                self.handleSingleUdpDatagram(
                    payload: payload,
                    hostStr: "\(host)",
                    portNum: port.rawValue,
                    replyEndpoint: .modern(ep),
                    bridge: bridge,
                    bundleId: bundleId,
                    execPath: execPath
                )
            }

            self.readNextModernUdpDatagrams(
                flow: flow,
                bridge: bridge,
                bundleId: bundleId,
                execPath: execPath
            )
        }
    }

    private func startLegacyUdpFlowPump(_ flow: NEAppProxyUDPFlow) -> Bool {
        guard isEngineActive() else { return false }
        let (bundleId, execPath, _) = extractProcessIdentity(from: flow.metaData)
        let bridge = UdpFlowBridge(provider: self, flow: flow)
        registerUdpBridge(bridge)
        if !isEngineActive() {
            unregisterUdpBridge(bridge)
            return false
        }

        openFlow(flow) { [weak self] error in
            guard let self, error == nil else {
                self?.unregisterUdpBridge(bridge)
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            self.readNextLegacyUdpDatagrams(
                flow: flow,
                bridge: bridge,
                bundleId: bundleId,
                execPath: execPath
            )
        }
        return true
    }

    private func readNextLegacyUdpDatagrams(
        flow: NEAppProxyUDPFlow,
        bridge: UdpFlowBridge,
        bundleId: String?,
        execPath: String?
    ) {
        flow.readDatagrams(completionHandler: { [weak self] (datagrams: [Data]?, endpoints, error: Error?) in
            guard let self else { return }
            if let error {
                self.unregisterUdpBridge(bridge)
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            guard let datagrams, let endpoints, !datagrams.isEmpty else {
                self.unregisterUdpBridge(bridge)
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }

            let count = min(datagrams.count, endpoints.count)
            for idx in 0..<count {
                let payload = datagrams[idx]
                let ep = endpoints[idx]
                guard let hostEp = ep as? NWHostEndpoint,
                      let portNum = UInt16(hostEp.port)
                else { continue }
                self.handleSingleUdpDatagram(
                    payload: payload,
                    hostStr: hostEp.hostname,
                    portNum: portNum,
                    replyEndpoint: .legacy(hostEp),
                    bridge: bridge,
                    bundleId: bundleId,
                    execPath: execPath
                )
            }

            self.readNextLegacyUdpDatagrams(
                flow: flow,
                bridge: bridge,
                bundleId: bundleId,
                execPath: execPath
            )
        })
    }

    private func handleSingleUdpDatagram(
        payload: Data,
        hostStr: String,
        portNum: UInt16,
        replyEndpoint: UdpReplyEndpoint,
        bridge: UdpFlowBridge,
        bundleId: String?,
        execPath: String?
    ) {
        guard !bridge.isClosed else { return }
        let endpointKey = "\(hostStr):\(portNum)"

        // If an HTTP/3 MITM session is already active for this endpoint, forward datagram straight to quinn.
        if let activeH3Id = bridge.existingH3Session(for: endpointKey) {
            let rc: Int32 = withEngine { eng in
                payload.withUnsafeBytes { rawBuf in
                    adshield_netext_push_h3_client_datagram(
                        eng,
                        activeH3Id,
                        rawBuf.bindMemory(to: UInt8.self).baseAddress,
                        payload.count
                    )
                }
            } ?? -1
            if rc == 0 {
                return
            }
            bridge.removeH3Session(for: endpointKey, matching: activeH3Id)
        }

        var sessionOrReplayId: UInt64 = 0
        guard let action: Int = withEngine({ eng in
            Int(payload.withUnsafeBytes { rawBuf -> Int32 in
                let basePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                return hostStr.withCString { ipPtr in
                    (bundleId ?? "").withCString { bidPtr in
                        (execPath ?? "").withCString { pathPtr in
                            adshield_netext_route_udp_datagram(
                                eng,
                                ipPtr,
                                portNum,
                                basePtr,
                                payload.count,
                                bundleId == nil ? nil : bidPtr,
                                execPath == nil ? nil : pathPtr,
                                &sessionOrReplayId
                            )
                        }
                    }
                }
            })
        }) else {
            return
        }

        switch action {
        case Int(ADSHIELD_UDP_DISPATCH_DNS):
            // Dispatch off the NetworkExtension callback queue so slow encrypted DNS never stalls other flows!
            dnsQueue.async { [weak self] in
                guard let self, !bridge.isClosed else { return }
                var outBuf = [UInt8](repeating: 0, count: 4096)
                var written: Int = 0
                let rc: Int32 = self.withEngine { eng in
                    payload.withUnsafeBytes { rawBuf -> Int32 in
                        let basePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                        return adshield_netext_resolve_dns_wire(
                            eng,
                            basePtr,
                            payload.count,
                            &outBuf,
                            outBuf.count,
                            &written
                        )
                    }
                } ?? -1
                if rc == 0 && written > 0 {
                    bridge.writeReply(Data(outBuf.prefix(written)), to: replyEndpoint)
                }
            }

        case Int(ADSHIELD_UDP_PASSTHROUGH_RAW):
            bridge.sendRawDatagram(payload, host: hostStr, port: portNum, replyEndpoint: replyEndpoint)

        case Int(ADSHIELD_UDP_PASSTHROUGH_REPLAY):
            // Drain EVERY buffered PQ QUIC Initial datagram from Rust in exact order!
            guard sessionOrReplayId != 0 else {
                bridge.sendRawDatagram(payload, host: hostStr, port: portNum, replyEndpoint: replyEndpoint)
                return
            }
            let replayPackets: [Data] = withEngine { eng in
                var collected: [Data] = []
                var replayBuf = [UInt8](repeating: 0, count: 65535)
                while true {
                    let n = adshield_netext_pop_udp_replay_datagram(
                        eng,
                        sessionOrReplayId,
                        &replayBuf,
                        replayBuf.count
                    )
                    if n <= 0 { break }
                    collected.append(Data(replayBuf.prefix(Int(n))))
                }
                return collected
            } ?? []
            for pkt in replayPackets {
                bridge.sendRawDatagram(pkt, host: hostStr, port: portNum, replyEndpoint: replyEndpoint)
            }

        case Int(ADSHIELD_UDP_MITM_HTTP3):
            guard sessionOrReplayId != 0 else { return }
            let h3SessionId = sessionOrReplayId
            bridge.registerH3Session(h3SessionId, for: endpointKey)
            startH3ServerDatagramPump(
                sessionId: h3SessionId,
                endpointKey: endpointKey,
                bridge: bridge,
                replyEndpoint: replyEndpoint
            )

        case Int(ADSHIELD_UDP_BUFFER_QUIC_MORE), Int(ADSHIELD_UDP_DROP):
            // Fragment buffered inside Rust or datagram intentionally dropped.
            break

        default:
            break
        }
    }

    private func startH3ServerDatagramPump(
        sessionId: UInt64,
        endpointKey: String,
        bridge: UdpFlowBridge,
        replyEndpoint: UdpReplyEndpoint
    ) {
        h3ReadQueue.async { [weak self] in
            guard let self else { return }
            var outBuf = [UInt8](repeating: 0, count: 65535)
            while !bridge.isClosed {
                guard let n: Int64 = self.withEngine({ eng in
                    adshield_netext_read_h3_server_datagram(eng, sessionId, &outBuf, outBuf.count, 5000)
                }) else {
                    break
                }
                if n == Int64(ADSHIELD_IO_TIMEOUT) {
                    continue
                }
                if n <= 0 {
                    break
                }
                bridge.writeReply(Data(outBuf.prefix(Int(n))), to: replyEndpoint)
            }
            bridge.removeH3Session(for: endpointKey, matching: sessionId)
            self.withEngineForTeardown { eng in
                adshield_netext_close_h3_session(eng, sessionId)
            }
        }
    }

    // MARK: - Process Metadata, macOS 15+ nw_endpoint Helpers & Defensive Loopback Support

    private func openFlow(_ flow: NEAppProxyFlow, completion: @escaping (Error?) -> Void) {
        if #available(macOS 15.0, *) {
            flow.open(withLocalFlowEndpoint: nil, completionHandler: completion)
        } else {
            flow.open(withLocalEndpoint: nil, completionHandler: completion)
        }
    }

    private func extractTcpRemoteEndpoint(from tcpFlow: NEAppProxyTCPFlow) -> (String, UInt16)? {
        if #available(macOS 15.0, *) {
            if case .hostPort(let host, let port) = tcpFlow.remoteFlowEndpoint {
                return ("\(host)", port.rawValue)
            }
        }
        if let hostEp = tcpFlow.remoteEndpoint as? NWHostEndpoint {
            return (hostEp.hostname, UInt16(hostEp.port) ?? 0)
        }
        return nil
    }

    private func extractProcessIdentity(from meta: NEFlowMetaData) -> (String?, String?, Int32) {
        let bundleId = meta.sourceAppSigningIdentifier
        var pid: Int32 = 0
        if let tokenData = meta.sourceAppAuditToken,
           tokenData.count == MemoryLayout<audit_token_t>.size
        {
            let token = tokenData.withUnsafeBytes { $0.load(as: audit_token_t.self) }
            pid = audit_token_to_pid(token)
        }
        var execPath: String?
        if pid > 0 {
            var buf = [CChar](repeating: 0, count: 4096)
            let len = proc_pidpath(pid, &buf, UInt32(buf.count))
            if len > 0 {
                execPath = String(cString: buf)
            }
        }
        return (bundleId, execPath, pid)
    }

    /// Defensively sets `_appliesToLoopback` on `NENetworkRule` only when the ivar exists
    /// (Developer ID builds capturing local proxies like `127.0.0.1:7890`); silently skips if Apple removes it.
    private func applyLoopbackFlagIfSupported(_ rule: NENetworkRule, enabled: Bool) {
        guard enabled else { return }
        if class_getInstanceVariable(NENetworkRule.self, "_appliesToLoopback") != nil {
            rule.setValue(NSNumber(value: true), forKey: "appliesToLoopback")
        }
    }

    // MARK: - Dynamic Network Settings (IPv4 + IPv6 + UDP/53 + Loopback + SCDynamicStore Refresh)

    private func applyInitialNetworkSettings(completionHandler: @escaping (Error?) -> Void) {
        let hostCtxJson = queryHostNetworkContextJson()
        let jsonStr: String? = withEngine { eng in
            guard let rulesPtr = hostCtxJson.withCString({ adshield_netext_compute_ne_rules_json(eng, $0) }) else {
                return nil
            }
            let str = String(cString: rulesPtr)
            adshield_netext_string_free(rulesPtr)
            return str
        } ?? nil

        if let jsonStr,
           let data = jsonStr.data(using: .utf8),
           let parsed = try? JSONDecoder().decode(ComputedNeRuleSetDTO.self, from: data),
           !parsed.included.isEmpty
        {
            applyComputedNeRules(parsed, completionHandler: completionHandler)
            return
        }

        guard isEngineActive() else {
            completionHandler(NSError(domain: "com.adshield.app.netext", code: 1))
            return
        }

        // Baseline dual-stack fallback covering IPv4 + IPv6 TCP, UDP/53 (DNS), and UDP/443 (QUIC/H3).
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let baselineIncluded: [NENetworkRule] = [
            makeNetworkRule(host: "0.0.0.0", prefix: 0, port: nil, proto: .TCP, loopback: false),
            makeNetworkRule(host: "0.0.0.0", prefix: 0, port: 53, proto: .UDP, loopback: false),
            makeNetworkRule(host: "0.0.0.0", prefix: 0, port: 443, proto: .UDP, loopback: false),
            makeNetworkRule(host: "2000::", prefix: 3, port: nil, proto: .TCP, loopback: false),
            makeNetworkRule(host: "2000::", prefix: 3, port: 53, proto: .UDP, loopback: false),
            makeNetworkRule(host: "2000::", prefix: 3, port: 443, proto: .UDP, loopback: false),
            makeNetworkRule(host: "64:ff9b::", prefix: 96, port: nil, proto: .TCP, loopback: false),
            makeNetworkRule(host: "64:ff9b::", prefix: 96, port: 53, proto: .UDP, loopback: false),
            makeNetworkRule(host: "64:ff9b::", prefix: 96, port: 443, proto: .UDP, loopback: false),
        ].compactMap { $0 }

        settings.includedNetworkRules = baselineIncluded
        setTunnelNetworkSettings(settings, completionHandler: completionHandler)
    }

    private func applyComputedNeRules(
        _ ruleSet: ComputedNeRuleSetDTO,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        var included = ruleSet.included.compactMap { buildNetworkRule(from: $0) }
        let excluded = ruleSet.excluded.compactMap { buildNetworkRule(from: $0) }

        // Ensure UDP/53 DNS coverage on IPv4 & IPv6 is always present whenever protection rules are active.
        if !included.isEmpty {
            let hasUdp53V4 = ruleSet.included.contains {
                $0.port == 53 && ($0.protocol == "Udp" || $0.protocol == "Any") && !$0.cidr.contains(":")
            }
            if !hasUdp53V4, let r = makeNetworkRule(host: "0.0.0.0", prefix: 0, port: 53, proto: .UDP, loopback: false) {
                included.append(r)
            }
            let hasUdp53V6 = ruleSet.included.contains {
                $0.port == 53 && ($0.protocol == "Udp" || $0.protocol == "Any") && $0.cidr.contains(":")
            }
            if !hasUdp53V6, let r = makeNetworkRule(host: "2000::", prefix: 3, port: 53, proto: .UDP, loopback: false) {
                included.append(r)
            }
        }

        settings.includedNetworkRules = included.isEmpty ? nil : included
        settings.excludedNetworkRules = excluded.isEmpty ? nil : excluded
        setTunnelNetworkSettings(settings, completionHandler: completionHandler)
    }

    private func buildNetworkRule(from spec: NeNetworkRuleSpecDTO) -> NENetworkRule? {
        let parts = spec.cidr.split(separator: "/", maxSplits: 1)
        guard let hostPart = parts.first else { return nil }
        let host = String(hostPart)
        let prefix: Int
        if parts.count == 2, let parsed = Int(parts[1]) {
            prefix = parsed
        } else {
            prefix = host.contains(":") ? 128 : 32
        }

        let proto: NENetworkRule.`Protocol`
        switch spec.protocol {
        case "Tcp":
            proto = .TCP
        case "Udp":
            proto = .UDP
        default:
            proto = .any
        }
        return makeNetworkRule(
            host: host,
            prefix: prefix,
            port: spec.port,
            proto: proto,
            loopback: spec.applies_to_loopback
        )
    }

    private func makeNetworkRule(
        host: String,
        prefix: Int,
        port: UInt16?,
        proto: NENetworkRule.`Protocol`,
        loopback: Bool
    ) -> NENetworkRule? {
        let rule: NENetworkRule
        if #available(macOS 15.0, *) {
            let nwPort: Network.NWEndpoint.Port
            if let p = port, p > 0, let parsed = Network.NWEndpoint.Port(rawValue: p) {
                nwPort = parsed
            } else {
                nwPort = .any
            }
            rule = NENetworkRule(
                remoteNetworkEndpoint: Network.NWEndpoint.hostPort(
                    host: Network.NWEndpoint.Host(host),
                    port: nwPort
                ),
                remotePrefix: prefix,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: proto,
                direction: .outbound
            )
        } else {
            let portStr = port.map(String.init) ?? "0"
            rule = NENetworkRule(
                remoteNetwork: NWHostEndpoint(hostname: host, port: portStr),
                remotePrefix: prefix,
                localNetwork: nil,
                localPrefix: 0,
                protocol: proto,
                direction: .outbound
            )
        }
        applyLoopbackFlagIfSupported(rule, enabled: loopback)
        return rule
    }

    private func refreshNetworkSettingsOnNetworkChange() {
        guard isEngineActive() else { return }
        applyInitialNetworkSettings { [weak self] err in
            guard let self else { return }
            if let err {
                os_log("Failed refreshing NE rules after network change: %{public}@", log: self.log, type: .error, err.localizedDescription)
            }
        }
    }

    private func queryHostNetworkContextJson() -> String {
        var dnsServers: [String] = []
        var proxies: [String] = []

        if let store = SCDynamicStoreCreate(nil, "com.adshield.app.netext.ctx" as CFString, nil, nil) {
            if let dnsDict = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any],
               let servers = dnsDict["ServerAddresses"] as? [String]
            {
                dnsServers = servers
            }
            if let proxyDict = SCDynamicStoreCopyValue(store, "State:/Network/Global/Proxies" as CFString) as? [String: Any] {
                let pairs: [(String, String, String)] = [
                    ("HTTPEnable", "HTTPProxy", "HTTPPort"),
                    ("HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
                    ("SOCKSEnable", "SOCKSProxy", "SOCKSPort"),
                ]
                for (enKey, hostKey, portKey) in pairs {
                    if let enabled = proxyDict[enKey] as? Int, enabled != 0,
                       let host = proxyDict[hostKey] as? String, !host.isEmpty,
                       let port = proxyDict[portKey] as? Int, port > 0 && port <= 65535
                    {
                        let formatted = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
                        if !proxies.contains(formatted) {
                            proxies.append(formatted)
                        }
                    }
                }
            }
        }

        let lanSubnets = queryActiveLanSubnets()
        let payload: [String: Any] = [
            "system_dns_servers": dnsServers,
            "active_lan_subnets": lanSubnets,
            "detected_system_proxies": proxies,
        ]
        if let data = try? JSONSerialization.data(withJSONObject: payload),
           let json = String(data: data, encoding: .utf8)
        {
            return json
        }
        return "{}"
    }

    private func queryActiveLanSubnets() -> [String] {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else {
            return []
        }
        defer { freeifaddrs(ifaddr) }

        var subnets: [String] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUp && !isLoopback,
               let addr = current.pointee.ifa_addr,
               let mask = current.pointee.ifa_netmask
            {
                let family = Int32(addr.pointee.sa_family)
                if family == AF_INET {
                    var sin = sockaddr_in()
                    var msin = sockaddr_in()
                    memcpy(&sin, addr, MemoryLayout<sockaddr_in>.size)
                    memcpy(&msin, mask, MemoryLayout<sockaddr_in>.size)
                    let net = sin.sin_addr.s_addr & msin.sin_addr.s_addr
                    let prefix = UInt32(bigEndian: msin.sin_addr.s_addr).nonzeroBitCount
                    var netAddr = in_addr(s_addr: net)
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &netAddr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let cidr = "\(String(cString: buf))/\(prefix)"
                        if !subnets.contains(cidr) {
                            subnets.append(cidr)
                        }
                    }
                }
            }
            cursor = current.pointee.ifa_next
        }
        return subnets
    }

    private func startSCDynamicStoreObserver() {
        var ctx = SCDynamicStoreContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )
        let callback: SCDynamicStoreCallBack = { _, _, info in
            guard let info else { return }
            let provider = Unmanaged<AdShieldTransparentProxyProvider>.fromOpaque(info).takeUnretainedValue()
            os_log("SCDynamicStore network change observed; refreshing NE rules", log: provider.log, type: .info)
            provider.refreshNetworkSettingsOnNetworkChange()
        }
        guard let store = SCDynamicStoreCreate(nil, "com.adshield.app.netext" as CFString, callback, &ctx) else {
            return
        }
        let keys = [
            "State:/Network/Global/DNS",
            "State:/Network/Global/Proxies",
            "State:/Network/Global/IPv4",
            "State:/Network/Global/IPv6",
        ] as CFArray
        SCDynamicStoreSetNotificationKeys(store, keys, nil)
        SCDynamicStoreSetDispatchQueue(store, scStoreQueue)
        dynamicStore = store
    }
}

@available(macOS 15.0, *)
extension AdShieldTransparentProxyProvider: NEAppProxyUDPFlowHandling {
    func handleNewUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint
    ) -> Bool {
        startUdpFlowPump(flow)
    }
}
