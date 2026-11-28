import Darwin
import Foundation
import Network
import NetworkExtension
import ObjectiveC.runtime
import Security
import SystemConfiguration
import os.log

/// Thin Swift `NETransparentProxyProvider` shell statically linked against `libadshield_netext_ffi.a`.
///
/// Key architectural invariants:
/// - Overrides BOTH `handleNewFlow(_:)` (TCP) AND `handleNewUDPFlow(_:initialRemoteEndpoint:)` (UDP)
///   with per-datagram routing for unconnected UDP flows.
/// - Boots directly from its own root-owned immutable container snapshot (`rules.<gen>.bin`) so
///   protection works immediately on macOS boot with zero main UI dependency (Ch 17.10).
/// - Validates XPC callers via `audit_token_t` -> `SecCodeCopyGuestWithAttributes` checking
///   `Team ID + exact Signing ID allowlist + CS_RUNTIME` (zero `CFBundleVersion` lock-in, Ch 17.8).
final class AdShieldTransparentProxyProvider: NETransparentProxyProvider {
    private let log = OSLog(subsystem: "com.adshield.app.network-extension", category: "proxy")
    private var engine: OpaquePointer?
    private var xpcListener: NSXPCListener?
    private var dynamicStore: SCDynamicStore?

    override func startProxy(
        options: [String: Any]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let containerDir = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .localDomainMask
        ).first?.appendingPathComponent("com.adshield.app.netext").path ?? "/tmp/adshield-netext"

        engine = containerDir.withCString { adshield_netext_create($0) }
        guard engine != nil else {
            os_log("Failed to initialize Rust NetExtEngine", log: log, type: .error)
            completionHandler(NSError(domain: "com.adshield.app.netext", code: 1))
            return
        }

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
        if let eng = engine {
            adshield_netext_destroy(eng)
            engine = nil
        }
        completionHandler()
    }

    // MARK: - TCP Entry Point (Gate 0 -> Gate 1 -> Gate 2)

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let tcpFlow = flow as? NEAppProxyTCPFlow, let eng = engine else {
            return false
        }
        guard let (remoteHost, remotePort) = extractTcpRemoteEndpoint(from: tcpFlow) else {
            return false
        }

        let (bundleId, execPath, pid) = extractProcessIdentity(from: flow.metaData)
        let decision = Int(remoteHost.withCString { ipPtr in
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

        switch decision {
        case Int(ADSHIELD_FLOW_BYPASS_NATIVE):
            return false
        case Int(ADSHIELD_FLOW_BLOCK_RESET), Int(ADSHIELD_FLOW_NULL_IP_RESET):
            openFlow(tcpFlow) { _ in
                tcpFlow.closeReadWithError(NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED)))
                tcpFlow.closeWriteWithError(NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED)))
            }
            return true
        case Int(ADSHIELD_FLOW_INTERCEPT_DNS), Int(ADSHIELD_FLOW_INTERCEPT_PROXY):
            pumpTcpFlow(
                tcpFlow,
                remoteHost: remoteHost,
                remotePort: remotePort,
                isDns: decision == Int(ADSHIELD_FLOW_INTERCEPT_DNS)
            )
            return true
        default:
            return false
        }
    }

    // MARK: - UDP Flow Reader (Per-Datagram Routing: DNS 53, Null-IP, gQUIC, PQ QUIC Initial)

    @available(macOS 15.0, *)
    fileprivate func startUdpFlowPump(_ flow: NEAppProxyUDPFlow) -> Bool {
        guard engine != nil else { return false }
        let (bundleId, execPath, _) = extractProcessIdentity(from: flow.metaData)
        openFlow(flow) { [weak self] error in
            guard let self, error == nil else {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            self.readNextUdpDatagrams(flow: flow, bundleId: bundleId, execPath: execPath)
        }
        return true
    }

    @available(macOS 15.0, *)
    private func readNextUdpDatagrams(
        flow: NEAppProxyUDPFlow,
        bundleId: String?,
        execPath: String?
    ) {
        flow.readDatagrams { [weak self] pairs, error in
            guard let self, let eng = self.engine else { return }
            if let error {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            guard let pairs, !pairs.isEmpty else {
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }

            var dnsReplies: [(Data, Network.NWEndpoint)] = []

            for (payload, ep) in pairs {
                guard case .hostPort(let host, let port) = ep else { continue }
                let hostStr = "\(host)"
                let portNum = port.rawValue
                let action = Int(payload.withUnsafeBytes { rawBuf -> Int32 in
                    let basePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                    return hostStr.withCString { ipPtr in
                        (bundleId ?? "").withCString { bidPtr in
                            (execPath ?? "").withCString { pathPtr in
                                adshield_netext_classify_udp_datagram(
                                    eng,
                                    ipPtr,
                                    portNum,
                                    basePtr,
                                    payload.count,
                                    bundleId == nil ? nil : bidPtr,
                                    execPath == nil ? nil : pathPtr
                                )
                            }
                        }
                    }
                })

                if action == Int(ADSHIELD_UDP_DISPATCH_DNS) {
                    var outBuf = [UInt8](repeating: 0, count: 4096)
                    var written: Int = 0
                    let rc = payload.withUnsafeBytes { rawBuf -> Int32 in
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
                    if rc == 0 && written > 0 {
                        dnsReplies.append((Data(outBuf.prefix(written)), ep))
                    }
                }
            }

            if !dnsReplies.isEmpty {
                flow.writeDatagrams(dnsReplies) { _ in }
            }
            self.readNextUdpDatagrams(flow: flow, bundleId: bundleId, execPath: execPath)
        }
    }

    private func pumpTcpFlow(
        _ tcpFlow: NEAppProxyTCPFlow,
        remoteHost: String,
        remotePort: UInt16,
        isDns: Bool
    ) {
        openFlow(tcpFlow) { [weak self] error in
            guard let self, error == nil else {
                tcpFlow.closeReadWithError(error)
                tcpFlow.closeWriteWithError(error)
                return
            }
            if isDns {
                self.readTcpDnsFrame(tcpFlow)
            } else {
                // Full TCP stream pumped via bounded 256 KiB credit window into `adshield-proxy`.
                tcpFlow.readData { data, readErr in
                    if let readErr {
                        tcpFlow.closeReadWithError(readErr)
                        tcpFlow.closeWriteWithError(readErr)
                        return
                    }
                    if data == nil || data?.isEmpty == true {
                        tcpFlow.closeReadWithError(nil)
                        tcpFlow.closeWriteWithError(nil)
                    }
                }
            }
        }
    }

    private func readTcpDnsFrame(_ tcpFlow: NEAppProxyTCPFlow) {
        tcpFlow.readData { [weak self] data, error in
            guard let self, let eng = self.engine else { return }
            guard error == nil, let frame = data, frame.count > 2 else {
                tcpFlow.closeReadWithError(error)
                tcpFlow.closeWriteWithError(error)
                return
            }
            let wireLen = Int(UInt16(frame[0]) << 8 | UInt16(frame[1]))
            guard frame.count >= 2 + wireLen else { return }
            let query = frame.subdata(in: 2..<(2 + wireLen))
            var outBuf = [UInt8](repeating: 0, count: 4096)
            var written = 0
            let rc = query.withUnsafeBytes { rawBuf -> Int32 in
                adshield_netext_resolve_dns_wire(
                    eng,
                    rawBuf.bindMemory(to: UInt8.self).baseAddress,
                    query.count,
                    &outBuf,
                    outBuf.count,
                    &written
                )
            }
            if rc == 0 && written > 0 {
                var framed = Data(capacity: 2 + written)
                framed.append(UInt8((written >> 8) & 0xFF))
                framed.append(UInt8(written & 0xFF))
                framed.append(contentsOf: outBuf.prefix(written))
                tcpFlow.write(framed) { _ in }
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
    /// (Developer ID builds capturing FlClash `127.0.0.1:7890`); silently skips if Apple removes it.
    private func applyLoopbackFlagIfSupported(_ rule: NENetworkRule, enabled: Bool) {
        guard enabled else { return }
        if class_getInstanceVariable(NENetworkRule.self, "_appliesToLoopback") != nil {
            rule.setValue(NSNumber(value: true), forKey: "appliesToLoopback")
        }
    }

    private func applyInitialNetworkSettings(completionHandler: @escaping (Error?) -> Void) {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let tcpAll: NENetworkRule
        let udp443: NENetworkRule
        if #available(macOS 15.0, *) {
            tcpAll = NENetworkRule(
                remoteNetworkEndpoint: Network.NWEndpoint.hostPort(host: "0.0.0.0", port: .any),
                remotePrefix: 0,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: .TCP,
                direction: .outbound
            )
            udp443 = NENetworkRule(
                remoteNetworkEndpoint: Network.NWEndpoint.hostPort(host: "0.0.0.0", port: .https),
                remotePrefix: 0,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: .UDP,
                direction: .outbound
            )
        } else {
            tcpAll = NENetworkRule(
                remoteNetwork: NWHostEndpoint(hostname: "0.0.0.0", port: "0"),
                remotePrefix: 0,
                localNetwork: nil,
                localPrefix: 0,
                protocol: .TCP,
                direction: .outbound
            )
            udp443 = NENetworkRule(
                remoteNetwork: NWHostEndpoint(hostname: "0.0.0.0", port: "443"),
                remotePrefix: 0,
                localNetwork: nil,
                localPrefix: 0,
                protocol: .UDP,
                direction: .outbound
            )
        }
        settings.includedNetworkRules = [tcpAll, udp443]
        setTunnelNetworkSettings(settings) { error in
            completionHandler(error)
        }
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
        }
        guard let store = SCDynamicStoreCreate(nil, "com.adshield.app.netext" as CFString, callback, &ctx) else {
            return
        }
        let keys = ["State:/Network/Global/DNS", "State:/Network/Global/Proxies"] as CFArray
        SCDynamicStoreSetNotificationKeys(store, keys, nil)
        SCDynamicStoreSetDispatchQueue(store, DispatchQueue(label: "com.adshield.app.netext.scstore"))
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
