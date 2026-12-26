import Network
import NetworkExtension
import ZNetAppleControlKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
  private let queue = DispatchQueue(label: "com.znet.packet")
  private lazy var bridge = PacketFlowBridge(packetFlow, queue)
  private var tx: ConfigTransaction?
  private var gateway: GatewaySession?
  private var proxy: ProxySession?
  private var current: NEPacketTunnelNetworkSettings?
  private var monitor = PathObserver()
  private var path: Network.NWPath?
  private var stopping = false, changing = false, pendingPath = false
  private var epoch = 0

  override func startTunnel(
    options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void
  ) {
    queue.async {
      self.stopping = false
      self.bridge.failure = { [weak self] error in self?.cancelTunnelWithError(error) }
      do {
        let l = try AppGroupLayout()
        let candidates = [l.desired, l.active, l.lastGood].compactMap { try? l.pointer($0) }
        self.start(l, candidates[...], completionHandler)
      } catch { completionHandler(error) }
    }
  }
  private func start(
    _ l: AppGroupLayout, _ candidates: ArraySlice<Object>, _ done: @escaping (Error?) -> Void
  ) {
    guard let first = candidates.first else {
      done(BridgeError.invalid)
      return
    }
    activate(l, first) { error in
      if error != nil, !self.stopping, candidates.count > 1 {
        self.start(l, candidates.dropFirst(), done)
        return
      }
      if error == nil {
        self.monitor = PathObserver()
        self.monitor.start(on: self.queue) { [weak self] path in
          guard let self, !self.stopping, self.path != path else { return }
          self.path = path
          self.recover()
        }
      }
      done(error)
    }
  }
  private func activate(_ l: AppGroupLayout, _ pointer: Object, _ done: @escaping (Error?) -> Void)
  {
    guard !changing, !stopping else {
      done(BridgeError.busy)
      return
    }
    changing = true
    let token = epoch
    let finish: (Error?) -> Void = { error in
      self.changing = false
      done(error)
      if self.pendingPath && !self.stopping && !self.changing {
        self.pendingPath = false
        self.recover()
      }
    }
    do {
      let next = try ConfigTransaction(l, pointer)
      let keys = try next.keys()
      let plan = NetworkSettings(tx: next)
      let settings = try plan.build(path)
      let engine = try PacketEngine(plan.engine)
      let wg = next.mode == "proxy-only" ? nil : try GatewaySession(next, keys, engine, queue)
      let relay = next.mode == "gateway-only" ? nil : try ProxySession(next, keys, engine, queue)
      next.prepared()
      setTunnelNetworkSettings(settings) { error in
        self.queue.async {
          guard !self.stopping, token == self.epoch else {
            finish(BridgeError.busy)
            return
          }
          do {
            if error != nil { throw BridgeError.settings }
            try next.applied()
            try next.commit()
            self.gateway?.stop()
            self.proxy?.stop()
            self.gateway = wg
            self.proxy = relay
            self.tx = next
            self.current = settings
            self.bridge.route = { [weak self] action, data, id in
              guard let self, self.bridge.engine?.id == id else { return }
              switch action {
              case 1
              where self.proxy != nil
                && data.first.map({ $0 >> 4 == 4 ? data[9] == 17 : data[6] == 17 }) == true:
                try self.proxy?.poll(data)
              case 1, 2:
                guard let wg = self.gateway else { throw BridgeError.invalid }
                try wg.step(1, data)
                wg.up += data.count
              case 3, 4:
                guard let relay = self.proxy else { throw BridgeError.invalid }
                try relay.poll(data)
              default: throw BridgeError.invalid
              }
            }
            self.bridge.install(engine)
            wg?.start(self.bridge, self.queue)
            relay?.gatewayDNS = { [weak self] packet in try self?.gateway?.step(1, packet) }
            relay?.start(self.bridge)
            try? json(pointer).write(to: l.desired, options: .atomic)
            self.publish()
            finish(nil)
          } catch {
            engine.stop()
            if let old = self.tx, (try? old.keys()) == nil {
              self.cancelTunnelWithError(BridgeError.revoked)
              finish(BridgeError.revoked)
              return
            }
            self.setTunnelNetworkSettings(self.current) { rollback in
              self.queue.async {
                if rollback != nil { self.cancelTunnelWithError(BridgeError.settings) }
                finish(error)
              }
            }
          }
        }
      }
    } catch { finish(error) }
  }
  override func stopTunnel(
    with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
  ) {
    queue.async {
      self.stopping = true
      self.epoch += 1
      self.monitor.stop()
      self.gateway?.stop()
      self.proxy?.stop()
      self.bridge.install(nil)
      self.gateway = nil
      self.proxy = nil
      self.current = nil
      self.publish()
      self.tx = nil
      completionHandler()
    }
  }
  override func sleep(completionHandler: @escaping () -> Void) {
    queue.async {
      try? self.bridge.engine?.bump()
      self.proxy?.flush()
      completionHandler()
    }
  }
  override func wake() { queue.async { self.recover() } }
  private func recover() {
    guard !stopping, let tx, let engine = bridge.engine else { return }
    if changing {
      pendingPath = true
      return
    }
    reasserting = true
    do {
      try engine.bump()
      publish()
      if let path, path.status != .satisfied { return }
      let keys = try tx.keys()
      let replacement = tx.mode == "proxy-only" ? nil : try GatewaySession(tx, keys, engine, queue)
      gateway?.stop()
      gateway = replacement
      replacement?.start(bridge, queue)
      proxy?.flush()
      let settings = try NetworkSettings(tx: tx).build(path)
      changing = true
      setTunnelNetworkSettings(settings) { error in
        self.queue.async {
          self.changing = false
          guard !self.stopping, self.bridge.engine === engine else { return }
          if let error {
            self.cancelTunnelWithError(error)
            return
          }
          self.current = settings
          self.reasserting = false
          self.publish()
          if self.pendingPath {
            self.pendingPath = false
            self.recover()
          }
        }
      }
    } catch { cancelTunnelWithError(error) }
  }
  private func status() -> Object {
    guard !stopping, let tx, let engine = bridge.engine, var s = try? engine.status() else {
      return ["phase": "paused"]
    }
    s["phase"] = reasserting ? "reasserting" : "running"
    s["generation"] = tx.generation
    if !reasserting, tx.mode != "proxy-only", let management = tx.gateway?["management"] as? Object,
      let gateway = management["gateway"] as? Object
    {
      s["gateway_vip"] = gateway["vip"]
      s["gateway_id"] = gateway["peer_id"]
      s["control_port"] = gateway["control_port"]
      s["network_name"] = management["network_name"]
      s["peers"] = management["peers"]
    }
    s["scenes"] = tx.profile["scenes"]
    s["scene_groups"] = [Object]()
    s["exit"] = proxy?.name ?? "gateway"
    s["outbounds"] = tx.outbounds.map {
      ["name": $0["name"] as? String ?? "", "type": $0["protocol"] as? String ?? ""]
    }
    s["connections"] = proxy?.connections.count ?? 0
    s["virtual_ipv4"] = current?.ipv4Settings?.addresses.first
    return s
  }
  private func publish() {
    guard let tx else { return }
    try? json(status()).write(to: tx.layout.status, options: .atomic)
  }
  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
    queue.async {
      func respond(_ value: Any) { completionHandler?(try? json(["result": value])) }
      func fail(_ error: Error) {
        completionHandler?(try? json(["error": (error as? BridgeError ?? .engine).rawValue]))
      }
      do {
        guard messageData.count <= 65536, let tx = self.tx, !self.stopping else {
          throw BridgeError.unavailable
        }
        let args = try object(messageData)
        let op = args["op"] as? String
        switch op {
        case "get_status": respond(self.status())
        case "get_traffic":
          respond(self.proxy?.traffic ?? ["series_proxy": [Object](), "proxy_total": Object()])
        case "get_connections": respond(self.proxy?.connections ?? [])
        case "flush_dns":
          self.proxy?.flush()
          respond(true)
        case "apply_config", "select_outbound", "set_mode":
          var p = tx.pointer
          if op == "apply_config" {
            p = args.filter { ["generation", "mode", "outbound"].contains($0.key) }
          }
          if op == "set_mode" {
            guard let mode = args["mode"] as? String else { throw BridgeError.invalid }
            p["mode"] = mode
          }
          if op == "select_outbound" {
            guard tx.mode != "gateway-only", let name = args["outbound"] as? String else {
              throw BridgeError.invalid
            }
            p["outbound"] = name
          }
          self.activate(tx.layout, p) { error in if let error { fail(error) } else { respond(true) }
          }
        default: throw BridgeError.invalid
        }
      } catch { fail(error) }
    }
  }
}
