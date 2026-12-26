import Network
import NetworkExtension
import ZNetAppleControlKit
import ZNetMobileFFI

// All calls, including stop and destroy, run on the provider queue.
final class PacketEngine {
  fileprivate var handle: OpaquePointer?
  private(set) var id: UInt64 = 0
  private(set) var stopping = false
  init(_ config: Object) throws {
    let bytes = try json(config)
    let code = bytes.withUnsafeBytes {
      znet_mobile_engine_create($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &id, &handle)
    }
    guard code == 0 else { throw BridgeError.engine }
    guard znet_mobile_engine_start(handle) == 0 else {
      stop()
      throw BridgeError.engine
    }
  }
  func status() throws -> Object {
    var raw: UnsafeMutablePointer<CChar>?
    guard !stopping, znet_mobile_engine_status_json(handle, &raw) == 0, let raw else {
      throw BridgeError.engine
    }
    defer { znet_mobile_string_free(raw) }
    return try object(Data(String(cString: raw).utf8))
  }
  func bump() throws {
    var generation: UInt64 = 0
    guard !stopping, znet_mobile_engine_bump_network_generation(handle, &generation) == 0 else {
      throw BridgeError.engine
    }
  }
  func ingest(_ packets: [NEPacket], consume: (UInt32, Data) throws -> Void) throws {
    guard !stopping else { return }
    var start = 0
    while start < packets.count {
      var storage = Data()
      var lengths = [Int]()
      while start < packets.count && lengths.count < 32 {
        let data = packets[start].data
        guard !data.isEmpty, data.count <= 65536 else { throw BridgeError.invalid }
        if storage.count + data.count > 65536 { break }
        lengths.append(data.count)
        storage.append(data)
        start += 1
      }
      var accepted = 0
      let code = storage.withUnsafeBytes { raw -> Int32 in
        var offset = 0
        let slices = lengths.map { length in
          defer { offset += length }
          return ZnetPacketSlice(
            data: raw.bindMemory(to: UInt8.self).baseAddress?.advanced(by: offset), len: length)
        }
        return znet_mobile_engine_ingest_batch(handle, slices, slices.count, &accepted)
      }
      guard code == 0 else { throw BridgeError.engine }
      try drain(consume)
    }
  }
  private func drain(_ consume: (UInt32, Data) throws -> Void) throws {
    while true {
      var batch = ZnetOutboundBatch()
      guard znet_mobile_engine_drain_outbound(handle, 32, &batch) == 0 else {
        throw BridgeError.engine
      }
      guard batch.count > 0 else { return }
      defer { znet_mobile_batch_free(&batch) }
      guard !stopping, batch.engine_id == id else { continue }
      for item in UnsafeBufferPointer(start: batch.packets, count: batch.count) {
        guard let bytes = item.packet.data else { throw BridgeError.engine }
        try consume(item.action, Data(bytes: bytes, count: item.packet.len))
      }
    }
  }
  func stop() {
    guard !stopping, let handle else { return }
    stopping = true
    try? drain { _, _ in }
    _ = znet_mobile_engine_stop(handle)
    znet_mobile_engine_destroy(handle)
    self.handle = nil
  }
  deinit { stop() }
}

// One outstanding read across engine swaps. A stale callback only re-arms the reader.
final class PacketFlowBridge {
  private let queue: DispatchQueue
  private let flow: NEPacketTunnelFlow
  private var reading = false
  private(set) var engine: PacketEngine?
  var failure: ((Error) -> Void)?
  var route: ((UInt32, Data, UInt64) throws -> Void)?
  init(_ flow: NEPacketTunnelFlow, _ queue: DispatchQueue) {
    self.flow = flow
    self.queue = queue
  }
  func install(_ next: PacketEngine?) {
    engine?.stop()
    engine = next
    read()
  }
  private func read() {
    guard !reading, let id = engine?.id else { return }
    reading = true
    flow.readPacketObjects { [weak self] packets in
      self?.queue.async { [weak self] in
        guard let self else { return }
        self.reading = false
        guard let current = self.engine, current.id == id else {
          self.read()
          return
        }
        do {
          try current.ingest(packets) { action, data in
            // Routed packets require a WG/proxy consumer. Never inject them as inbound IP.
            guard let route = self.route else { throw BridgeError.unsupported }
            try route(action, data, id)
          }
          self.read()
        } catch { self.failure?(error) }
      }
    }
  }
  func deliver(_ packets: [Data], engineID: UInt64) throws {
    guard engine?.id == engineID, engine?.stopping == false else { return }
    let objects = try packets.map { data in
      guard let version = data.first.map({ $0 >> 4 }), version == 4 || version == 6 else {
        throw BridgeError.invalid
      }
      return NEPacket(data: data, protocolFamily: sa_family_t(version == 4 ? AF_INET : AF_INET6))
    }
    guard flow.writePacketObjects(objects) else { throw BridgeError.engine }
  }
}

// UDP transport for boringtun. Only authenticated inner packets may enter packetFlow.
final class GatewaySession {
  let connection: NWConnection
  let engine: PacketEngine
  let timer: DispatchSourceTimer
  var pending = 0
  var stopped = false
  var up = 0, down = 0
  weak var flow: PacketFlowBridge?
  init(
    _ tx: ConfigTransaction, _ keys: [String: Data], _ engine: PacketEngine, _ queue: DispatchQueue
  ) throws {
    guard let g = tx.gateway, let endpoint = g["endpoint"] as? String,
      let split = endpoint.lastIndex(of: ":"),
      let port = NWEndpoint.Port(String(endpoint[endpoint.index(after: split)...]))
    else { throw BridgeError.invalid }
    let host = String(endpoint[..<split]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: .udp)
    timer = DispatchSource.makeTimerSource(queue: queue)
    timer.resume()
    self.engine = engine
    func key(_ name: String) throws -> [UInt8] {
      guard let ref = g[name] as? String, let d = keys[ref],
        let raw = d.count == 32 ? d : Data(base64Encoded: d), raw.count == 32
      else { throw BridgeError.invalid }
      return Array(raw)
    }
    let priv = try key("private_key_ref")
    let peer = try key("peer_public_key_ref")
    let psk = g["preshared_key_ref"] is String ? try key("preshared_key_ref") : []
    let code = psk.withUnsafeBufferPointer {
      znet_mobile_gateway_open(
        engine.handle, endpoint, priv, peer, psk.isEmpty ? nil : $0.baseAddress)
    }
    guard code == 0 else { throw BridgeError.invalid }
  }
  func start(_ flow: PacketFlowBridge, _ queue: DispatchQueue) {
    self.flow = flow
    connection.start(queue: queue)
    receive()
    timer.schedule(deadline: .now() + 0.25, repeating: 0.25)
    timer.setEventHandler { [weak self] in
      do { try self?.step(3, Data()) } catch { self?.flow?.failure?(error) }
    }
  }
  func stop() {
    stopped = true
    connection.cancel()
    timer.cancel()
  }
  func receive() {
    connection.receiveMessage { [weak self] data, _, _, error in
      guard let self, !self.stopped else { return }
      guard error == nil else {
        self.flow?.failure?(BridgeError.engine)
        return
      }
      if let data, !data.isEmpty { try? self.step(2, data) }
      self.receive()
    }
  }
  func step(_ op: UInt32, _ data: Data) throws {
    guard !stopped, !engine.stopping else { return }
    var input = data
    var buf = [UInt8](repeating: 0, count: 65600)
    for _ in 0..<64 {
      var count = 0
      var kind: UInt32 = 0
      let code = input.withUnsafeBytes {
        znet_mobile_gateway_step(
          engine.handle, op, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, &buf, &count,
          &kind)
      }
      guard code == 0 else { throw BridgeError.engine }
      if kind == 0 { return }
      let packet = Data(buf.prefix(count))
      if kind == 2 {
        try flow?.deliver([packet], engineID: engine.id)
        down += count
        return
      }
      guard kind == 1, pending < 32 else { return }
      pending += 1
      connection.send(
        content: packet,
        completion: .contentProcessed { [weak self] error in
          guard let self, !self.stopped else { return }
          self.pending -= 1
          if error != nil { self.flow?.failure?(BridgeError.engine) }
        })
      if op != 2 { return }
      input = Data()
    }
  }
}

private func endpoint(_ value: String) throws -> Network.NWEndpoint {
  guard let split = value.lastIndex(of: ":"),
    let port = NWEndpoint.Port(String(value[value.index(after: split)...]))
  else { throw BridgeError.invalid }
  let host = String(value[..<split]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
  return .hostPort(host: .init(host), port: port)
}

private final class Events {
  var items = [(UInt32, UInt64, Data)]()
}
final class ProxySession {
  let engine: PacketEngine
  let queue: DispatchQueue
  let context = NWParameters.PrivacyContext(description: "ZNet")
  let name: String
  weak var flow: PacketFlowBridge?
  private var sockets = [UInt64: NWConnection]()
  private var waiting = [UInt64: (Data, Bool)]()
  var gatewayDNS: ((Data) throws -> Void)?
  private var timer: DispatchSourceTimer?
  private var stopped = false
  private var pending = 0
  var up = 0, down = 0
  private var series = [[String: Int]]()
  private var sampledAt = ProcessInfo.processInfo.systemUptime
  private var lastUp = 0, lastDown = 0
  private func sample() {
    let now = ProcessInfo.processInfo.systemUptime
    let elapsed = now - sampledAt
    guard elapsed >= 1 else { return }
    let point = [
      "ts": Int(Date().timeIntervalSince1970),
      "up_bps": Int(Double(up - lastUp) / elapsed),
      "down_bps": Int(Double(down - lastDown) / elapsed),
    ]
    lastUp = up
    lastDown = down
    sampledAt = now
    if series.count == 60 { series.removeFirst() }
    series.append(point)
  }
  var traffic: Object {
    [
      "series_proxy": series,
      "proxy_total": [
        "bytes_up": up, "bytes_down": down,
        "up_bps": series.last?["up_bps"] ?? 0, "down_bps": series.last?["down_bps"] ?? 0,
      ],
    ]
  }
  var connections: [Object] {
    sockets.map {
      [
        "id": String($0.key), "remote": String(describing: $0.value.endpoint), "outbound": name,
        "protocol": "tcp",
      ]
    }
  }
  init(
    _ tx: ConfigTransaction, _ keys: [String: Data], _ engine: PacketEngine, _ queue: DispatchQueue
  ) throws {
    let selected = tx.pointer["outbound"] as? String
    guard
      let node = tx.outbounds.first(where: { item in
        if let selected { return item["name"] as? String == selected }
        return ["socks5", "http"].contains(item["protocol"] as? String ?? "")
      }), let address = node["endpoint"] as? String, let label = node["name"] as? String
    else { throw BridgeError.unsupported }
    name = label
    let server = try endpoint(address)
    var auth = Object()
    if let ref = node["credential_ref"] as? String, let data = keys[ref] { auth = try object(data) }
    var config: ProxyConfiguration
    switch node["protocol"] as? String {
    case "socks5": config = ProxyConfiguration(socksv5Proxy: server)
    case "http":
      config = ProxyConfiguration(
        httpCONNECTProxy: server, tlsOptions: auth["tls"] as? Bool == true ? .init() : nil)
    default: throw BridgeError.unsupported
    }
    config.allowFailover = false
    if let user = auth["username"] as? String {
      config.applyCredential(username: user, password: auth["password"] as? String ?? "")
    }
    context.proxyConfigurations = [config]
    self.engine = engine
    self.queue = queue
  }
  func start(_ flow: PacketFlowBridge) {
    self.flow = flow
    let source = DispatchSource.makeTimerSource(queue: queue)
    source.schedule(deadline: .now(), repeating: 0.025, leeway: .milliseconds(5))
    source.setEventHandler { [weak self] in
      guard let self, !self.stopped else { return }
      self.sample()
      for (id, (data, end)) in self.waiting { self.reply(id, data, end) }
      do { try self.poll(Data()) } catch { self.flow?.failure?(error) }
    }
    timer = source
    source.resume()
  }
  func stop() {
    stopped = true
    timer?.cancel()
    for c in sockets.values { c.cancel() }
    sockets.removeAll()
    waiting.removeAll()
    flush()
  }
  func flush() {
    context.flushCache()
    if !engine.stopping {
      _ = znet_mobile_flush_dns(engine.handle, Int64(ProcessInfo.processInfo.systemUptime * 1000))
    }
  }
  private func connect(_ destination: Network.NWEndpoint) -> NWConnection {
    let p = NWParameters.tcp
    p.setPrivacyContext(context)
    let socket = NWConnection(to: destination, using: p)
    socket.start(queue: queue)
    return socket
  }
  private func close(_ id: UInt64, abort: Bool = true) {
    sockets.removeValue(forKey: id)?.cancel()
    waiting[id] = nil
    if abort && !stopped { _ = znet_mobile_proxy_reply(engine.handle, id, 2, nil, 0) }
  }
  private func reply(_ id: UInt64, _ data: Data, _ end: Bool) {
    guard !stopped, let socket = sockets[id] else { return }
    if !data.isEmpty {
      let n = data.withUnsafeBytes {
        znet_mobile_proxy_reply(
          engine.handle, id, 0, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
      }
      guard n >= 0 else {
        close(id)
        return
      }
      down += Int(n)
      if n < data.count {
        waiting[id] = (Data(data.dropFirst(Int(n))), end)
        return
      }
    }
    waiting[id] = nil
    if end {
      _ = znet_mobile_proxy_reply(engine.handle, id, 1, nil, 0)
      return
    }
    socket.receive(minimumIncompleteLength: 1, maximumLength: 8192) {
      [weak self] bytes, _, done, error in
      guard let self, !self.stopped else { return }
      if error != nil { self.close(id) } else { self.reply(id, bytes ?? Data(), done) }
    }
  }
  func poll(_ data: Data) throws {
    guard !stopped else { return }
    let events = Events()
    let rc = data.withUnsafeBytes { input in
      znet_mobile_proxy_poll(
        engine.handle, input.bindMemory(to: UInt8.self).baseAddress, input.count,
        Int64(ProcessInfo.processInfo.systemUptime * 1000),
        Unmanaged.passUnretained(events).toOpaque()
      ) { ctx, op, id, bytes, n in
        guard let ctx, let bytes else { return }
        Unmanaged<Events>.fromOpaque(ctx).takeUnretainedValue().items.append(
          (op, id, Data(bytes: bytes, count: n)))
      }
    }
    guard rc == 0 else { throw BridgeError.engine }
    var packets = [Data]()
    for (op, id, bytes) in events.items {
      switch op {
      case 0: packets.append(bytes)
      case 1:
        let dest = String(decoding: bytes, as: UTF8.self)
        let target = try endpoint(dest)
        sockets[id] = connect(target)
        reply(id, Data(), false)
      case 2, 3:
        guard pending + bytes.count <= 524288, let socket = sockets[id] else {
          close(id)
          continue
        }
        pending += bytes.count
        socket.send(
          content: bytes, contentContext: op == 3 ? .finalMessage : .defaultMessage,
          isComplete: true,
          completion: .contentProcessed { [weak self] error in
            guard let self, !self.stopped else { return }
            self.pending -= bytes.count
            if error != nil { self.close(id) } else { self.up += bytes.count }
          })
      case 4: close(id, abort: false)
      case 5: try gatewayDNS?(bytes)
      default: throw BridgeError.invalid
      }
    }
    if !packets.isEmpty { try flow?.deliver(packets, engineID: engine.id) }
  }
}
