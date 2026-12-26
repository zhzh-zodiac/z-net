import Foundation
import Network

final class PathObserver {
  private let monitor = NWPathMonitor()
  private var pending: DispatchWorkItem?
  func start(on queue: DispatchQueue, change: @escaping (NWPath) -> Void) {
    monitor.pathUpdateHandler = { [weak self] path in
      self?.pending?.cancel()
      let item = DispatchWorkItem { change(path) }
      self?.pending = item
      queue.asyncAfter(deadline: .now() + 0.4, execute: item)
    }
    monitor.start(queue: queue)
  }
  func stop() {
    pending?.cancel()
    monitor.cancel()
  }
}
