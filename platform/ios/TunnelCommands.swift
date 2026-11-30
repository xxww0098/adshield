// NetworkExtension preference operations must finish before the next one loads a manager.
import Foundation

final class TunnelCommands {
    private var generation: UInt64 = 0
    private var waiting: [() -> Void] = []
    private var busy = false

    func enqueue(superseding: Bool, _ work: @escaping (@escaping () -> Bool, @escaping () -> Void) -> Void) {
        dispatchPrecondition(condition: .onQueue(.main))
        if superseding { generation &+= 1 }
        let ticket = generation
        waiting.append {
            work({ self.generation == ticket }, { self.next() })
        }
        if !busy { next() }
    }

    private func next() {
        dispatchPrecondition(condition: .onQueue(.main))
        busy = !waiting.isEmpty
        if busy { waiting.removeFirst()() }
    }
}
