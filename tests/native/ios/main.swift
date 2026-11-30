import Foundation

let commands = TunnelCommands()
var resumeSave: (() -> Void)?
var events: [String] = []

// Hold the first preference save until an explicit pause arrives.
commands.enqueue(superseding: true) { current, done in
    resumeSave = { if current() { events.append("start") }; done() }
}
commands.enqueue(superseding: false) { current, done in
    if current() { events.append("arm on demand") }
    done()
}
commands.enqueue(superseding: true) { current, done in
    precondition(current())
    events.append("pause")
    done()
}
resumeSave!()
precondition(events == ["pause"])

// Only the last enable may publish when enable/pause/enable all arrive before reload.
events = []
commands.enqueue(superseding: true) { current, done in
    resumeSave = { if current() { events.append("stale start") }; done() }
}
commands.enqueue(superseding: true) { current, done in
    if current() { events.append("stale pause") }
    done()
}
commands.enqueue(superseding: true) { current, done in
    if current() { events.append("start") }
    done()
}
resumeSave!()
precondition(events == ["start"])
print("Delayed save and rapid enable/pause/enable passed")
