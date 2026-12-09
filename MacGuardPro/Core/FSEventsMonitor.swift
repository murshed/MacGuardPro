import Foundation
import CoreServices

/// Monitors file system changes using FSEvents (stretch goal for endpoint security).
///
/// FSEvents delivers notifications about file system changes to watched paths.
/// Use this alongside code-signing verification for real-time endpoint protection.
public final class FSEventsMonitor {

    public typealias EventHandler = ([String]) -> Void

    private var stream: FSEventStreamRef?
    private let callbackQueue = DispatchQueue(label: "com.macguardpro.fsevents", qos: .utility)

    /// Closure invoked when an event occurs on any watched path.
    public var onEvent: EventHandler?

    public init() {}

    /// Start watching the given paths.
    /// - Parameters:
    ///   - paths: File system paths to monitor (e.g. "/Applications", "~/Library/LaunchAgents").
    ///   - latency: Latency in seconds before events are delivered.
    /// - Returns: `true` if the stream started successfully.
    @discardableResult
    public func start(paths: [String], latency: CFTimeInterval = 1.0) -> Bool {
        guard !paths.isEmpty else { return false }

        let pathsArray = paths as CFArray
        var context = FSEventStreamContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)

        let newStream = FSEventStreamCreate(
            kCFAllocatorDefault,
            { (streamRef, clientCallBackInfo, numEvents, eventPaths, eventFlags, eventIds) in
                let monitor = Unmanaged<FSEventsMonitor>.fromOpaque(clientCallBackInfo!).takeUnretainedValue()
                let paths = unsafeBitCast(eventPaths, to: NSArray.self) as! [String]
                monitor.onEvent?(paths)
            },
            &context,
            pathsArray,
            FSEventStreamEventId(kFSEventStreamEventIdSinceNow),
            latency,
            UInt32(kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagFileEvents)
        )

        guard let stream = newStream else { return false }
        self.stream = stream
        FSEventStreamSetDispatchQueue(stream, callbackQueue)
        return FSEventStreamStart(stream)
    }

    /// Stop watching and release the stream.
    public func stop() {
        if let stream = stream {
            FSEventStreamStop(stream)
            FSEventStreamInvalidate(stream)
            FSEventStreamRelease(stream)
            self.stream = nil
        }
    }

    deinit { stop() }
}