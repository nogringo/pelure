import Foundation
import TorCore

struct TorError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

private final class Box<T> {
    let continuation: CheckedContinuation<T, Error>
    init(_ continuation: CheckedContinuation<T, Error>) { self.continuation = continuation }

    var pointer: UnsafeMutableRawPointer { Unmanaged.passRetained(self).toOpaque() }
    static func take(_ pointer: UnsafeMutableRawPointer) -> CheckedContinuation<T, Error> {
        Unmanaged<Box<T>>.fromOpaque(pointer).takeRetainedValue().continuation
    }
}

private let receiveData: tc_data_cb = { ctx, data, len, error in
    let continuation = Box<Data>.take(ctx)
    if let error {
        continuation.resume(throwing: TorError(message: String(cString: error)))
    } else if let data, len > 0 {
        continuation.resume(returning: Data(bytes: data, count: len))
    } else {
        continuation.resume(returning: Data())
    }
}

enum Tor {
    static func start(directory: URL) throws {
        let state = directory.appending(path: "state").path
        let cache = directory.appending(path: "cache").path
        if let error = tc_start(state, cache) {
            defer { tc_string_free(error) }
            throw TorError(message: String(cString: error))
        }
    }

    static func stop() { tc_stop() }

    static func statusJSON() -> Data? {
        guard let status = tc_status() else { return nil }
        defer { tc_string_free(status) }
        return Data(String(cString: status).utf8)
    }

    static func newCircuit(app: String) { tc_new_circuit(app) }

    static func connect(app: String, host: String, port: UInt16) async throws -> TorStream {
        try await withCheckedThrowingContinuation { continuation in
            tc_connect(app, host, port, Box(continuation).pointer) { ctx, stream, error in
                let continuation = Box<TorStream>.take(ctx)
                if let stream {
                    continuation.resume(returning: TorStream(stream))
                } else {
                    let message = error.map { String(cString: $0) } ?? "unknown error"
                    continuation.resume(throwing: TorError(message: message))
                }
            }
        }
    }

    static func answerDNS(app: String, query: Data) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            let bytes = [UInt8](query)
            tc_dns(app, bytes, bytes.count, Box(continuation).pointer, receiveData)
        }
    }
}

final class TorStream: @unchecked Sendable {
    private let stream: OpaquePointer

    init(_ stream: OpaquePointer) { self.stream = stream }
    deinit { tc_stream_free(stream) }

    /// Returns empty data at end of stream.
    func read() async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            tc_stream_read(stream, Box(continuation).pointer, receiveData)
        }
    }

    func write(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let bytes = [UInt8](data)
            tc_stream_write(stream, bytes, bytes.count, Box(continuation).pointer) { ctx, error in
                let continuation = Box<Void>.take(ctx)
                if let error {
                    continuation.resume(throwing: TorError(message: String(cString: error)))
                } else {
                    continuation.resume()
                }
            }
        }
    }

    func close() { tc_stream_close(stream) }
}
