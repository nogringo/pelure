import Network
import NetworkExtension

extension NEAppProxyUDPFlow {
    func answerDNS(circuit: String) async {
        await serveDatagrams { query, _ in try? await Tor.answerDNS(app: circuit, query: query) }
    }

    func serveDatagrams(_ reply: @escaping @Sendable (Data, Network.NWEndpoint) async -> Data?) async {
        guard (try? await open(withLocalFlowEndpoint: nil)) != nil else { return }
        while let datagrams = await readBatch(), !datagrams.isEmpty {
            for (query, endpoint) in datagrams {
                Task {
                    if let reply = await reply(query, endpoint) { writeDatagrams([(reply, endpoint)]) { _ in } }
                }
            }
        }
        closeReadWithError(nil)
        closeWriteWithError(nil)
    }

    private func readBatch() async -> [(Data, Network.NWEndpoint)]? {
        await withCheckedContinuation { continuation in
            readDatagrams { datagrams, error in continuation.resume(returning: error == nil ? datagrams : nil) }
        }
    }
}

extension NEAppProxyTCPFlow {
    /// DNS over TCP prefixes each message with its 16-bit length.
    func answerDNS(circuit: String) async {
        guard (try? await open(withLocalFlowEndpoint: nil)) != nil else { return }
        var buffer = Data()
        reading: while let data = try? await read(), !data.isEmpty {
            buffer += data
            while buffer.count >= 2 {
                let length = Int(buffer[0]) << 8 | Int(buffer[1])
                guard buffer.count >= 2 + length else { break }
                let query = Data(buffer.dropFirst(2).prefix(length))
                buffer = Data(buffer.dropFirst(2 + length))
                guard let reply = try? await Tor.answerDNS(app: circuit, query: query),
                      (try? await write(Data([UInt8(reply.count >> 8), UInt8(reply.count & 0xff)]) + reply)) != nil
                else { break reading }
            }
        }
        closeReadWithError(nil)
        closeWriteWithError(nil)
    }
}
