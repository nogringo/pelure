import Foundation
import Security

struct CodeIdentity {
    let signingIdentifier: String
    let path: String

    init?(auditToken: Data) {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var url: CFURL?
        var information: CFDictionary?
        let attributes = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopyPath(staticCode, [], &url) == errSecSuccess, let path = (url as URL?)?.path
        else { return nil }
        self.path = path
        SecCodeCopySigningInformation(staticCode, [], &information)
        signingIdentifier = (information as? [CFString: Any])?[kSecCodeInfoIdentifier] as? String ?? ""
    }
}

/// Keyed by audit token, which identifies one run of one process.
final class CodeIdentityCache: @unchecked Sendable {
    private let lock = NSLock()
    private var identities: [Data: CodeIdentity] = [:]

    subscript(auditToken: Data) -> CodeIdentity? {
        if let cached = lock.withLock({ identities[auditToken] }) { return cached }
        guard let identity = CodeIdentity(auditToken: auditToken) else { return nil }
        lock.withLock {
            if identities.count > 2000 { identities.removeAll() }
            identities[auditToken] = identity
        }
        return identity
    }
}
