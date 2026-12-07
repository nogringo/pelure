import Darwin
import Foundation
import Security

struct ProcessIdentity {
    var signingIdentifier = ""
    let path: String
    /// The app that launched this process, according to macOS.
    var responsiblePath: String?

    /// Path of the program this process works for: commands run in a terminal belong to the terminal.
    var owner: String {
        path.contains(".app/Contents/MacOS/") ? path : responsiblePath ?? path
    }

    /// File name of a system extension or privileged helper, which starts with its bundle identifier.
    /// Only root can write to these folders, whereas anyone can sign a program with any identifier.
    var installedName: String? {
        path.firstMatch(of: /^\/Library\/(?:SystemExtensions\/[^\/]+|PrivilegedHelperTools)\/([^\/]+)/).map { String($0.1) }
    }
}

extension ProcessIdentity {
    init?(auditToken: Data) {
        guard auditToken.count == MemoryLayout<audit_token_t>.size else { return nil }
        var token = auditToken.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        // The sandbox hides many programs from the Security framework, but not from libproc.
        guard let path = Self.readPath({ proc_pidpath_audittoken(&token, $0, $1) }) else { return nil }
        self.path = path
        if let responsible = Self.responsiblePID?(pid_t(bitPattern: token.val.5)), responsible > 0 {
            responsiblePath = Self.readPath { proc_pidpath(responsible, $0, $1) }
        }
        signingIdentifier = Self.signingIdentifier(auditToken) ?? ""
    }

    private static func readPath(_ read: (UnsafeMutableRawPointer, UInt32) -> Int32) -> String? {
        withUnsafeTemporaryAllocation(of: CChar.self, capacity: 4 * Int(MAXPATHLEN)) { buffer in
            read(buffer.baseAddress!, UInt32(buffer.count)) > 0 ? String(cString: buffer.baseAddress!) : nil
        }
    }

    private static func signingIdentifier(_ auditToken: Data) -> String? {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var information: CFDictionary?
        let attributes = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, [], &information) == errSecSuccess
        else { return nil }
        return (information as? [CFString: Any])?[kSecCodeInfoIdentifier] as? String
    }

    /// Private API, absent from the SDK headers.
    private static let responsiblePID: (@convention(c) (pid_t) -> pid_t)? = {
        let defaultHandle = UnsafeMutableRawPointer(bitPattern: -2)
        return dlsym(defaultHandle, "responsibility_get_pid_responsible_for_pid")
            .map { unsafeBitCast($0, to: (@convention(c) (pid_t) -> pid_t).self) }
    }()
}

/// Keyed by audit token, which identifies one run of one process.
final class ProcessIdentityCache: @unchecked Sendable {
    private let lock = NSLock()
    private var identities: [Data: ProcessIdentity] = [:]

    subscript(auditToken: Data) -> ProcessIdentity? {
        if let cached = lock.withLock({ identities[auditToken] }) { return cached }
        guard let identity = ProcessIdentity(auditToken: auditToken) else { return nil }
        lock.withLock {
            if identities.count > 2000 { identities.removeAll() }
            identities[auditToken] = identity
        }
        return identity
    }
}
