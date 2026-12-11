// The phone's long-term identity and what it remembers about paired computers, in the Keychain.
// Mirrors ffsp-protocol src/link/link_record.rs in spirit: device id, link secret, last address.

#if canImport(Security)
import Foundation
import Security
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public struct PairedComputer: Codable, Sendable, Identifiable, Hashable {
    public var deviceId: [UInt8]
    public var linkSecret: [UInt8]
    public var lastHost: String
    public var lastPort: UInt16
    public var name: String
    public var id: String { deviceId.hex }
}

public enum PeerStore {
    private static let service = "os.crown.ffsp"

    /// The X25519 static key (Noise "s"). Created once; the public key's BLAKE3 derive is our device id.
    public static func staticKey() throws -> Curve25519.KeyAgreement.PrivateKey {
        if let raw = read("static-key") { return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw) }
        let key = Curve25519.KeyAgreement.PrivateKey()
        try write("static-key", key.rawRepresentation)
        return key
    }

    public static func deviceId() throws -> [UInt8] {
        KeySchedule.deviceId(publicKey: Array(try staticKey().publicKey.rawRepresentation))
    }

    public static func pairedComputers() -> [PairedComputer] {
        guard let data = read("paired") else { return [] }
        return (try? JSONDecoder().decode([PairedComputer].self, from: data)) ?? []
    }

    public static func remember(_ computer: PairedComputer) throws {
        var all = pairedComputers().filter { $0.deviceId != computer.deviceId }
        all.append(computer)
        try write("paired", try JSONEncoder().encode(all))
    }

    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
    }

    private static func read(_ account: String) -> Data? {
        var q = query(account)
        q[kSecReturnData as String] = true
        var out: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }

    private static func write(_ account: String, _ data: Data) throws {
        SecItemDelete(query(account) as CFDictionary)
        var q = query(account)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }
}
#endif
