import Foundation
import Security

struct GatewayFile: Codable {
    let gateways: [String]
}

enum Store {
    static let group = "group.de.klementev.writ"
    private static let service = "de.klementev.writ"
    private static let account = "keys"

    static func directory() throws -> URL {
        guard let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            throw CoreError("the app group \(group) is not available")
        }
        var dir = container.appendingPathComponent("writ", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try dir.setResourceValues(values)
        return dir
    }

    static func packageFile() throws -> URL {
        try directory().appendingPathComponent("package.json")
    }

    static func loadPackage() throws -> Data? {
        let file = try packageFile()
        guard FileManager.default.fileExists(atPath: file.path) else { return nil }
        return try Data(contentsOf: file)
    }

    static func savePackage(_ package: Data) throws {
        try package.write(to: packageFile(), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    static func removePackage() throws {
        do {
            try FileManager.default.removeItem(at: packageFile())
        } catch CocoaError.fileNoSuchFile {
        }
    }

    static func gatewaysFile() throws -> URL {
        try directory().appendingPathComponent("gateways.json")
    }

    static func saveGateways(_ gateways: [String]) throws {
        let data = try JSONEncoder().encode(GatewayFile(gateways: gateways))
        try data.write(to: gatewaysFile(), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    static func chosenGateways() -> [String] {
        guard let url = try? gatewaysFile(), let data = try? Data(contentsOf: url),
              let file = try? JSONDecoder().decode(GatewayFile.self, from: data) else { return [] }
        return file.gateways
    }

    static func removeGateways() throws {
        do {
            try FileManager.default.removeItem(at: gatewaysFile())
        } catch CocoaError.fileNoSuchFile {
        }
    }

    private static func query() -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword,
         kSecAttrService: service,
         kSecAttrAccount: account,
         kSecAttrAccessGroup: group,
         kSecAttrSynchronizable: false]
    }

    static func loadKeys() throws -> Data? {
        var q = query()
        q[kSecReturnData] = true
        q[kSecMatchLimit] = kSecMatchLimitOne
        var item: CFTypeRef?
        switch SecItemCopyMatching(q as CFDictionary, &item) {
        case errSecSuccess:
            guard let data = item as? Data else { throw CoreError("the keys in the Keychain are not data") }
            return data
        case errSecItemNotFound:
            return nil
        case let status:
            throw CoreError("Keychain read failed: \(status)")
        }
    }

    static func saveKeys(_ keys: Data) throws {
        var q = query()
        q[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        q[kSecValueData] = keys
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw CoreError("Keychain write failed: \(status)") }
    }

    static func replaceKeys(_ keys: Data) throws {
        let status = SecItemUpdate(query() as CFDictionary, [kSecValueData: keys] as CFDictionary)
        if status == errSecItemNotFound { throw CoreError("no keys to replace") }
        guard status == errSecSuccess else { throw CoreError("Keychain update failed: \(status)") }
    }

    static func newKeysForJoin() throws -> Data {
        guard try loadPackage() == nil else { throw CoreError("this iPhone is already in a network: leave it first") }
        let keys = try Core.generateKeys()
        if try loadKeys() == nil {
            try saveKeys(keys)
        } else {
            try replaceKeys(keys)
        }
        try removeGateways()
        return keys
    }

    static func removeKeys() throws {
        let status = SecItemDelete(query() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw CoreError("Keychain delete failed: \(status)") }
    }

    static func leave() throws {
        try Core.reset(dir: directory())
        try removePackage()
        try removeGateways()
        try removeKeys()
        for name in ["core.log", "core.log.1"] {
            do {
                try FileManager.default.removeItem(at: directory().appendingPathComponent(name))
            } catch CocoaError.fileNoSuchFile {
            }
        }
    }
}
