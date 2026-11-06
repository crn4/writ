import Foundation
import Security

struct ChosenRoute: Codable, Hashable {
    let gateway: String
    let prefix: String
}

struct RouteFile: Codable {
    let routes: [ChosenRoute]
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

    static func routesFile() throws -> URL {
        try directory().appendingPathComponent("routes.json")
    }

    static func saveRoutes(_ routes: [ChosenRoute]) throws {
        let data = try JSONEncoder().encode(RouteFile(routes: routes))
        try data.write(to: routesFile(), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    static func removeRoutes() throws {
        do {
            try FileManager.default.removeItem(at: routesFile())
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

    static func withKeys<R>(_ body: (Data) throws -> R) throws -> R {
        guard let keys = try loadKeys() else { throw CoreError("no keys: create them on the Keys screen") }
        return try body(keys)
    }
}
