//
//  LCPrivacyProfile.swift
//  LiveContainerSwiftUI
//
//  Per-container privacy, anti-detect, proxy, and stealth profile model.
//

import Foundation
import Darwin

struct LCDevicePreset: Identifiable, Hashable {
    let id: String              // e.g. "iPhone16,1" (hw.machine / utsname.machine)
    let displayName: String     // e.g. "iPhone 15 Pro"
    let hwModel: String         // e.g. "D83AP" (hw.model)
    let socId: String           // e.g. "T8130" (ARM64 kernel target)
    let gpuName: String         // e.g. "Apple A17 Pro GPU"
    let cpuCount: Int           // logical/physical cores
    let memoryGB: Int           // RAM in GB
    let screenWidth: Int        // logical points
    let screenHeight: Int       // logical points
    let screenScale: Int        // @3x

    var memoryBytes: Int64 {
        return Int64(memoryGB) * 1024 * 1024 * 1024
    }

    static let catalog: [LCDevicePreset] = [
        LCDevicePreset(id: "iPhone17,1", displayName: "iPhone 16 Pro", hwModel: "D93AP", socId: "T8140", gpuName: "Apple A18 Pro GPU", cpuCount: 6, memoryGB: 8, screenWidth: 402, screenHeight: 874, screenScale: 3),
        LCDevicePreset(id: "iPhone17,2", displayName: "iPhone 16 Pro Max", hwModel: "D94AP", socId: "T8140", gpuName: "Apple A18 Pro GPU", cpuCount: 6, memoryGB: 8, screenWidth: 440, screenHeight: 956, screenScale: 3),
        LCDevicePreset(id: "iPhone17,3", displayName: "iPhone 16", hwModel: "D47AP", socId: "T8140", gpuName: "Apple A18 GPU", cpuCount: 6, memoryGB: 8, screenWidth: 393, screenHeight: 852, screenScale: 3),
        LCDevicePreset(id: "iPhone17,4", displayName: "iPhone 16 Plus", hwModel: "D48AP", socId: "T8140", gpuName: "Apple A18 GPU", cpuCount: 6, memoryGB: 8, screenWidth: 430, screenHeight: 932, screenScale: 3),
        LCDevicePreset(id: "iPhone17,5", displayName: "iPhone 16e", hwModel: "V59AP", socId: "T8140", gpuName: "Apple A18 GPU", cpuCount: 6, memoryGB: 8, screenWidth: 390, screenHeight: 844, screenScale: 3),
        LCDevicePreset(id: "iPhone16,1", displayName: "iPhone 15 Pro", hwModel: "D83AP", socId: "T8130", gpuName: "Apple A17 Pro GPU", cpuCount: 6, memoryGB: 8, screenWidth: 393, screenHeight: 852, screenScale: 3),
        LCDevicePreset(id: "iPhone16,2", displayName: "iPhone 15 Pro Max", hwModel: "D84AP", socId: "T8130", gpuName: "Apple A17 Pro GPU", cpuCount: 6, memoryGB: 8, screenWidth: 430, screenHeight: 932, screenScale: 3),
        LCDevicePreset(id: "iPhone15,4", displayName: "iPhone 15", hwModel: "D37AP", socId: "T8120", gpuName: "Apple A16 GPU", cpuCount: 6, memoryGB: 6, screenWidth: 393, screenHeight: 852, screenScale: 3),
        LCDevicePreset(id: "iPhone15,5", displayName: "iPhone 15 Plus", hwModel: "D38AP", socId: "T8120", gpuName: "Apple A16 GPU", cpuCount: 6, memoryGB: 6, screenWidth: 430, screenHeight: 932, screenScale: 3),
        LCDevicePreset(id: "iPhone15,2", displayName: "iPhone 14 Pro", hwModel: "D73AP", socId: "T8120", gpuName: "Apple A16 GPU", cpuCount: 6, memoryGB: 6, screenWidth: 393, screenHeight: 852, screenScale: 3),
        LCDevicePreset(id: "iPhone15,3", displayName: "iPhone 14 Pro Max", hwModel: "D74AP", socId: "T8120", gpuName: "Apple A16 GPU", cpuCount: 6, memoryGB: 6, screenWidth: 430, screenHeight: 932, screenScale: 3),
        LCDevicePreset(id: "iPhone14,7", displayName: "iPhone 14", hwModel: "D27AP", socId: "T8110", gpuName: "Apple A15 GPU", cpuCount: 6, memoryGB: 6, screenWidth: 390, screenHeight: 844, screenScale: 3),
        LCDevicePreset(id: "iPhone14,2", displayName: "iPhone 13 Pro", hwModel: "D63AP", socId: "T8110", gpuName: "Apple A15 GPU", cpuCount: 6, memoryGB: 6, screenWidth: 390, screenHeight: 844, screenScale: 3),
        LCDevicePreset(id: "iPhone14,5", displayName: "iPhone 13", hwModel: "D17AP", socId: "T8110", gpuName: "Apple A15 GPU", cpuCount: 6, memoryGB: 4, screenWidth: 390, screenHeight: 844, screenScale: 3),
    ]

    static var hostMachineIdentifier: String {
        var sysinfo = utsname()
        uname(&sysinfo)
        let mirror = Mirror(reflecting: sysinfo.machine)
        let bytes = mirror.children.compactMap { $0.value as? Int8 }.prefix { $0 != 0 }
        return String(decoding: bytes.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    static var hostScreenDimensions: (width: Int, height: Int)? {
        let machine = hostMachineIdentifier
        if let exact = catalog.first(where: { $0.id == machine }) {
            return (exact.screenWidth, exact.screenHeight)
        }
        switch machine {
        case "iPhone13,2", "iPhone13,3":
            return (390, 844)
        default:
            return nil
        }
    }

    static var compatibleCatalog: [LCDevicePreset] {
        if let dims = hostScreenDimensions {
            let matching = catalog.filter { $0.screenWidth == dims.width && $0.screenHeight == dims.height }
            if matching.count >= 2 {
                return matching
            }
        }
        return catalog
    }

    static func find(_ id: String) -> LCDevicePreset {
        return catalog.first(where: { $0.id == id }) ?? compatibleCatalog[0]
    }
}

struct LCIOSVersionPreset: Identifiable, Hashable {
    let id: String          // e.g. "18.3.1"
    let buildVersion: String
    let darwinRelease: String

    static let catalog: [LCIOSVersionPreset] = [
        LCIOSVersionPreset(id: "auto",   buildVersion: "",       darwinRelease: ""),
        LCIOSVersionPreset(id: "27.0.1", buildVersion: "24A446", darwinRelease: "26.0.0"),
        LCIOSVersionPreset(id: "26.3",   buildVersion: "23D50",  darwinRelease: "25.3.0"),
        LCIOSVersionPreset(id: "18.3.1", buildVersion: "22D72",  darwinRelease: "24.3.0"),
        LCIOSVersionPreset(id: "18.2.1", buildVersion: "22C161", darwinRelease: "24.2.0"),
    ]

    static func find(_ version: String) -> LCIOSVersionPreset {
        return catalog.first(where: { $0.id == version }) ?? catalog[0]
    }
}

struct LCRegionPreset: Identifiable, Hashable {
    let id: String
    let displayName: String
    let timezoneIdentifier: String
    let localeIdentifier: String
    let languageCode: String
    let latitude: Double
    let longitude: Double

    static let catalog: [LCRegionPreset] = [
        LCRegionPreset(id: "us_ny", displayName: "United States (New York)", timezoneIdentifier: "America/New_York", localeIdentifier: "en_US", languageCode: "en-US", latitude: 40.7128, longitude: -74.0060),
        LCRegionPreset(id: "us_la", displayName: "United States (Los Angeles)", timezoneIdentifier: "America/Los_Angeles", localeIdentifier: "en_US", languageCode: "en-US", latitude: 34.0522, longitude: -118.2437),
        LCRegionPreset(id: "mx_cdmx", displayName: "Mexico (CDMX)", timezoneIdentifier: "America/Mexico_City", localeIdentifier: "es_MX", languageCode: "es-MX", latitude: 19.4326, longitude: -99.1332),
        LCRegionPreset(id: "es_mad", displayName: "Spain (Madrid)", timezoneIdentifier: "Europe/Madrid", localeIdentifier: "es_ES", languageCode: "es-ES", latitude: 40.4168, longitude: -3.7038),
        LCRegionPreset(id: "uk_lon", displayName: "United Kingdom (London)", timezoneIdentifier: "Europe/London", localeIdentifier: "en_GB", languageCode: "en-GB", latitude: 51.5074, longitude: -0.1278),
        LCRegionPreset(id: "de_fra", displayName: "Germany (Frankfurt)", timezoneIdentifier: "Europe/Berlin", localeIdentifier: "de_DE", languageCode: "de-DE", latitude: 50.1109, longitude: 8.6821),
        LCRegionPreset(id: "jp_tyo", displayName: "Japan (Tokyo)", timezoneIdentifier: "Asia/Tokyo", localeIdentifier: "ja_JP", languageCode: "ja-JP", latitude: 35.6762, longitude: 139.6503),
        LCRegionPreset(id: "utc", displayName: "UTC (Generic)", timezoneIdentifier: "UTC", localeIdentifier: "en_US", languageCode: "en-US", latitude: 51.5074, longitude: -0.1278),
    ]
}

enum LCIDFAMode: String, CaseIterable, Identifiable {
    case zero = "zero"
    case spoofed = "spoofed"
    case passthrough = "passthrough"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .zero: return "Zero (0000...)"
        case .spoofed: return "Spoofed UUID"
        case .passthrough: return "Passthrough"
        }
    }
}

enum LCProxyType: String, CaseIterable, Identifiable {
    case socks5 = "socks5"
    case http = "http"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .socks5: return "SOCKS5"
        case .http: return "HTTP / HTTPS"
        }
    }
}

struct LCPrivacyProfile: Equatable {
    // Master toggle (default ON)
    var enabled: Bool = true

    // Coherent device profile (default ON; systemVersion "auto" matches host iOS to avoid UIKit/SDK crashes)
    var spoofDeviceProfile: Bool = true
    var devicePresetId: String = "iPhone16,1"
    var deviceName: String = "iPhone"
    var systemVersion: String = "auto"
    var buildVersion: String = ""
    var darwinRelease: String = ""
    var spoofMetalGPU: Bool = true
    var spoofMobileGestalt: Bool = true
    var spoofSysctlAndUname: Bool = true

    // Tracking & Advertising identifiers (default ON)
    var spoofIDFA: Bool = true
    var idfaMode: LCIDFAMode = .zero
    var spoofedIDFA: String = UUID().uuidString
    var denyATTTracking: Bool = true

    // Locale & Timezone (manual: default OFF so direct connections match real IP)
    var spoofLocaleAndTimezone: Bool = false
    var timezoneIdentifier: String = "America/New_York"
    var localeIdentifier: String = "en_US"
    var languageCode: String = "en-US"

    // Privacy Firewall (clipboard & GPS OFF by default for direct IP parity; TCC ON by default)
    var isolatePasteboard: Bool = false
    var spoofLocation: Bool = false
    var fakeLatitude: Double = 40.7128
    var fakeLongitude: Double = -74.0060
    var firewallTCC: Bool = true
    var tccFakeAuthorized: Bool = true

    // WebKit DataStore Isolation & Per-Container Proxy (default ON)
    var isolateWebDataStore: Bool = true
    var webDataStoreUUID: String = UUID().uuidString
    var proxyEnabled: Bool = true
    var proxyType: LCProxyType = .socks5
    var proxyHost: String = ""
    var proxyPort: Int = 1080
    var proxyUsername: String = ""
    var proxyPassword: String = ""
    var blockWithoutProxy: Bool = false

    // WKWebView Anti-Fingerprint (default ON)
    var antiFingerprintWebView: Bool = true
    var blockWebRTCLeak: Bool = true
    var fingerprintSeed: UInt64 = UInt64.random(in: 1...UInt64.max)

    // Stealth Hardening (default ON)
    var stealthHideLiveContainer: Bool = true
    var stealthProcessAndPaths: Bool = true
    var spoofEntitlementsAndSigning: Bool = true

    var devicePreset: LCDevicePreset {
        LCDevicePreset.find(devicePresetId)
    }

    var hasActiveProxyEndpoint: Bool {
        proxyEnabled && !proxyHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && proxyPort > 0 && proxyPort <= 65535
    }

    static func deterministicHash(_ input: String) -> UInt64 {
        // FNV-1a 64-bit hash so existing containers without saved privacyProfile get stable defaults
        var hash: UInt64 = 14695981039346656037
        for byte in input.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 1099511628211
        }
        return hash == 0 ? 1 : hash
    }

    static func deterministicUUID(seed: UInt64, salt: UInt64) -> String {
        var s1 = seed ^ (salt &* 0x9E3779B97F4A7C15)
        var s2 = (seed &* 0xBF58476D1CE4E5B9) ^ salt
        s1 ^= s1 >> 30; s1 = s1 &* 0xBF58476D1CE4E5B9; s1 ^= s1 >> 27; s1 = s1 &* 0x94D049BB133111EB; s1 ^= s1 >> 31
        s2 ^= s2 >> 30; s2 = s2 &* 0xBF58476D1CE4E5B9; s2 ^= s2 >> 27; s2 = s2 &* 0x94D049BB133111EB; s2 ^= s2 >> 31
        var bytes = [UInt8](repeating: 0, count: 16)
        for i in 0..<8 {
            bytes[i] = UInt8((s1 >> (i * 8)) & 0xFF)
            bytes[8 + i] = UInt8((s2 >> (i * 8)) & 0xFF)
        }
        bytes[6] = (bytes[6] & 0x0F) | 0x40
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        let uuid = uuid_t(
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        )
        return UUID(uuid: uuid).uuidString
    }

    static func defaultProfile(forFolderName folderName: String) -> LCPrivacyProfile {
        let seed = deterministicHash(folderName.isEmpty ? UUID().uuidString : folderName)
        let pool = LCDevicePreset.compatibleCatalog
        let device = pool[Int(seed % UInt64(pool.count))]

        var profile = LCPrivacyProfile()
        profile.devicePresetId = device.id
        profile.systemVersion = "auto"
        profile.buildVersion = ""
        profile.darwinRelease = ""
        profile.spoofedIDFA = deterministicUUID(seed: seed, salt: 0x1DFA)
        profile.webDataStoreUUID = deterministicUUID(seed: seed, salt: 0x57EB)
        profile.fingerprintSeed = seed
        return profile
    }

    static func cleanupWebDataStoreFolder(uuidString: String, containerURL: URL? = nil) {
        let fm = FileManager.default
        var uuidsToRemove = Set<String>()
        if !uuidString.isEmpty, UUID(uuidString: uuidString) != nil {
            uuidsToRemove.insert(uuidString)
        }
        if let containerURL {
            let derivedPlist = containerURL.appendingPathComponent("LCWebDataStores.plist")
            if let arr = NSArray(contentsOf: derivedPlist) as? [String] {
                for u in arr where UUID(uuidString: u) != nil {
                    uuidsToRemove.insert(u)
                }
            }
            try? fm.removeItem(at: derivedPlist)
        }
        guard !uuidsToRemove.isEmpty,
              let libDir = fm.urls(for: .libraryDirectory, in: .userDomainMask).first else {
            return
        }
        let storeRoot = libDir
            .appendingPathComponent("WebKit", isDirectory: true)
            .appendingPathComponent("WebsiteData", isDirectory: true)
            .appendingPathComponent("Store", isDirectory: true)
        for u in uuidsToRemove {
            let storeDir = storeRoot.appendingPathComponent(u, isDirectory: true)
            if fm.fileExists(atPath: storeDir.path) {
                try? fm.removeItem(at: storeDir)
            }
        }
    }

    init() {}

    init(dict: [String: Any]?, folderName: String) {
        self = LCPrivacyProfile.defaultProfile(forFolderName: folderName)
        guard let dict else { return }

        if let v = dict["enabled"] as? Bool { enabled = v }
        if let v = dict["spoofDeviceProfile"] as? Bool { spoofDeviceProfile = v }
        if let v = dict["devicePresetId"] as? String, !v.isEmpty { devicePresetId = v }
        if let v = dict["deviceName"] as? String, !v.isEmpty { deviceName = v }
        if let v = dict["systemVersion"] as? String, !v.isEmpty { systemVersion = v }
        if let v = dict["buildVersion"] as? String, !v.isEmpty { buildVersion = v }
        if let v = dict["darwinRelease"] as? String, !v.isEmpty { darwinRelease = v }
        if let v = dict["spoofMetalGPU"] as? Bool { spoofMetalGPU = v }
        if let v = dict["spoofMobileGestalt"] as? Bool { spoofMobileGestalt = v }
        if let v = dict["spoofSysctlAndUname"] as? Bool { spoofSysctlAndUname = v }

        if let v = dict["spoofIDFA"] as? Bool { spoofIDFA = v }
        if let v = dict["idfaMode"] as? String, let mode = LCIDFAMode(rawValue: v) { idfaMode = mode }
        if let v = dict["spoofedIDFA"] as? String, !v.isEmpty { spoofedIDFA = v }
        if let v = dict["denyATTTracking"] as? Bool { denyATTTracking = v }

        if let v = dict["spoofLocaleAndTimezone"] as? Bool { spoofLocaleAndTimezone = v }
        if let v = dict["timezoneIdentifier"] as? String, !v.isEmpty { timezoneIdentifier = v }
        if let v = dict["localeIdentifier"] as? String, !v.isEmpty { localeIdentifier = v }
        if let v = dict["languageCode"] as? String, !v.isEmpty { languageCode = v }

        if let v = dict["isolatePasteboard"] as? Bool { isolatePasteboard = v }
        if let v = dict["spoofLocation"] as? Bool { spoofLocation = v }
        if let v = dict["fakeLatitude"] as? Double { fakeLatitude = v }
        if let v = dict["fakeLongitude"] as? Double { fakeLongitude = v }
        if let v = dict["firewallTCC"] as? Bool { firewallTCC = v }
        if let v = dict["tccFakeAuthorized"] as? Bool { tccFakeAuthorized = v }

        if let v = dict["isolateWebDataStore"] as? Bool { isolateWebDataStore = v }
        if let v = dict["webDataStoreUUID"] as? String, !v.isEmpty { webDataStoreUUID = v }
        if let v = dict["proxyEnabled"] as? Bool { proxyEnabled = v }
        if let v = dict["proxyType"] as? String, let ptype = LCProxyType(rawValue: v) { proxyType = ptype }
        if let v = dict["proxyHost"] as? String { proxyHost = v }
        if let v = dict["proxyPort"] as? Int { proxyPort = v }
        if let v = dict["proxyUsername"] as? String { proxyUsername = v }
        if let v = dict["proxyPassword"] as? String { proxyPassword = v }
        if let v = dict["blockWithoutProxy"] as? Bool { blockWithoutProxy = v }

        if let v = dict["antiFingerprintWebView"] as? Bool { antiFingerprintWebView = v }
        if let v = dict["blockWebRTCLeak"] as? Bool { blockWebRTCLeak = v }
        if let v = dict["fingerprintSeed"] as? NSNumber { fingerprintSeed = v.uint64Value }

        if let v = dict["stealthHideLiveContainer"] as? Bool { stealthHideLiveContainer = v }
        if let v = dict["stealthProcessAndPaths"] as? Bool { stealthProcessAndPaths = v }
        if let v = dict["spoofEntitlementsAndSigning"] as? Bool { spoofEntitlementsAndSigning = v }
    }

    mutating func applyDevicePreset(_ preset: LCDevicePreset) {
        devicePresetId = preset.id
    }

    mutating func applyIOSVersionPreset(_ preset: LCIOSVersionPreset) {
        systemVersion = preset.id
        buildVersion = preset.buildVersion
        darwinRelease = preset.darwinRelease
    }

    mutating func applyRegionPreset(_ preset: LCRegionPreset) {
        spoofLocaleAndTimezone = true
        spoofLocation = true
        timezoneIdentifier = preset.timezoneIdentifier
        localeIdentifier = preset.localeIdentifier
        languageCode = preset.languageCode
        fakeLatitude = preset.latitude
        fakeLongitude = preset.longitude
    }

    mutating func randomizeIdentity() {
        let pool = LCDevicePreset.compatibleCatalog
        let otherDevices = pool.filter { $0.id != devicePresetId }
        let device = otherDevices.randomElement() ?? pool[0]
        applyDevicePreset(device)
        spoofedIDFA = UUID().uuidString
        webDataStoreUUID = UUID().uuidString
        var newSeed = UInt64.random(in: 1...UInt64.max)
        if newSeed == fingerprintSeed { newSeed &+= 1 }
        fingerprintSeed = newSeed == 0 ? 1 : newSeed
    }

    func toDict() -> [String: Any] {
        let preset = devicePreset
        return [
            "enabled": enabled,
            "spoofDeviceProfile": spoofDeviceProfile,
            "devicePresetId": preset.id,
            "deviceDisplayName": preset.displayName,
            "hwModel": preset.hwModel,
            "socId": preset.socId,
            "gpuName": preset.gpuName,
            "cpuCount": preset.cpuCount,
            "memoryBytes": NSNumber(value: preset.memoryBytes),
            "screenWidth": preset.screenWidth,
            "screenHeight": preset.screenHeight,
            "screenScale": preset.screenScale,
            "deviceName": deviceName,
            "systemVersion": systemVersion,
            "buildVersion": buildVersion,
            "darwinRelease": darwinRelease,
            "spoofMetalGPU": spoofMetalGPU,
            "spoofMobileGestalt": spoofMobileGestalt,
            "spoofSysctlAndUname": spoofSysctlAndUname,

            "spoofIDFA": spoofIDFA,
            "idfaMode": idfaMode.rawValue,
            "spoofedIDFA": spoofedIDFA,
            "denyATTTracking": denyATTTracking,

            "spoofLocaleAndTimezone": spoofLocaleAndTimezone,
            "timezoneIdentifier": timezoneIdentifier,
            "localeIdentifier": localeIdentifier,
            "languageCode": languageCode,

            "isolatePasteboard": isolatePasteboard,
            "spoofLocation": spoofLocation,
            "fakeLatitude": fakeLatitude,
            "fakeLongitude": fakeLongitude,
            "firewallTCC": firewallTCC,
            "tccFakeAuthorized": tccFakeAuthorized,

            "isolateWebDataStore": isolateWebDataStore,
            "webDataStoreUUID": webDataStoreUUID,
            "proxyEnabled": proxyEnabled,
            "proxyType": proxyType.rawValue,
            "proxyHost": proxyHost.trimmingCharacters(in: .whitespacesAndNewlines),
            "proxyPort": proxyPort,
            "proxyUsername": proxyUsername,
            "proxyPassword": proxyPassword,
            "blockWithoutProxy": blockWithoutProxy,

            "antiFingerprintWebView": antiFingerprintWebView,
            "blockWebRTCLeak": blockWebRTCLeak,
            "fingerprintSeed": NSNumber(value: fingerprintSeed),

            "stealthHideLiveContainer": stealthHideLiveContainer,
            "stealthProcessAndPaths": stealthProcessAndPaths,
            "spoofEntitlementsAndSigning": spoofEntitlementsAndSigning,
        ]
    }
}
