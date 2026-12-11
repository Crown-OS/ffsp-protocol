// Discovery payloads (ffsp-protocol src/discovery/*.rs).
//
// There are NO BLE GATT services or characteristics in FFSP. Bluetooth LE is used only as a
// legacy advertisement carrying service data under the 16-bit UUID 0xFCF1:
//
//  0      1   version (1)
//  1      1   device class (1 laptop, 2 desktop, 3 phone, 4 tablet)
//  2      16  ephemeral id = BLAKE3 keyed(link_secret, epoch u64 LE)[0..16]
//  18     1   epoch low byte (epoch = unix seconds / 900, i.e. it rotates every 15 minutes)
//  19     2   capabilities u16 LE
//  21     3   reserved, zero
//
// The same 24 bytes go in the mDNS TXT record of "_crowncrate._tcp" as d=<hex>, with p=<port>.
// Only a device that already holds the link secret (i.e. was paired) can recognise the id.

import Foundation

public enum Discovery {
    public static let serviceUUID16: UInt16 = 0xFCF1
    public static let serviceUUIDString = "0000FCF1-0000-1000-8000-00805F9B34FB"
    public static let bonjourType = "_crowncrate._tcp"
    public static let epochSeconds: UInt64 = 900
    public static let advertisementLength = 24

    public static func epoch(at date: Date = Date()) -> UInt64 { UInt64(max(date.timeIntervalSince1970, 0)) / epochSeconds }

    public static func ephemeralId(linkSecret: [UInt8], epoch: UInt64) -> [UInt8] {
        Array(BLAKE3.keyedHash(key: linkSecret, epoch.leBytes).prefix(16))
    }

    public struct Advertisement: Equatable, Sendable {
        public var deviceClass: DeviceClass?
        public var ephemeralId: [UInt8]
        public var epochLowByte: UInt8
        public var capabilities: Capabilities

        public init(deviceClass: DeviceClass?, ephemeralId: [UInt8], epochLowByte: UInt8, capabilities: Capabilities) {
            self.deviceClass = deviceClass; self.ephemeralId = ephemeralId; self.epochLowByte = epochLowByte; self.capabilities = capabilities
        }

        public var bytes: [UInt8] {
            [FFSP.protocolVersion, deviceClass?.rawValue ?? 0] + ephemeralId + [epochLowByte] + capabilities.rawValue.leBytes + [0, 0, 0]
        }

        public init?(_ b: [UInt8]) {
            guard b.count == Discovery.advertisementLength, b[0] == FFSP.protocolVersion else { return nil }
            deviceClass = DeviceClass(rawValue: b[1])
            ephemeralId = Array(b[2 ..< 18]); epochLowByte = b[18]
            capabilities = Capabilities(rawValue: UInt16(b[19]) | UInt16(b[20]) << 8)
        }

        /// Is this beacon from the peer we share `linkSecret` with? Tries the current epoch and its
        /// neighbours (clock skew), matching the low byte first.
        public func matches(linkSecret: [UInt8], now: Date = Date()) -> Bool {
            let e = Discovery.epoch(at: now)
            return [e, e &- 1, e + 1].contains { UInt8(truncatingIfNeeded: $0) == epochLowByte && Discovery.ephemeralId(linkSecret: linkSecret, epoch: $0) == ephemeralId }
        }
    }

    /// Parses a TXT record's d= and p= keys.
    public static func parseTXT(_ txt: [String: String]) -> (Advertisement, UInt16)? {
        guard let d = txt["d"], let bytes = [UInt8](hex: d), let adv = Advertisement(bytes),
              let p = txt["p"], let port = UInt16(p) else { return nil }
        return (adv, port)
    }
}
