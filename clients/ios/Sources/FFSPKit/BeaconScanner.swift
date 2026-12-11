// Bluetooth LE discovery on iOS with CoreBluetooth.
//
// FFSP has no GATT service: nothing is connected over BLE and no characteristic is read or written.
// A CrownOS device only broadcasts the 24-byte service-data beacon under UUID 0xFCF1 (Discovery.swift).
// So the iPhone acts purely as a scanner: it reads the service data from advertisements, matches the
// ephemeral id against the link secrets of computers it has paired with, and then dials that
// computer over Wi-Fi (the beacon carries no address; the address comes from mDNS or the last
// address that worked).
//
// iOS cannot do the opposite: CBPeripheralManager advertises only a local name and service UUIDs,
// never service data, so an iPhone cannot emit an FFSP beacon. Bluetooth Classic RFCOMM, which
// fileshare-linux uses for its "bluetooth" lane, is not available to iOS apps at all.
//
// fileshare-linux 3fd9b8f does not start its BLE beacon (the code exists in
// crates/ffsp-linux/src/discovery/ble.rs but the rig never calls it), so today this scanner only
// finds a computer whose software publishes the beacon.

#if canImport(CoreBluetooth)
import CoreBluetooth
import Foundation

public struct BeaconSighting: Sendable, Identifiable {
    public var id: UUID { peripheral }
    public var peripheral: UUID
    public var advertisement: Discovery.Advertisement
    public var rssi: Int
    /// Device id of the paired computer this beacon belongs to, if any.
    public var pairedDevice: [UInt8]?
}

public final class BeaconScanner: NSObject, CBCentralManagerDelegate, @unchecked Sendable {
    public static let serviceUUID = CBUUID(string: "FCF1")

    private var central: CBCentralManager!
    private let queue = DispatchQueue(label: "ffsp.ble")
    /// (device id, link secret) for every computer paired before.
    private let linkSecrets: [([UInt8], [UInt8])]
    public var onSighting: (@Sendable (BeaconSighting) -> Void)?
    public var onStateChange: (@Sendable (CBManagerState) -> Void)?

    public init(linkSecrets: [([UInt8], [UInt8])]) {
        self.linkSecrets = linkSecrets
        super.init()
        central = CBCentralManager(delegate: self, queue: queue)
    }

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        onStateChange?(central.state)
        if central.state == .poweredOn {
            // Foreground scan with duplicates so a rotating id (every 15 min) is seen promptly.
            central.scanForPeripherals(withServices: [Self.serviceUUID], options: [CBCentralManagerScanOptionAllowDuplicatesKey: true])
        }
    }

    public func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                               advertisementData: [String: Any], rssi RSSI: NSNumber) {
        guard let serviceData = advertisementData[CBAdvertisementDataServiceDataKey] as? [CBUUID: Data],
              let data = serviceData[Self.serviceUUID],
              let adv = Discovery.Advertisement([UInt8](data)) else { return }
        let paired = linkSecrets.first { adv.matches(linkSecret: $0.1) }?.0
        onSighting?(BeaconSighting(peripheral: peripheral.identifier, advertisement: adv, rssi: RSSI.intValue, pairedDevice: paired))
    }

    public func stop() { central.stopScan() }
}
#endif
