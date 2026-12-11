import Foundation
import XCTest
@testable import FFSPKit

final class ReceiveFileTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("ffsp-receive-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    func testAnOfferedPathKeepsOnlyItsLastComponent() {
        XCTAssertEqual(ReceiveFile.safeName("Projects/thesis.txt"), "thesis.txt")
        XCTAssertEqual(ReceiveFile.safeName("../../etc/passwd"), "passwd")
        XCTAssertEqual(ReceiveFile.safeName("..\\..\\boot.ini"), "boot.ini")
        XCTAssertEqual(ReceiveFile.safeName(".config/autostart/evil.desktop"), "evil.desktop")
    }

    func testANameCannotHideItselfOrItsExtension() {
        XCTAssertEqual(ReceiveFile.safeName(".bashrc"), "bashrc")
        XCTAssertEqual(ReceiveFile.safeName("invoice\u{202E}fdp.exe"), "invoice_fdp.exe")
        XCTAssertEqual(ReceiveFile.safeName("a\u{1B}[2Jb"), "a_[2Jb")
        XCTAssertEqual(ReceiveFile.safeName(""), "received")
        XCTAssertEqual(ReceiveFile.safeName(".."), "received")
        XCTAssertLessThanOrEqual(ReceiveFile.safeName(String(repeating: "é", count: 300)).utf8.count, ReceiveFile.maxNameBytes)
    }

    func testAReceivedFileNeverReplacesOneAlreadyThere() throws {
        let existing = directory.appendingPathComponent("notes.txt")
        try Data("mine".utf8).write(to: existing)
        let part = try ReceiveFile.createPart(in: directory, name: "notes.txt", transfer: 1)
        try Data("theirs".utf8).write(to: part)

        let landed = try ReceiveFile.install(part: part, in: directory, name: "notes.txt")

        XCTAssertEqual(landed.lastPathComponent, "notes (1).txt")
        XCTAssertEqual(try String(contentsOf: existing, encoding: .utf8), "mine")
        XCTAssertEqual(try String(contentsOf: landed, encoding: .utf8), "theirs")
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path))
    }

    func testAReceivedFileIsNotWrittenThroughASymlink() throws {
        let outside = directory.appendingPathComponent("outside")
        try Data("keep".utf8).write(to: outside)
        try FileManager.default.createSymbolicLink(at: directory.appendingPathComponent("link.conf"), withDestinationURL: outside)
        let part = try ReceiveFile.createPart(in: directory, name: "link.conf", transfer: 2)
        try Data("payload".utf8).write(to: part)

        let landed = try ReceiveFile.install(part: part, in: directory, name: "link.conf")

        XCTAssertEqual(landed.lastPathComponent, "link (1).conf")
        XCTAssertEqual(try String(contentsOf: outside, encoding: .utf8), "keep")
    }

    func testTwoTransfersNeverShareAPartFile() throws {
        let first = try ReceiveFile.createPart(in: directory, name: "a.bin", transfer: 7)
        let second = try ReceiveFile.createPart(in: directory, name: "a.bin", transfer: 7)
        XCTAssertNotEqual(first, second)
        ReceiveFile.discard(part: first)
        XCTAssertFalse(FileManager.default.fileExists(atPath: first.path))
    }

    func testAnOfferListingTooManyFilesIsRefusedBeforeReading() {
        var body: [UInt8] = [1]
        body += UInt32(1).leBytes
        body += UInt32.max.leBytes
        XCTAssertThrowsError(try ControlMessage.decode(body))
    }
}
