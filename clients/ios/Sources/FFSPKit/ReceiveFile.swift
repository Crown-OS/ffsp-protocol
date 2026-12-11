// Where a received file is written, and how it gets its final name.
//
// Mirrors ffsp-protocol src/engine/receive_file.rs: the offered name is reduced to one safe
// component, bytes go to a hidden part file that only this transfer opened, and the part file is
// moved into place under a name nothing else has, so an offer can never replace or escape to an
// existing file.

import Foundation

public enum ReceiveFile {
    /// The longest name kept, in UTF-8 bytes.
    public static let maxNameBytes = 200

    /// The last path component of an offered name, with anything that could hide or move it taken out.
    public static func safeName(_ offered: String) -> String {
        let last = offered.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last.map(String.init) ?? ""
        var cleaned = String(String.UnicodeScalarView(last.unicodeScalars.map { scalar in
            isUnsafe(scalar) ? "_" : scalar
        }))
        while let first = cleaned.first, first == "." || first.isWhitespace { cleaned.removeFirst() }
        while let tail = cleaned.last, tail.isWhitespace { cleaned.removeLast() }
        if cleaned.isEmpty { cleaned = "received" }
        while cleaned.utf8.count > maxNameBytes { cleaned.removeLast() }
        return cleaned
    }

    static func isUnsafe(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x00 ... 0x1F, 0x7F ... 0x9F: return true // control characters
        case 0x200E, 0x200F, 0x202A ... 0x202E, 0x2066 ... 0x2069: return true // bidi overrides
        default: return scalar == ":"
        }
    }

    /// Creates a new, empty part file for one transfer. Fails rather than open a file that exists.
    public static func createPart(in directory: URL, name: String, transfer: UInt32) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        for attempt in 0 ..< 100 {
            let part = directory.appendingPathComponent(".\(name).\(transfer)-\(attempt).ffsp-part")
            // O_EXCL: only a file this call created is ever written.
            let fd = open(part.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
            if fd >= 0 { close(fd); return part }
            if errno != EEXIST { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        }
        throw POSIXError(.EEXIST)
    }

    /// Moves a finished part file into `directory` under `name`, or "name (n).ext" if that is taken.
    @discardableResult
    public static func install(part: URL, in directory: URL, name: String) throws -> URL {
        for candidate in candidates(for: name) {
            let target = directory.appendingPathComponent(candidate)
            // link(2) fails if the target exists, symlinks included, so nothing is replaced.
            if link(part.path, target.path) == 0 {
                unlink(part.path)
                return target
            }
            if errno == EEXIST { continue }
            // A file system without hard links: check, then move. FileManager.moveItem refuses an
            // existing destination as well.
            if (try? FileManager.default.attributesOfItem(atPath: target.path)) != nil { continue }
            if (try? FileManager.default.destinationOfSymbolicLink(atPath: target.path)) != nil { continue }
            try FileManager.default.moveItem(at: part, to: target)
            return target
        }
        throw POSIXError(.EEXIST)
    }

    /// Removes a part file whose transfer will not finish.
    public static func discard(part: URL) {
        try? FileManager.default.removeItem(at: part)
    }

    static func candidates(for name: String) -> [String] {
        let ns = name as NSString
        let ext = ns.pathExtension
        let stem = ext.isEmpty ? name : ns.deletingPathExtension
        return [name] + (1 ..< 1000).map { n in ext.isEmpty ? "\(stem) (\(n))" : "\(stem) (\(n)).\(ext)" }
    }
}
