// Chunk hashing (ffsp-protocol src/transfer/chunk.rs, manifest.rs, verify.rs).
//
// A file is cut into 1 MiB chunks. Each chunk's chaining value (CV) is the BLAKE3 subtree CV of its
// bytes hashed at input offset index * 1 MiB (finalize_non_root). The CVs fold up the BLAKE3 tree
// (split at left_subtree_len) to the root, which equals blake3::hash(file). The offer carries the
// root, ChunkMap pages carry the CVs (256 per page), and the receiver checks that they fold to the
// root before sending TransferReady, then checks every arriving chunk against its CV.
// A file of one chunk (<= 1 MiB) sends no CVs: the chunk is checked against the root directly.

public struct ChunkLayout: Sendable, Equatable {
    public let totalLength: UInt64
    public init(totalLength: UInt64) { self.totalLength = totalLength }

    public var count: Int { Int((totalLength + UInt64(FFSP.chunkLength) - 1) / UInt64(FFSP.chunkLength)) }
    public var isSingleChunk: Bool { count <= 1 }
    public func length(at index: Int) -> Int {
        Int(min(UInt64(FFSP.chunkLength), totalLength - UInt64(index) * UInt64(FFSP.chunkLength)))
    }
    public func offset(of index: Int) -> UInt64 { UInt64(index) * UInt64(FFSP.chunkLength) }
    public var mapPageCount: Int { isSingleChunk ? 0 : (count + FFSP.chunkMapPageLength - 1) / FFSP.chunkMapPageLength }
}

public enum ChunkTree {
    public static func chunkCV(offset: UInt64, payload: ArraySlice<UInt8>) -> [UInt8] {
        var h = BLAKE3()
        h.setInputOffset(offset)
        h.update(payload)
        return h.finalizeNonRoot()
    }

    private static func fold(_ cvs: ArraySlice<[UInt8]>, length: UInt64, isRoot: Bool) -> [UInt8] {
        if !isRoot && cvs.count == 1 { return cvs.first! }
        let leftLength = BLAKE3.leftSubtreeLength(length)
        let boundary = cvs.startIndex + Int(leftLength / UInt64(FFSP.chunkLength))
        let l = fold(cvs[cvs.startIndex ..< boundary], length: leftLength, isRoot: false)
        let r = fold(cvs[boundary...], length: length - leftLength, isRoot: false)
        return isRoot ? BLAKE3.mergeSubtreesRoot(l, r) : BLAKE3.mergeSubtreesNonRoot(l, r)
    }

    public static func foldRoot(_ cvs: [[UInt8]], layout: ChunkLayout) -> [UInt8] {
        precondition(cvs.count == layout.count && layout.count >= 2)
        return fold(cvs[...], length: layout.totalLength, isRoot: true)
    }

    /// CVs (empty for a single chunk) and root of a payload held in memory.
    public static func build(_ payload: [UInt8]) -> (cvs: [[UInt8]], root: [UInt8]) {
        let layout = ChunkLayout(totalLength: UInt64(payload.count))
        if layout.isSingleChunk { return ([], BLAKE3.hash(payload)) }
        let cvs = (0 ..< layout.count).map { i -> [UInt8] in
            let start = i * FFSP.chunkLength
            return chunkCV(offset: layout.offset(of: i), payload: payload[start ..< start + layout.length(at: i)])
        }
        return (cvs, foldRoot(cvs, layout: layout))
    }

    public static func verify(root: [UInt8], layout: ChunkLayout, cvs: [[UInt8]], index: Int, payload: [UInt8]) -> Bool {
        guard index < layout.count, payload.count == layout.length(at: index) else { return false }
        if layout.isSingleChunk { return BLAKE3.hash(payload) == root }
        return chunkCV(offset: layout.offset(of: index), payload: payload[...]) == cvs[index]
    }
}
