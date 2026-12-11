// BLAKE3, written out because CryptoKit has none. Besides plain/keyed/derive-key hashing FFSP needs
// the two "hazmat" extras of the Rust blake3 crate: hashing a subtree at an input offset and
// finalizing it as a non-root chaining value, plus merging two subtree CVs.
// Byte-for-byte checked against blake3 1.x through the test vectors in Tests/.

public struct BLAKE3: Sendable {
    static let iv: [UInt32] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    static let blockLen = 64
    static let chunkLen = 1024
    static let chunkStart: UInt32 = 1 << 0, chunkEnd: UInt32 = 1 << 1, parent: UInt32 = 1 << 2, root: UInt32 = 1 << 3
    static let flagKeyed: UInt32 = 1 << 4, deriveKeyContext: UInt32 = 1 << 5, deriveKeyMaterial: UInt32 = 1 << 6

    // MARK: compression

    @inline(__always) private static func g(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
        s[a] = s[a] &+ s[b] &+ x; s[d] = (s[d] ^ s[a]).rotr(16)
        s[c] = s[c] &+ s[d];      s[b] = (s[b] ^ s[c]).rotr(12)
        s[a] = s[a] &+ s[b] &+ y; s[d] = (s[d] ^ s[a]).rotr(8)
        s[c] = s[c] &+ s[d];      s[b] = (s[b] ^ s[c]).rotr(7)
    }

    static func compress(_ cv: [UInt32], _ m0: [UInt32], _ counter: UInt64, _ blockLen: UInt32, _ flags: UInt32) -> [UInt32] {
        var s = cv + [iv[0], iv[1], iv[2], iv[3], UInt32(truncatingIfNeeded: counter), UInt32(truncatingIfNeeded: counter >> 32), blockLen, flags]
        var m = m0
        for round in 0 ..< 7 {
            g(&s, 0, 4, 8, 12, m[0], m[1]);  g(&s, 1, 5, 9, 13, m[2], m[3])
            g(&s, 2, 6, 10, 14, m[4], m[5]); g(&s, 3, 7, 11, 15, m[6], m[7])
            g(&s, 0, 5, 10, 15, m[8], m[9]); g(&s, 1, 6, 11, 12, m[10], m[11])
            g(&s, 2, 7, 8, 13, m[12], m[13]); g(&s, 3, 4, 9, 14, m[14], m[15])
            if round < 6 {
                m = [m[2], m[6], m[3], m[10], m[7], m[0], m[4], m[13], m[1], m[11], m[12], m[5], m[9], m[14], m[15], m[8]]
            }
        }
        for i in 0 ..< 8 { s[i] ^= s[i + 8]; s[i + 8] ^= cv[i] }
        return s
    }

    static func words<C: Collection>(_ block: C) -> [UInt32] where C.Element == UInt8 {
        var w = [UInt32](repeating: 0, count: 16)
        for (i, b) in block.enumerated() { w[i >> 2] |= UInt32(b) << (8 * UInt32(i & 3)) }
        return w
    }

    static func bytes(_ words: some Collection<UInt32>) -> [UInt8] { words.flatMap { $0.leBytes } }

    struct Output {
        var cv: [UInt32], block: [UInt32], counter: UInt64, blockLen: UInt32, flags: UInt32
        var chainingValue: [UInt32] { Array(BLAKE3.compress(cv, block, counter, blockLen, flags)[0 ..< 8]) }
        func rootBytes(_ n: Int = 32) -> [UInt8] {
            var out: [UInt8] = []; var oc: UInt64 = 0
            while out.count < n { out += BLAKE3.bytes(BLAKE3.compress(cv, block, oc, blockLen, flags | BLAKE3.root)); oc += 1 }
            return Array(out[0 ..< n])
        }
    }

    static func parentOutput(_ l: [UInt32], _ r: [UInt32], _ key: [UInt32], _ flags: UInt32) -> Output {
        Output(cv: key, block: l + r, counter: 0, blockLen: UInt32(blockLen), flags: parent | flags)
    }

    struct ChunkState {
        var cv: [UInt32], counter: UInt64, flags: UInt32
        var block: [UInt8] = [], blocksCompressed = 0
        init(_ key: [UInt32], _ counter: UInt64, _ flags: UInt32) { cv = key; self.counter = counter; self.flags = flags; block.reserveCapacity(64) }
        var length: Int { BLAKE3.blockLen * blocksCompressed + block.count }
        var start: UInt32 { blocksCompressed == 0 ? BLAKE3.chunkStart : 0 }

        mutating func update(_ data: ArraySlice<UInt8>) {
            var i = data.startIndex
            while i < data.endIndex {
                if block.count == BLAKE3.blockLen {
                    cv = Array(BLAKE3.compress(cv, BLAKE3.words(block), counter, UInt32(BLAKE3.blockLen), flags | start)[0 ..< 8])
                    blocksCompressed += 1; block.removeAll(keepingCapacity: true)
                }
                let take = min(BLAKE3.blockLen - block.count, data.endIndex - i)
                block += data[i ..< i + take]; i += take
            }
        }

        var output: Output { Output(cv: cv, block: BLAKE3.words(block), counter: counter, blockLen: UInt32(block.count), flags: flags | start | BLAKE3.chunkEnd) }
    }

    // MARK: incremental hasher

    let key: [UInt32]
    let flags: UInt32
    private var baseCounter: UInt64 = 0
    private var chunk: ChunkState
    private var stack: [[UInt32]] = []
    private var chunksDone: UInt64 = 0

    public init() { self.init(keyWords: BLAKE3.iv, flags: 0) }

    init(keyWords: [UInt32], flags: UInt32) {
        key = keyWords; self.flags = flags; chunk = ChunkState(keyWords, 0, flags)
    }

    public static func keyed(_ key32: [UInt8]) -> BLAKE3 {
        precondition(key32.count == 32)
        return BLAKE3(keyWords: words(key32).prefix(8).map { $0 }, flags: flagKeyed)
    }

    /// blake3::Hasher::new_derive_key(context)
    public static func deriveKey(context: String) -> BLAKE3 {
        var ctx = BLAKE3(keyWords: iv, flags: deriveKeyContext)
        ctx.update(Array(context.utf8))
        return BLAKE3(keyWords: words(ctx.finalize()).prefix(8).map { $0 }, flags: deriveKeyMaterial)
    }

    /// hazmat set_input_offset. FFSP only uses 1 MiB-aligned offsets, which are subtree-aligned.
    public mutating func setInputOffset(_ offset: UInt64) {
        precondition(offset % UInt64(BLAKE3.chunkLen) == 0 && chunksDone == 0 && chunk.length == 0)
        baseCounter = offset / UInt64(BLAKE3.chunkLen)
        chunk = ChunkState(key, baseCounter, flags)
    }

    private mutating func push(_ cv: [UInt32]) {
        stack.append(cv); chunksDone += 1
        var total = chunksDone
        while total & 1 == 0 {
            let r = stack.removeLast(), l = stack.removeLast()
            stack.append(BLAKE3.parentOutput(l, r, key, flags).chainingValue)
            total >>= 1
        }
    }

    @discardableResult
    public mutating func update(_ data: [UInt8]) -> BLAKE3 {
        update(data[...]); return self
    }

    public mutating func update(_ data: ArraySlice<UInt8>) {
        var i = data.startIndex
        while i < data.endIndex {
            if chunk.length == BLAKE3.chunkLen {
                push(chunk.output.chainingValue)
                chunk = ChunkState(key, baseCounter + chunksDone, flags)
            }
            let take = min(BLAKE3.chunkLen - chunk.length, data.endIndex - i)
            chunk.update(data[i ..< i + take]); i += take
        }
    }

    private var finalOutput: Output {
        var out = chunk.output
        for l in stack.reversed() { out = BLAKE3.parentOutput(l, out.chainingValue, key, flags) }
        return out
    }

    public func finalize(length: Int = 32) -> [UInt8] { finalOutput.rootBytes(length) }

    /// hazmat finalize_non_root: the chaining value of the subtree this input forms.
    public func finalizeNonRoot() -> [UInt8] { BLAKE3.bytes(finalOutput.chainingValue) }

    // MARK: one-shot helpers

    public static func hash(_ data: [UInt8]) -> [UInt8] { var h = BLAKE3(); h.update(data[...]); return h.finalize() }
    public static func keyedHash(key: [UInt8], _ data: [UInt8]) -> [UInt8] { var h = keyed(key); h.update(data[...]); return h.finalize() }
    public static func deriveKey(context: String, material: [UInt8]) -> [UInt8] {
        var h = deriveKey(context: context); h.update(material[...]); return h.finalize()
    }

    public static func mergeSubtreesNonRoot(_ l: [UInt8], _ r: [UInt8]) -> [UInt8] {
        bytes(parentOutput(Array(words(l).prefix(8)), Array(words(r).prefix(8)), iv, 0).chainingValue)
    }

    public static func mergeSubtreesRoot(_ l: [UInt8], _ r: [UInt8]) -> [UInt8] {
        parentOutput(Array(words(l).prefix(8)), Array(words(r).prefix(8)), iv, 0).rootBytes()
    }

    /// Length of the left subtree for an input of `n` bytes (largest power-of-two chunk count < total chunks).
    public static func leftSubtreeLength(_ n: UInt64) -> UInt64 {
        let fullChunks = (n - 1) / UInt64(chunkLen)
        var p: UInt64 = 1
        while p * 2 <= fullChunks { p *= 2 }
        return p * UInt64(chunkLen)
    }
}

extension UInt32 {
    @inline(__always) func rotr(_ n: UInt32) -> UInt32 { (self >> n) | (self << (32 - n)) }
}
