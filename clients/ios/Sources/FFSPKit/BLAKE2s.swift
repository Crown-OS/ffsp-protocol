// BLAKE2s-256 (RFC 7693) and HMAC-BLAKE2s, needed by Noise_XX_25519_ChaChaPoly_BLAKE2s.
// CryptoKit has no BLAKE2, so it is written out here.

enum BLAKE2s {
    static let iv: [UInt32] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]
    static let blockLength = 64

    private static func compress(_ h: inout [UInt32], _ block: ArraySlice<UInt8>, _ t: UInt64, _ last: Bool) {
        let m = BLAKE3.words(block)
        var v = h + iv
        v[12] ^= UInt32(truncatingIfNeeded: t); v[13] ^= UInt32(truncatingIfNeeded: t >> 32)
        if last { v[14] = ~v[14] }
        func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
            v[a] = v[a] &+ v[b] &+ x; v[d] = (v[d] ^ v[a]).rotr(16)
            v[c] = v[c] &+ v[d];      v[b] = (v[b] ^ v[c]).rotr(12)
            v[a] = v[a] &+ v[b] &+ y; v[d] = (v[d] ^ v[a]).rotr(8)
            v[c] = v[c] &+ v[d];      v[b] = (v[b] ^ v[c]).rotr(7)
        }
        for s in sigma {
            g(0, 4, 8, 12, m[s[0]], m[s[1]]);  g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]]); g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]]); g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]]); g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for i in 0 ..< 8 { h[i] ^= v[i] ^ v[i + 8] }
    }

    /// Unkeyed BLAKE2s with a 32-byte digest.
    static func hash(_ data: [UInt8]) -> [UInt8] {
        var h = iv
        h[0] ^= 0x0101_0020 // digest length 32, key length 0, fanout 1, depth 1
        var offset = 0
        while data.count - offset > blockLength {
            compress(&h, data[offset ..< offset + blockLength], UInt64(offset + blockLength), false)
            offset += blockLength
        }
        var last = Array(data[offset...]); let t = UInt64(data.count)
        last += [UInt8](repeating: 0, count: blockLength - last.count)
        compress(&h, last[...], t, true)
        return BLAKE3.bytes(h)
    }

    static func hmac(key: [UInt8], _ data: [UInt8]) -> [UInt8] {
        var k = key.count > blockLength ? hash(key) : key
        k += [UInt8](repeating: 0, count: blockLength - k.count)
        let inner = hash(k.map { $0 ^ 0x36 } + data)
        return hash(k.map { $0 ^ 0x5C } + inner)
    }
}
