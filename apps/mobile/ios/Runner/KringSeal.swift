// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
import CryptoKit
import Foundation

/// Dart-free encryption for the Location Push extension, identical to CircleCipher.seal (kring_core cipher.dart).
/// - XChaCha20-Poly1305 (IETF, as libsodium): subkey = HChaCha20(key, nonce[0..<16]), then ChaChaPoly with nonce 0000 ‖ nonce[16..<24].
/// - body = nonce (24) ‖ ciphertext ‖ tag (16), base64url without padding; aad = "kring1|id|circle|sender|epoch|seq|type".
/// - content = JSON with last field "_s" = Ed25519 over "kring-env1|" ‖ aad ‖ "|" ‖ json, padded to 256 bytes (ISO 7816-4).
/// - Verified against official XChaCha/HChaCha vectors and Dart envelopes (RunnerTests, push_seal_test.dart).
enum KringSeal {
    static let protocolVersion = 1
    static let nonceLength = 24
    static let tagLength = 16
    static let paddingBlock = 256

    enum SealError: Error { case badKey, badNonce, tooShort, badPadding }

    // ------------------------------------------------------------ HChaCha20

    @inline(__always) private static func rotl(_ v: UInt32, _ c: UInt32) -> UInt32 { (v << c) | (v >> (32 - c)) }

    private static func quarter(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 7)
    }

    private static func words(_ b: [UInt8]) -> [UInt32] {
        stride(from: 0, to: b.count, by: 4).map { i in
            UInt32(b[i]) | UInt32(b[i + 1]) << 8 | UInt32(b[i + 2]) << 16 | UInt32(b[i + 3]) << 24
        }
    }

    /// 32-byte subkey from a 32-byte key and a 16-byte nonce.
    static func hchacha20(key: [UInt8], nonce16: [UInt8]) -> [UInt8] {
        precondition(key.count == 32 && nonce16.count == 16)
        var s: [UInt32] = [0x6170_7865, 0x3320_646E, 0x7962_2D32, 0x6B20_6574] + words(key) + words(nonce16)
        for _ in 0..<10 {
            quarter(&s, 0, 4, 8, 12); quarter(&s, 1, 5, 9, 13); quarter(&s, 2, 6, 10, 14); quarter(&s, 3, 7, 11, 15)
            quarter(&s, 0, 5, 10, 15); quarter(&s, 1, 6, 11, 12); quarter(&s, 2, 7, 8, 13); quarter(&s, 3, 4, 9, 14)
        }
        var out: [UInt8] = []
        out.reserveCapacity(32)
        for w in Array(s[0..<4]) + Array(s[12..<16]) {
            out += [UInt8(w & 0xFF), UInt8(w >> 8 & 0xFF), UInt8(w >> 16 & 0xFF), UInt8(w >> 24 & 0xFF)]
        }
        return out
    }

    // ----------------------------------------------------- XChaCha20-Poly1305

    static func xseal(key: [UInt8], nonce: [UInt8], plain: [UInt8], aad: [UInt8]) throws -> (ct: [UInt8], tag: [UInt8]) {
        guard key.count == 32 else { throw SealError.badKey }
        guard nonce.count == nonceLength else { throw SealError.badNonce }
        let sub = SymmetricKey(data: hchacha20(key: key, nonce16: Array(nonce[0..<16])))
        let n = try ChaChaPoly.Nonce(data: [0, 0, 0, 0] + Array(nonce[16..<24]))
        let box = try ChaChaPoly.seal(plain, using: sub, nonce: n, authenticating: aad)
        return (Array(box.ciphertext), Array(box.tag))
    }

    static func xopen(key: [UInt8], nonce: [UInt8], ct: [UInt8], tag: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        guard key.count == 32 else { throw SealError.badKey }
        guard nonce.count == nonceLength else { throw SealError.badNonce }
        let sub = SymmetricKey(data: hchacha20(key: key, nonce16: Array(nonce[0..<16])))
        let n = try ChaChaPoly.Nonce(data: [0, 0, 0, 0] + Array(nonce[16..<24]))
        return Array(try ChaChaPoly.open(ChaChaPoly.SealedBox(nonce: n, ciphertext: ct, tag: tag), using: sub, authenticating: aad))
    }

    // ------------------------------------------------------------ helpers

    static func pad(_ b: [UInt8], block: Int = paddingBlock) -> [UInt8] {
        let total = (b.count + 1 + block - 1) / block * block
        return b + [0x80] + [UInt8](repeating: 0, count: total - b.count - 1)
    }

    static func unpad(_ b: [UInt8]) throws -> [UInt8] {
        var i = b.count - 1
        while i >= 0 && b[i] == 0 { i -= 1 }
        guard i >= 0, b[i] == 0x80 else { throw SealError.badPadding }
        return Array(b[0..<i])
    }

    static func b64url(_ b: [UInt8]) -> String {
        Data(b).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    static func unb64url(_ s: String) -> [UInt8]? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t).map { Array($0) }
    }

    static func randomBytes(_ n: Int) -> [UInt8] {
        var g = SystemRandomNumberGenerator()
        return (0..<n).map { _ in UInt8.random(in: 0...255, using: &g) }
    }

    /// UUIDv7 like uuid7.dart: 48 bits of milliseconds, version 7, variant 10.
    static func uuid7(ms: Int64, random: [UInt8] = randomBytes(16)) -> String {
        var b = random
        for i in 0..<6 { b[i] = UInt8(truncatingIfNeeded: ms >> (8 * (5 - i))) }
        b[6] = 0x70 | (b[6] & 0x0F)
        b[8] = 0x80 | (b[8] & 0x3F)
        let h = b.map { String(format: "%02x", $0) }.joined()
        let c = Array(h)
        return "\(String(c[0..<8]))-\(String(c[8..<12]))-\(String(c[12..<16]))-\(String(c[16..<20]))-\(String(c[20..<32]))"
    }

    static func aad(id: String, circle: String, sender: String, epoch: Int, seq: Int64, type: String) -> [UInt8] {
        Array("kring\(protocolVersion)|\(id)|\(circle)|\(sender)|\(epoch)|\(seq)|\(type)".utf8)
    }

    // ------------------------------------------------------------ envelope

    struct Envelope: Equatable {
        let id, circle, sender: String
        let epoch: Int
        let seq: Int64
        let type: String
        let body: String

        var json: [String: Any] {
            ["v": KringSeal.protocolVersion, "id": id, "circle": circle, "sender": sender, "epoch": epoch, "seq": seq, "type": type, "body": body]
        }
    }

    /// [payloadJson] must be a JSON object ("{...}"). [nonce] and [id] are for tests only.
    static func seal(key: [UInt8], epoch: Int, seed: [UInt8], circle: String, sender: String, seq: Int64, type: String,
                     payloadJson: String, id: String? = nil, nonce: [UInt8]? = nil) throws -> Envelope {
        let envId = id ?? uuid7(ms: Int64(Date().timeIntervalSince1970 * 1000))
        let a = aad(id: envId, circle: circle, sender: sender, epoch: epoch, seq: seq, type: type)
        let signer = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let sig = b64url(Array(try signer.signature(for: Array("kring-env1|".utf8) + a + Array("|".utf8) + Array(payloadJson.utf8))))
        let signed = String(payloadJson.dropLast()) + (payloadJson == "{}" ? "" : ",") + "\"_s\":\"\(sig)\"}"
        let n = nonce ?? randomBytes(nonceLength)
        let box = try xseal(key: key, nonce: n, plain: pad(Array(signed.utf8)), aad: a)
        return Envelope(id: envId, circle: circle, sender: sender, epoch: epoch, seq: seq, type: type, body: b64url(n + box.ct + box.tag))
    }

    /// Open and verify the signature (for the tests): the JSON without "_s", and whether [pk] signed it.
    static func open(key: [UInt8], _ e: Envelope, pk: [UInt8]?) throws -> (json: String, signed: Bool) {
        guard let b = unb64url(e.body), b.count >= nonceLength + tagLength else { throw SealError.tooShort }
        let a = aad(id: e.id, circle: e.circle, sender: e.sender, epoch: e.epoch, seq: e.seq, type: e.type)
        let plain = try unpad(try xopen(key: key, nonce: Array(b[0..<nonceLength]), ct: Array(b[nonceLength..<(b.count - tagLength)]),
                                        tag: Array(b[(b.count - tagLength)...]), aad: a))
        let text = String(decoding: plain, as: UTF8.self)
        guard let r = text.range(of: #""_s":"([A-Za-z0-9_-]{86})"\}$"#, options: .regularExpression) else { return (text, false) }
        let sig = String(text[r].dropFirst(6).dropLast(2))
        var original = String(text[..<r.lowerBound])
        original = original.hasSuffix(",") ? String(original.dropLast()) + "}" : original + "}"
        guard let pk = pk, let sigBytes = unb64url(sig), let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pk) else { return (original, false) }
        let ok = key.isValidSignature(sigBytes, for: Array("kring-env1|".utf8) + a + Array("|".utf8) + Array(original.utf8))
        return (original, ok)
    }

    // ------------------------------------------------------------ point

    /// One point as LocBatch JSON (LocPoint.toJson): only what the extension knows for sure, no status or transport mode.
    static func pointBatch(t: Int64, lat: Double, lng: Double, acc: Double, speed: Double?, heading: Double?, alt: Double?) -> String {
        func r(_ v: Double, _ d: Int) -> String {
            let s = String(format: "%.\(d)f", v)
            return s.contains(".") ? s.replacingOccurrences(of: #"0+$"#, with: "", options: .regularExpression).replacingOccurrences(of: #"\.$"#, with: ".0", options: .regularExpression) : s
        }
        var parts = ["\"t\":\(t)", "\"la\":\(r(lat, 6))", "\"lo\":\(r(lng, 6))", "\"a\":\(r(acc, 1))"]
        if let s = speed, s >= 0 { parts.append("\"s\":\(r(s, 1))") }
        if let h = heading, h >= 0 { parts.append("\"h\":\(Int(h.rounded()))") }
        if let a = alt { parts.append("\"al\":\(Int(a.rounded()))") }
        return "{\"pts\":[{\(parts.joined(separator: ","))}]}"
    }
}

/// The mandate the app writes for this extension (docs/SPEC.md, section 3.6). Pure rules.
struct PushMandate: Equatable {
    struct Circle: Equatable {
        let id: String
        let epoch: Int
        let key: [UInt8]
    }

    let exp: Int64
    let url: String
    let app: String
    let device: String
    let token: String
    let seed: [UInt8]
    let seqFrom: Int64
    let seqTo: Int64
    let circles: [Circle]

    static let version = 1

    /// Only https with a host, or plain http to this machine itself (local development). The host is compared exactly,
    /// so `http://localhost.example.com` or `http://127.0.0.1.example.com` are refused, and user info is not allowed.
    static func allowedURL(_ s: String) -> Bool {
        guard let c = URLComponents(string: s), let scheme = c.scheme?.lowercased(), let host = c.host?.lowercased(), !host.isEmpty,
              c.user == nil, c.password == nil else { return false }
        if scheme == "https" { return true }
        return scheme == "http" && (host == "localhost" || host == "127.0.0.1")
    }

    /// All or nothing: one unknown or missing field = no mandate.
    static func parse(_ json: String) -> PushMandate? {
        guard let d = json.data(using: .utf8), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              (o["v"] as? NSNumber)?.intValue == version,
              let exp = (o["exp"] as? NSNumber)?.int64Value,
              let url = o["url"] as? String, allowedURL(url),
              let app = o["app"] as? String,
              let device = o["device"] as? String, let token = o["token"] as? String,
              let seedS = o["seed"] as? String, let seed = KringSeal.unb64url(seedS), seed.count == 32,
              let seq = o["seq"] as? [NSNumber], seq.count == 2,
              let list = o["circles"] as? [[String: Any]], !list.isEmpty else { return nil }
        var circles: [Circle] = []
        for c in list {
            guard let id = c["id"] as? String, let epoch = (c["epoch"] as? NSNumber)?.intValue,
                  let ks = c["key"] as? String, let key = KringSeal.unb64url(ks), key.count == 32 else { return nil }
            circles.append(Circle(id: id, epoch: epoch, key: key))
        }
        let from = seq[0].int64Value, to = seq[1].int64Value
        guard from > 0, to >= from else { return nil }
        return PushMandate(exp: exp, url: url, app: app, device: device, token: token, seed: seed, seqFrom: from, seqTo: to, circles: circles)
    }

    /// Still valid at [now] (ms)?
    func valid(now: Int64) -> Bool { exp > now && !circles.isEmpty }

    /// Sequence numbers for [n] envelopes after [used] ones from this block; nil = block exhausted.
    func seqs(used: Int64, n: Int) -> [Int64]? {
        let first = seqFrom + used
        guard n > 0, first + Int64(n) - 1 <= seqTo else { return nil }
        return (0..<n).map { first + Int64($0) }
    }
}
