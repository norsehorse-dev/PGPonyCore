// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NorseHorse

// OpenPGPPacketBuilder.swift
// PGPony
//
// Constructs OpenPGP encrypted messages for Cv25519 ECDH recipients.
// Builds PKESK (tag 1) + SEIPD (tag 18) packets with MDC.
// This is the encrypt side of the native ECDH path.

import Foundation
import CommonCrypto
import CryptoKit
import Security

// MARK: - Customizable armor "Comment:" header (iOS port of the Android feature)
//
// User setting for the "Comment:" header embedded in ASCII-armored PGP output
// (encrypt / sign / encrypt-and-sign). The user can keep the default, write
// their own, or remove it entirely.
//
// This type lives in OpenPGPPacketBuilder.swift on purpose: that file is
// compiled into BOTH the PGPony app target and the PGPonyAction share
// extension target, so the same armorer + setting is available everywhere
// armor is produced without any project membership surgery.
//
// Persistence lives in the host app — in PGPony, the App Group UserDefaults
// suite (group.com.pgpony.shared) reached through the CORE SEAM hooks
// `settingsProvider` / `pubkeySettingsProvider` — so the toggle + custom string
// survive an app restart AND are shared with the share extension. The
// SwiftUI Settings screen binds @AppStorage to the same suite + keys.
//
// SCOPE: this affects message-style armored output only (encrypt, sign,
// encrypt-and-sign). Exported public/secret keys are produced by
// ObjectivePGP's Armor and are deliberately NOT routed through here, so they
// never pick up the comment setting — matching the Android export behavior.
enum ArmorComment {

    /// Default comment text. Matches Android and the canonical domain.
    /// Embedded as: "Comment: PGPony - PGPony.app".
    static let defaultComment = "PGPony - PGPony.app"

    /// Hard cap on the embedded comment length, in characters.
    static let maxLength = 80

    /// App Group UserDefaults keys (shared with the extension + @AppStorage).
    static let includeKey = "armor_comment_include"
    static let textKey = "armor_comment_text"

    /// Sanitize a raw user string so it can NEVER produce a malformed armor
    /// header line. Mirrors the Android ArmorCommentValidator exactly:
    ///   1. Force a single line — drop every CR and LF.
    ///   2. Drop every other control character.
    ///   3. Strip leading ':' characters (and surrounding leading whitespace).
    ///   4. Trim leading/trailing whitespace.
    ///   5. Cap at maxLength, without splitting a Unicode grapheme/scalar pair,
    ///      then trim any trailing space left by the cut.
    /// The result may be empty — callers treat empty as "no header".
    static func sanitize(_ raw: String) -> String {
        // 1 + 2: keep only non-ISO-control scalars (this also removes CR/LF).
        // Matches Java's Character.isISOControl: U+0000–U+001F and U+007F–U+009F.
        var s = String(String.UnicodeScalarView(
            raw.unicodeScalars.filter { scalar in
                let v = scalar.value
                let isISOControl = v <= 0x1F || (v >= 0x7F && v <= 0x9F)
                return !isISOControl
            }
        ))

        // 3: strip leading colons and the whitespace around them.
        s = String(s.drop(while: { $0 == " " || $0 == "\t" }))
        while s.hasPrefix(":") {
            s.removeFirst()
            s = String(s.drop(while: { $0 == " " || $0 == "\t" }))
        }

        // 4: trim both ends.
        s = s.trimmingCharacters(in: .whitespaces)

        // 5: cap by Character count (never splits a grapheme cluster).
        if s.count > maxLength {
            s = String(s.prefix(maxLength))
            s = String(s.reversed().drop(while: { $0 == " " || $0 == "\t" }).reversed())
        }

        return s
    }

    /// Resolve the (toggle, text) pair into the final Comment value, or nil
    /// when no Comment header should be written.
    ///   - toggle OFF                          -> nil (no header)
    ///   - toggle ON but empty after sanitize  -> nil (no header)
    ///   - toggle ON with content              -> the sanitized value
    static func validate(include: Bool, raw: String) -> String? {
        guard include else { return nil }
        let s = sanitize(raw)
        return s.isEmpty ? nil : s
    }

    /// CORE SEAM: injectable hook for the host app to supply the user's
    /// Comment-header preference (toggle + text). The core keeps no app storage
    /// of its own, so a host that wants a persisted/@AppStorage-backed toggle
    /// assigns this once at launch, e.g. from its App Group defaults suite (in
    /// PGPony, `KeychainService.sharedDefaults` under `includeKey`/`textKey`).
    /// The default reproduces PGPony's first-launch behavior: comment ON with
    /// `defaultComment`. Returning (false, _) writes no header.
    static var settingsProvider: () -> (include: Bool, raw: String) = {
        (true, defaultComment)
    }

    /// The validated Comment value to embed. nil means "write no Comment
    /// header". Reads are synchronous, so the crypto/armor path can call this
    /// directly (no cache needed, unlike Android's DataStore which is async).
    static var current: String? {
        let (include, raw) = settingsProvider()
        return validate(include: include, raw: raw)
    }

    /// The header line(s) to splice in directly after the BEGIN line: either
    /// "Comment: <value>\n" or "" (no header). The RFC-required blank-line
    /// separator is added by the armorers themselves, so an empty result
    /// still yields valid, GnuPG-clean armor.
    static func headerBlock() -> String {
        if let c = current, !c.isEmpty { return "Comment: \(c)\n" }
        return ""
    }

    /// v7.1.x — SEPARATE toggle for embedding the Comment in EXPORTED PUBLIC KEYS
    /// (copy / share / save-as-file). Independent of the message toggle above;
    /// reuses the same comment text. Default ON.
    static let pubkeyIncludeKey = "armor_comment_pubkey_include"

    /// The Comment value for public-key exports, or nil for none. Honors the
    /// separate pubkey toggle (default ON) and the shared comment text.
    /// CORE SEAM: injectable hook for the host app's public-key-export Comment
    /// preference (separate toggle, shared text). Default mirrors first launch:
    /// ON with `defaultComment`.
    static var pubkeySettingsProvider: () -> (include: Bool, raw: String) = {
        (true, defaultComment)
    }

    static func pubkeyComment() -> String? {
        let (include, raw) = pubkeySettingsProvider()
        guard include else { return nil }
        let s = sanitize(raw)
        return s.isEmpty ? nil : s
    }

    /// Splice a "Comment: <value>" line into an armored PUBLIC KEY's header, right
    /// after the BEGIN line, when the pubkey toggle is on. ONLY the armor header
    /// is touched — the base64 key body (UID + key material) is never modified,
    /// so this cannot corrupt the key and stays GnuPG-clean. Returns the input
    /// unchanged when no comment should be written or the BEGIN line isn't found.
    static func withPublicKeyComment(_ armored: String) -> String {
        guard let comment = pubkeyComment() else { return armored }
        let begin = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
        guard let beginRange = armored.range(of: begin),
              let newline = armored[beginRange.upperBound...].firstIndex(of: "\n") else {
            return armored
        }
        let insertAt = armored.index(after: newline)
        var result = armored
        result.insert(contentsOf: "Comment: \(comment)\n", at: insertAt)
        return result
    }
}

enum PacketBuilderError: LocalizedError {
    case noRecipients
    case encryptionFailed(String)
    case invalidKeyData(String)
    case sessionKeyGenerationFailed
    case signingFailed(String)

    var errorDescription: String? {
        switch self {
        case .noRecipients: return String(localized: "No recipients specified")
        case .encryptionFailed(let msg): return String(localized: "Packet encryption failed: \(msg)")
        case .invalidKeyData(let msg): return String(localized: "Invalid key data: \(msg)")
        case .sessionKeyGenerationFailed: return String(localized: "Failed to generate random session key")
        case .signingFailed(let msg): return String(localized: "Signing failed: \(msg)")
        }
    }
}

// MARK: - Recipient Info

/// Parsed Cv25519 recipient key info needed for encryption
struct Cv25519Recipient {
    let subkeyPublicKey: [UInt8]     // 32-byte raw X25519 public key, or a NIST point 0x04 || X || Y (8.3.0)
    let subkeyFingerprint: [UInt8]   // 20-byte V4 fingerprint of encryption subkey
    let subkeyID: [UInt8]            // 8-byte key ID (last 8 of fingerprint)
    let kdfHashID: UInt8             // From KDF params (usually SHA-256 = 8)
    let kdfCipherID: UInt8           // From KDF params (usually AES-128 = 7)
    /// 8.3.0 (NIST C): algorithm 18 alone cannot tell Cv25519 from a NIST
    /// curve; the recipient carries which, and the PKESK builder routes on it.
    var curve: ECCurve = .cv25519
    /// 8.4.0 build 9 (plan 5l): the subkey's key version. A LibrePGP v5 X448
    /// subkey keeps the leftmost 20 fingerprint octets in `subkeyFingerprint`
    /// (what its KDF binds, so it is addressed like a v4 ECDH key) and its
    /// whole 32-octet fingerprint here, for a v6 PKESK naming it.
    var keyVersion: UInt8 = 4
    var fullFingerprint: [UInt8]? = nil
}

/// An RSA recipient (the encryption-capable (sub)key) for a v3 PKESK. The session
/// key is encrypted to the modulus with PKCS#1 v1.5 padding.
struct RSARecipient {
    let keyID: [UInt8]      // 8-byte key ID of the encryption (sub)key
    let modulus: [UInt8]    // RSA modulus n, big-endian
    let exponent: [UInt8]   // RSA public exponent e, big-endian
    /// 20-octet v4 fingerprint of the encryption (sub)key; a v6 PKESK (8.3.0,
    /// 4.4) addresses the key by it. Empty when the caller has only the key ID.
    let fingerprint: [UInt8]

    init(keyID: [UInt8], modulus: [UInt8], exponent: [UInt8], fingerprint: [UInt8] = []) {
        self.keyID = keyID
        self.modulus = modulus
        self.exponent = exponent
        self.fingerprint = fingerprint
    }
}

// MARK: - Ed25519 Signing Info

/// Info needed to produce an inline Ed25519 signature during encryption
struct Ed25519SigningInfo {
    let privateKey: Curve25519.Signing.PrivateKey   // CryptoKit signing key
    let keyID: [UInt8]                               // 8-byte key ID of primary key
    let fingerprint: [UInt8]                         // 20-byte fingerprint of primary key
    /// 8.3.0 (planning 4.1): set when the unlocked key is an RFC 9980
    /// composite ML-DSA + EdDSA primary (algorithm 30 or 31). `privateKey` is
    /// then its EdDSA half; this carries the ML-DSA seed and the composite
    /// public material. Every v6 signature builder reads the pair through
    /// `V6SignatureKey(info)`, so the callers that thread an
    /// Ed25519SigningInfo through encrypt-and-sign need no change.
    var composite: CompositeSigningInfo? = nil
    /// 8.4.0 build 9 (plan 5l): set for an Ed448 signing key (LibrePGP v5 or
    /// RFC 9580 v6). `privateKey` is then a throwaway nothing reads: the
    /// message builders check this first, and only
    /// `PGPService.extractDocumentSigningKey` ever sets it, so the key editing
    /// paths (which sign through `privateKey` or V6SignatureKey) never see one.
    var ed448: Ed448SigningKey? = nil
}

// MARK: - RSA Signing Info

/// v8.1.0 build 8 — the RSA counterpart to `Ed25519SigningInfo`. CryptoKit has
/// no RSA support, so the private key is a Security-framework `SecKey` rather
/// than a CryptoKit type; everything else about the shape matches, so a
/// `StreamingBinarySigner` can be built from either the same way.
struct RSASigningInfo {
    let keyID: [UInt8]           // 8-byte key ID of the signing (sub)key
    let fingerprint: [UInt8]     // 20-byte v4 fingerprint of the signing (sub)key
    let privateKey: SecKey
}

/// 8.3.0 (NIST D): an unlocked ECDSA key on a NIST curve, the third shape a
/// v4 signature can be made with.
struct ECDSASigningInfo {
    let curve: NISTCurve
    let scalar: [UInt8]          // big-endian, as read off the MPI
    let keyID: [UInt8]
    let fingerprint: [UInt8]     // 20-byte v4 fingerprint
}

// MARK: - OpenPGP Packet Builder

class OpenPGPPacketBuilder {

    // Default session cipher: AES-128
    private static let defaultSessionCipherID: UInt8 = 7  // AES-128
    private static let defaultSessionKeySize = 16

    // MARK: - Build Encrypted Message

    /// Build a complete OpenPGP encrypted message for Cv25519 ECDH recipients.
    /// Optionally signs the message with an Ed25519 key (inline signature).
    ///
    /// Output format:
    ///   PKESK(recipient1) || ... || SEIPD(encrypted_data)
    ///
    /// When signed, the encrypted payload contains:
    ///   prefix || OnePassSig(tag4) || LiteralData(tag11) || Signature(tag2) || MDC(tag19)
    ///
    /// - Parameters:
    ///   - plaintext: The data to encrypt
    ///   - recipients: Array of Cv25519 recipient key info
    ///   - signingInfo: Optional Ed25519 signing key info (nil = unsigned)
    ///   - filename: Optional filename for literal data packet (nil = empty)
    ///   - armor: If true, returns ASCII-armored output
    /// - Returns: The encrypted OpenPGP message as Data
    /// A session key, the cipher it is for, and the recipient packets that
    /// carry it.
    ///
    /// v8.1.0 §3a — lifted out of `buildEncryptedMessage` so the streaming
    /// large-file path builds its recipient packets the same way rather than a
    /// second way. The branch below is a policy decision, not a mechanical one:
    /// which cipher, which PKESK version, and therefore which SEIPD version the
    /// message ends up in. Two copies of it would eventually disagree, and the
    /// symptom would be a file that a recipient can open at one size and not
    /// another.
    struct SessionKeyEnvelope {
        let sessionKey: [UInt8]
        let cipherID: UInt8
        /// True when every recipient is a v6 key, so the message takes the
        /// v6 PKESK + SEIPD v2 (AEAD) path.
        let isV6: Bool
        let recipientPackets: Data
    }

    static func buildSessionKeyEnvelope(
        recipients: [Cv25519Recipient],
        rsaRecipients: [RSARecipient] = []
    ) throws -> SessionKeyEnvelope {

        guard !recipients.isEmpty || !rsaRecipients.isEmpty else {
            throw PacketBuilderError.noRecipients
        }

        // v6.0 Phase V6-C: the all-v6 path uses AES-256 (algo 9) to match the v6
        // ecosystem (Sequoia sq, GnuPG 2.4), which emit AES-256 for v6 SEIPDv2 and
        // reject AES-128 there by policy. The legacy v3 + SEIPDv1 path stays on
        // AES-128 (the historic default for v4 recipients). RSA recipients are v4,
        // so any RSA recipient forces the legacy path.
        let allV6 = rsaRecipients.isEmpty
            && !recipients.isEmpty
            && recipients.allSatisfy { $0.subkeyFingerprint.count == 32 }
        let cipherID: UInt8 = allV6 ? 9 : defaultSessionCipherID
        let sessionKeySize = allV6 ? 32 : defaultSessionKeySize

        var sessionKey = [UInt8](repeating: 0, count: sessionKeySize)
        guard SecRandomCopyBytes(kSecRandomDefault, sessionKeySize, &sessionKey) == errSecSuccess else {
            throw PacketBuilderError.sessionKeyGenerationFailed
        }

        // When EVERY recipient is a v6 key (32-byte fingerprint), emit v6 PKESK
        // packets, which RFC 9580 requires to precede a v2 SEIPD. If any recipient
        // is a v4 key, fall back to v3 PKESKs so they can still read it.
        var packets = Data()
        if allV6 {
            for recipient in recipients {
                packets.append(try buildV6PKESKPacket(sessionKey: sessionKey, recipient: recipient))
            }
        } else {
            for recipient in recipients {
                packets.append(try buildPKESKPacket(
                    sessionKey: sessionKey,
                    sessionAlgorithmID: defaultSessionCipherID,
                    recipient: recipient
                ))
            }
            for rsaRecipient in rsaRecipients {
                packets.append(try buildRSAPKESKPacket(
                    sessionKey: sessionKey,
                    sessionAlgorithmID: defaultSessionCipherID,
                    recipient: rsaRecipient
                ))
            }
        }

        return SessionKeyEnvelope(
            sessionKey: sessionKey, cipherID: cipherID, isV6: allV6, recipientPackets: packets
        )
    }

    static func buildEncryptedMessage(
        plaintext: Data,
        recipients: [Cv25519Recipient],
        rsaRecipients: [RSARecipient] = [],
        signingInfo: Ed25519SigningInfo? = nil,
        prebuiltSignature: (packet: [UInt8], keyID: [UInt8])? = nil,
        filename: String? = nil,
        armor: Bool = true
    ) throws -> Data {

        guard !recipients.isEmpty || !rsaRecipients.isEmpty else {
            throw PacketBuilderError.noRecipients
        }

        // 1-2. Session key, cipher choice, and the recipient packets.
        let envelope = try buildSessionKeyEnvelope(
            recipients: recipients, rsaRecipients: rsaRecipients
        )
        let sessionKey = envelope.sessionKey
        let cipherID = envelope.cipherID
        var message = envelope.recipientPackets

        if envelope.isV6 {
            let seipd2 = try buildSEIPDv2Packet(
                plaintext: Array(plaintext),
                sessionKey: sessionKey,
                cipherAlgorithmID: cipherID,
                signingInfo: signingInfo,
                prebuiltSignature: prebuiltSignature,
                filename: filename
            )
            message.append(seipd2)
        } else {
            // Encrypt plaintext with session key → SEIPDv1 packet
            let seipd = try buildSEIPDPacket(
                plaintext: Array(plaintext),
                sessionKey: sessionKey,
                sessionAlgorithmID: defaultSessionCipherID,
                signingInfo: signingInfo,
                prebuiltSignature: prebuiltSignature,
                filename: filename
            )
            message.append(seipd)
        }

        // 4. Armor if requested
        if armor {
            let armored = armorMessage(message)
            return armored.data(using: .utf8) ?? message
        }

        return message
    }

    // MARK: - PKESK Packet (Tag 1)

    /// Build a Public-Key Encrypted Session Key packet (tag 1) for ECDH.
    ///
    /// Format (RFC 4880 §5.1 + RFC 6637 §10):
    ///   version(1) || key_id(8) || algorithm(1) || ephemeral_pubkey_MPI || wrapped_key_len(1) || wrapped_key
    private static func buildPKESKPacket(
        sessionKey: [UInt8],
        sessionAlgorithmID: UInt8,
        recipient: Cv25519Recipient
    ) throws -> Data {
        // 8.4.0 build 9 (plan 5l): an RFC 9580 X448 key (algorithm 26) has no
        // ECDH form; it takes its own v3 packet next to v4 recipients.
        if recipient.curve == .x448, recipient.subkeyFingerprint.count == 32 {
            return try buildV3X25519PKESKPacket(sessionKey: sessionKey, sessionAlgorithmID: sessionAlgorithmID,
                                                recipient: recipient)
        }

        let ecdhResult = try Cv25519ECDHService.encryptSessionKey(
            sessionKey: sessionKey,
            sessionAlgorithmID: sessionAlgorithmID,
            recipientPublicKey: recipient.subkeyPublicKey,
            recipientFingerprint: recipient.subkeyFingerprint,
            kdfHashID: recipient.kdfHashID,
            kdfCipherID: recipient.kdfCipherID,
            curve: recipient.curve
        )

        var body: [UInt8] = []

        // Version 3
        body.append(3)

        // Key ID (8 bytes)
        body.append(contentsOf: recipient.subkeyID)

        // Algorithm: ECDH (18)
        body.append(18)

        // Ephemeral public key as MPI
        let ephBits = UInt16(ecdhResult.ephemeralPublicKey.count * 8 - countLeadingZeroBits(ecdhResult.ephemeralPublicKey))
        body.append(UInt8((ephBits >> 8) & 0xFF))
        body.append(UInt8(ephBits & 0xFF))
        body.append(contentsOf: ecdhResult.ephemeralPublicKey)

        // Wrapped session key: length(1) + data
        body.append(UInt8(ecdhResult.wrappedSessionKey.count))
        body.append(contentsOf: ecdhResult.wrappedSessionKey)

        return buildNewFormatPacket(tag: 1, body: Data(body))
    }

    // MARK: - RSA PKESK Packet (Tag 1)

    /// Build a v3 Public-Key Encrypted Session Key packet (tag 1) for an RSA
    /// recipient. The session-key block — cipher algorithm ID, the session key,
    /// and a 2-byte checksum — is encrypted to the recipient's modulus with PKCS#1
    /// v1.5 padding (via the Security framework, which performs the padding and the
    /// modular exponentiation), and the result is stored as a single MPI.
    ///
    /// Format (RFC 4880 §5.1):
    ///   version(3) || key_id(8) || algorithm(1=RSA) || MPI(m^e mod n)
    private static func buildRSAPKESKPacket(
        sessionKey: [UInt8],
        sessionAlgorithmID: UInt8,
        recipient: RSARecipient
    ) throws -> Data {
        // Session-key block: algo(1) || sessionKey || checksum(2, BE sum mod 65536).
        var block: [UInt8] = [sessionAlgorithmID]
        block.append(contentsOf: sessionKey)
        var sum = 0
        for b in sessionKey { sum = (sum + Int(b)) & 0xFFFF }
        block.append(UInt8((sum >> 8) & 0xFF))
        block.append(UInt8(sum & 0xFF))

        let pubKey = try makeRSAPublicSecKey(modulus: recipient.modulus, exponent: recipient.exponent)
        var err: Unmanaged<CFError>?
        guard let cipher = SecKeyCreateEncryptedData(pubKey, .rsaEncryptionPKCS1, Data(block) as CFData, &err) as Data? else {
            let msg = (err?.takeRetainedValue()).map { CFErrorCopyDescription($0) as String } ?? String(localized: "RSA encryption failed")
            throw PacketBuilderError.encryptionFailed(msg)
        }
        let ct = [UInt8](cipher)
        var body: [UInt8] = [3]                  // version 3
        body.append(contentsOf: recipient.keyID) // 8-byte key ID
        body.append(1)                           // public-key algorithm: RSA
        // MPI of the ciphertext m^e mod n.
        let bits = UInt16(ct.count * 8 - countLeadingZeroBits(ct))
        body.append(UInt8((bits >> 8) & 0xFF))
        body.append(UInt8(bits & 0xFF))
        body.append(contentsOf: ct)

        return buildNewFormatPacket(tag: 1, body: Data(body))
    }

    /// Encrypt `plaintext` to an RSA public key with PKCS#1 v1.5, returning the raw
    /// ciphertext (m^e mod n). Same operation `buildRSAPKESKPacket` uses; exposed so
    /// the hardware-key RSA self-test exercises the exact production encryption path.
    static func rsaEncryptPKCS1(plaintext: [UInt8], modulus: [UInt8], exponent: [UInt8]) throws -> [UInt8] {
        let pubKey = try makeRSAPublicSecKey(modulus: modulus, exponent: exponent)
        var err: Unmanaged<CFError>?
        guard let cipher = SecKeyCreateEncryptedData(pubKey, .rsaEncryptionPKCS1, Data(plaintext) as CFData, &err) as Data? else {
            let msg = (err?.takeRetainedValue()).map { CFErrorCopyDescription($0) as String } ?? String(localized: "RSA encryption failed")
            throw PacketBuilderError.encryptionFailed(msg)
        }
        return [UInt8](cipher)
    }

    /// Build a SecKey for an RSA public key from its modulus and exponent. iOS
    /// expects PKCS#1 `RSAPublicKey` DER (SEQUENCE { INTEGER n, INTEGER e }).
    private static func makeRSAPublicSecKey(modulus: [UInt8], exponent: [UInt8]) throws -> SecKey {
        let der = rsaPublicKeyDER(modulus: modulus, exponent: exponent)
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        var err: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(Data(der) as CFData, attrs as CFDictionary, &err) else {
            let msg = (err?.takeRetainedValue()).map { CFErrorCopyDescription($0) as String } ?? String(localized: "Invalid RSA public key")
            throw PacketBuilderError.invalidKeyData(msg)
        }
        return key
    }

    /// DER length octets (short or long form).
    static func derLength(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        var len = n
        var bytes: [UInt8] = []
        while len > 0 { bytes.insert(UInt8(len & 0xFF), at: 0); len >>= 8 }
        return [UInt8(0x80 | bytes.count)] + bytes
    }

    /// DER INTEGER: strip leading zero bytes, then prepend a 0x00 if the high bit
    /// is set so the value stays positive (unsigned big-endian → signed DER).
    static func derInteger(_ value: [UInt8]) -> [UInt8] {
        var v = value
        while v.first == 0x00 && v.count > 1 { v.removeFirst() }
        if let first = v.first, (first & 0x80) != 0 { v.insert(0x00, at: 0) }
        return [0x02] + derLength(v.count) + v
    }

    /// PKCS#1 RSAPublicKey: SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
    static func rsaPublicKeyDER(modulus: [UInt8], exponent: [UInt8]) -> [UInt8] {
        let seq = derInteger(modulus) + derInteger(exponent)
        return [0x30] + derLength(seq.count) + seq
    }

    // MARK: - SEIPD Packet (Tag 18)

    /// Build a Symmetrically Encrypted Integrity Protected Data packet (tag 18).
    ///
    /// Format (RFC 4880 §5.13):
    ///   version(1) || encrypted( prefix(bs+2) || literal_data_packet || MDC_packet )
    ///
    /// The prefix is: bs random bytes + first 2 bytes repeated (for quick check).
    /// Encryption: AES-CFB with zero IV (continuous CFB-128, no resync).
    /// When signingInfo is provided, wraps the literal data in
    /// OnePassSignature(tag4) || LiteralData(tag11) || Signature(tag2).
    static func buildSEIPDPacket(
        plaintext: [UInt8],
        sessionKey: [UInt8],
        sessionAlgorithmID: UInt8,
        signingInfo: Ed25519SigningInfo? = nil,
        prebuiltSignature: (packet: [UInt8], keyID: [UInt8])? = nil,
        filename: String? = nil,
        /// v8.1.0 §3a — TEST SEAM ONLY. Injects the CFB randomisation prefix so
        /// the streaming SEIPD writer can be pinned byte-for-byte against this
        /// implementation. Production callers omit it and get fresh randomness,
        /// exactly as before. `blockSize` bytes; the trailing 2-byte repeat is
        /// still appended here.
        injectedPrefix: [UInt8]? = nil,
        /// v8.1.0 §3a — TEST SEAM ONLY. Fixes the literal packet's embedded
        /// timestamp so two independently built packets are comparable.
        injectedDate: Date? = nil
    ) throws -> Data {

        let blockSize = try cipherBlockSize(for: sessionAlgorithmID)

        // Build the literal data packet that wraps the plaintext
        let literalPacket = buildLiteralDataPacket(data: plaintext, filename: filename, date: injectedDate)

        // Build the inner packet sequence
        var innerPackets: [UInt8]

        if let signer = signingInfo {
            // Signed: OnePassSig || LiteralData || Signature
            // Phase V6-D: a v6 signing key must emit v6 inline framing even when
            // the envelope is SEIPDv1 (e.g. mixed v4 recipients).
            if let ed448 = signer.ed448 {
                // 8.4.0 build 9 (plan 5l): an Ed448 key signs in its own
                // version (v5 hashes this literal packet's metadata).
                innerPackets = try OpenPGP448.inlineSigned(key: ed448, literalPacket: literalPacket, data: plaintext)
            } else if signer.fingerprint.count == 32 {
                let fp = Array(signer.fingerprint.prefix(32))
                // 8.3.0 (4.1): a composite ML-DSA + EdDSA primary signs here
                // too; the algorithm octet and signature come from the signer.
                // 8.5.0 build 11 (plan 3m): its hash too, and the salt length
                // that goes with it (32 octets for ML-DSA-87's SHA-512).
                let v6Signer = V6SignatureKey(signer)
                let sigHash = v6Signer.documentHashAlgorithm()
                var sigSalt = [UInt8](repeating: 0, count: V6SignatureKey.saltLength(forHash: sigHash))
                guard SecRandomCopyBytes(kSecRandomDefault, sigSalt.count, &sigSalt) == errSecSuccess else {
                    throw PacketBuilderError.sessionKeyGenerationFailed
                }
                let onePassSig = buildOnePassSignaturePacketV6(sigType: 0x00, salt: sigSalt, fingerprint: fp,
                                                               pubAlgo: v6Signer.publicKeyAlgorithm,
                                                               hashAlgorithm: sigHash)
                let signaturePacket = try buildBinarySignaturePacketV6(
                    signer: v6Signer,
                    fingerprint: fp,
                    literalBody: plaintext,
                    salt: sigSalt,
                    hashAlgorithm: sigHash
                )
                innerPackets = onePassSig
                innerPackets.append(contentsOf: literalPacket)
                innerPackets.append(contentsOf: signaturePacket)
            } else {
                let onePassSig = buildOnePassSignaturePacket(keyID: signer.keyID)
                let signaturePacket = try buildBinarySignaturePacket(
                    signingKey: signer.privateKey,
                    keyID: signer.keyID,
                    fingerprint: signer.fingerprint,
                    literalBody: plaintext
                )
                innerPackets = onePassSig
                innerPackets.append(contentsOf: literalPacket)
                innerPackets.append(contentsOf: signaturePacket)
            }
        } else if let pre = prebuiltSignature {
            // v6.0 — Phase 9i: inline signature produced on a hardware key.
            // The signature packet was built over this exact plaintext (sig type
            // 0x00) by CardSigner; we only need the matching one-pass packet so
            // the recipient knows a signature follows the literal data.
            let onePassSig = buildOnePassSignaturePacket(keyID: pre.keyID, pubkeyAlgo: signaturePacketPubkeyAlgo(pre.packet),
                                                         hashAlgo: signaturePacketHashAlgo(pre.packet))
            innerPackets = onePassSig
            innerPackets.append(contentsOf: literalPacket)
            innerPackets.append(contentsOf: pre.packet)
        } else {
            // Unsigned: just the literal data
            innerPackets = literalPacket
        }

        // Build prefix: blockSize random bytes + repeat last 2
        var prefix: [UInt8]
        if let injectedPrefix, injectedPrefix.count == blockSize {
            prefix = injectedPrefix
        } else {
            // 8.3.0 (hardening): a failed RNG is an error, not zeros.
            prefix = try SecureRandom.bytes(blockSize)
        }
        prefix.append(prefix[blockSize - 2])
        prefix.append(prefix[blockSize - 1])

        // Assemble plaintext for encryption: prefix || inner_packets || MDC
        var plaintextStream: [UInt8] = prefix
        plaintextStream.append(contentsOf: innerPackets)

        // MDC packet (tag 19): SHA-1 of everything before it including MDC header
        var mdcInput = plaintextStream
        mdcInput.append(0xD3)  // MDC packet tag (new format)
        mdcInput.append(0x14)  // MDC body length = 20

        var sha1 = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        CC_SHA1(mdcInput, CC_LONG(mdcInput.count), &sha1)

        // Append MDC packet
        plaintextStream.append(0xD3)  // Tag 19 new format
        plaintextStream.append(0x14)  // Length 20
        plaintextStream.append(contentsOf: sha1)

        // Encrypt with OpenPGP CFB mode (continuous, no resync)
        let encrypted = try openPGPCFBEncrypt(
            plaintext: plaintextStream,
            key: sessionKey,
            algorithmID: sessionAlgorithmID
        )

        // Build SEIPD body: version(1) + encrypted data
        var seipdBody: [UInt8] = [1]  // Version 1
        seipdBody.append(contentsOf: encrypted)

        return buildNewFormatPacket(tag: 18, body: Data(seipdBody))
    }

    // MARK: - v6 PKESK + SEIPDv2 (RFC 9580) — Phase V6-C

    /// SEIPDv2 chunk size byte: actual chunk = 2^(byte + 6) bytes (here 64 KiB).
    /// v8.1.0 §3a — visibility widened so the streaming v2 writer and reader
    /// use the same constants rather than a second copy of them.
    /// 8.3.0 (K11): 0x06 (4 KiB) to 0x0A (64 KiB), the value Android writes,
    /// so the two apps produce identical message sizes. Readers honour
    /// whatever the packet declares, so anything already encrypted still
    /// opens. The large-file path keeps its own 4 MiB octet (LargeFileCrypto).
    static let seipdV2ChunkSizeByte: UInt8 = 0x0A
    static let aeadOCB: UInt8 = 2

    /// RFC 9580 §5.1.6 — encrypt a session key to an X25519 recipient.
    /// HKDF-SHA256 (no salt, info "OpenPGP X25519",
    /// ikm = ephemeral(32) || recipient(32) || shared(32)) → 16-byte AES-128 KEK,
    /// then AES key wrap of the raw session key (no checksum / padding).
    /// Returns the 32-byte ephemeral public key and the wrapped session key.
    private static func encryptV6X25519SessionKey(
        sessionKey: [UInt8],
        recipientX25519PublicKey: [UInt8]
    ) throws -> (ephemeral: [UInt8], wrapped: [UInt8]) {
        guard recipientX25519PublicKey.count == 32 else {
            throw PacketBuilderError.invalidKeyData(String(localized: "v6 X25519 recipient key must be 32 bytes"))
        }
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let ephemeralPub = Array(ephemeral.publicKey.rawRepresentation)
        let recipientPub = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: Data(recipientX25519PublicKey)
        )
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipientPub)
        let sharedBytes = shared.withUnsafeBytes { Array($0) }

        var ikm = ephemeralPub
        ikm.append(contentsOf: recipientX25519PublicKey)
        ikm.append(contentsOf: sharedBytes)

        let kek = try OpenPGPPacketParser.hkdfSHA256(
            ikm: ikm,
            salt: [],
            info: Array("OpenPGP X25519".utf8),
            outputLength: 16
        )
        let wrapped = try AESKeyWrap.wrap(plaintext: sessionKey, kek: kek)
        return (ephemeralPub, wrapped)
    }

    /// RFC 9580 §5.1.2 / §5.1.6 — v6 PKESK (tag 1) for an X25519 recipient.
    /// Layout: version(6) | size(33) | keyVersion(6) | fingerprint(32) |
    ///         algo(25) | ephemeral(32) | size(1) | wrapped_session_key
    /// The symmetric cipher ID is NOT carried here for a v6 PKESK — it lives in
    /// the SEIPDv2 header.
    private static func buildV6PKESKPacket(
        sessionKey: [UInt8],
        recipient: Cv25519Recipient
    ) throws -> Data {
        guard recipient.subkeyFingerprint.count == 32 else {
            throw PacketBuilderError.invalidKeyData(String(localized: "v6 PKESK needs a 32-byte fingerprint"))
        }
        // 8.4.0 build 9 (plan 5l): X448 (algorithm 26, RFC 9580 5.1.7):
        // 56-octet ephemeral, HKDF-SHA512, AES-256 key wrap.
        let isX448 = recipient.curve == .x448
        let (ephemeral, wrapped) = try isX448
            ? OpenPGP448.nativeWrap(sessionKey: sessionKey, recipientPublic: recipient.subkeyPublicKey)
            : encryptV6X25519SessionKey(
                sessionKey: sessionKey,
                recipientX25519PublicKey: recipient.subkeyPublicKey
            )

        var body: [UInt8] = []
        body.append(6)                                        // PKESK version 6
        body.append(33)                                       // size of (keyVersion + fingerprint)
        body.append(6)                                        // target key version
        body.append(contentsOf: recipient.subkeyFingerprint)  // 32-byte v6 fingerprint
        body.append(isX448 ? 26 : 25)                         // public-key algorithm: X448 or X25519
        body.append(contentsOf: ephemeral)                    // 32-byte ephemeral public key
        body.append(UInt8(wrapped.count))                     // size of following fields (no algo id in v6)
        body.append(contentsOf: wrapped)                      // wrapped session key

        return buildNewFormatPacket(tag: 1, body: Data(body))
    }

    // MARK: - v6 PKESKs for v4 keys, v3 PKESK for v6 X25519 (8.3.0, planning 4.4)

    /// RFC 9580 5.1.2 with a version 4 target: a v6 PKESK for a v4 Cv25519
    /// (ECDH, algorithm 18) key, the form a message with a post-quantum
    /// co-recipient uses for its classical recipients (Android 4.5.x emits the
    /// same). The RFC 6637 KDF and key wrap are the v3 packet's; the header
    /// carries the 20-octet fingerprint and the wrapped block carries no
    /// algorithm octet (RFC 9580 11.5).
    /// Layout: version(6) | size(21) | keyVersion(4) | fingerprint(20) |
    ///         algo(18) | MPI(ephemeral) | len(1) | wrapped_session_key
    private static func buildV6ECDHPKESKPacket(
        sessionKey: [UInt8],
        recipient: Cv25519Recipient
    ) throws -> Data {
        guard recipient.subkeyFingerprint.count == 20 else {
            throw PacketBuilderError.invalidKeyData(String(localized: "v6 ECDH PKESK needs a 20-byte v4 fingerprint"))
        }
        // 8.4.0 build 9 (plan 5l): a LibrePGP v5 X448 subkey is named by its
        // key version (5) and whole fingerprint; the KDF still binds the
        // leftmost 20 octets, which `subkeyFingerprint` holds.
        let named: [UInt8]
        if let full = recipient.fullFingerprint, full.count == 32, recipient.keyVersion == 5 {
            named = [33, 5] + full
        } else {
            named = [21, 4] + recipient.subkeyFingerprint
        }
        let ecdhResult = try Cv25519ECDHService.encryptSessionKey(
            sessionKey: sessionKey,
            sessionAlgorithmID: 0,
            recipientPublicKey: recipient.subkeyPublicKey,
            recipientFingerprint: recipient.subkeyFingerprint,
            kdfHashID: recipient.kdfHashID,
            kdfCipherID: recipient.kdfCipherID,
            includesAlgorithmID: false,
            curve: recipient.curve
        )
        var body: [UInt8] = [6]
        body.append(contentsOf: named)
        body.append(18)
        let ephBits = UInt16(ecdhResult.ephemeralPublicKey.count * 8 - countLeadingZeroBits(ecdhResult.ephemeralPublicKey))
        body.append(UInt8((ephBits >> 8) & 0xFF))
        body.append(UInt8(ephBits & 0xFF))
        body.append(contentsOf: ecdhResult.ephemeralPublicKey)
        body.append(UInt8(ecdhResult.wrappedSessionKey.count))
        body.append(contentsOf: ecdhResult.wrappedSessionKey)
        return buildNewFormatPacket(tag: 1, body: Data(body))
    }

    /// RFC 9580 5.1.2 / 5.1.3 with a version 4 target: a v6 PKESK for a v4 RSA
    /// key. The block is sessionKey || checksum(2), no algorithm octet, PKCS#1
    /// v1.5 encrypted to the modulus and stored as one MPI.
    /// Layout: version(6) | size(21) | keyVersion(4) | fingerprint(20) |
    ///         algo(1) | MPI(m^e mod n)
    private static func buildV6RSAPKESKPacket(
        sessionKey: [UInt8],
        recipient: RSARecipient
    ) throws -> Data {
        guard recipient.fingerprint.count == 20 else {
            throw PacketBuilderError.invalidKeyData(String(localized: "v6 PKESK for an RSA key needs its 20-byte fingerprint"))
        }
        var block: [UInt8] = sessionKey
        var sum = 0
        for b in sessionKey { sum = (sum + Int(b)) & 0xFFFF }
        block.append(UInt8((sum >> 8) & 0xFF))
        block.append(UInt8(sum & 0xFF))
        let ct = try rsaEncryptPKCS1(plaintext: block, modulus: recipient.modulus, exponent: recipient.exponent)
        var body: [UInt8] = [6, 21, 4]
        body.append(contentsOf: recipient.fingerprint)
        body.append(1)
        let bits = UInt16(ct.count * 8 - countLeadingZeroBits(ct))
        body.append(UInt8((bits >> 8) & 0xFF))
        body.append(UInt8(bits & 0xFF))
        body.append(contentsOf: ct)
        return buildNewFormatPacket(tag: 1, body: Data(body))
    }

    /// RFC 9580 5.1.1 / 5.1.6: a v3 PKESK for a v6 X25519 key, used when a v6
    /// key shares a SEIPDv1 message with v4 keys (the container is chosen per
    /// message, and a v4 recipient cannot read SEIPDv2). Same HKDF and key
    /// wrap as the v6 packet; in v3 the size-prefixed field starts with the
    /// symmetric algorithm octet.
    /// Layout: version(3) | keyID(8) | algo(25) | ephemeral(32) | size(1) |
    ///         cipher(1) | wrapped_session_key
    private static func buildV3X25519PKESKPacket(
        sessionKey: [UInt8],
        sessionAlgorithmID: UInt8,
        recipient: Cv25519Recipient
    ) throws -> Data {
        guard recipient.subkeyFingerprint.count == 32 else {
            throw PacketBuilderError.invalidKeyData(String(localized: "v3 X25519 PKESK is for a v6 key (32-byte fingerprint)"))
        }
        // 8.4.0 build 9 (plan 5l): the same for X448 (algorithm 26).
        let isX448 = recipient.curve == .x448
        let (ephemeral, wrapped) = try isX448
            ? OpenPGP448.nativeWrap(sessionKey: sessionKey, recipientPublic: recipient.subkeyPublicKey)
            : encryptV6X25519SessionKey(
                sessionKey: sessionKey,
                recipientX25519PublicKey: recipient.subkeyPublicKey
            )
        var body: [UInt8] = [3]
        body.append(contentsOf: recipient.subkeyID)
        body.append(isX448 ? 26 : 25)
        body.append(contentsOf: ephemeral)
        body.append(UInt8(wrapped.count + 1))
        body.append(sessionAlgorithmID)
        body.append(contentsOf: wrapped)
        return buildNewFormatPacket(tag: 1, body: Data(body))
    }

    // MARK: - Composite (RFC 9980, algorithms 35/36) Encrypt

    /// A recipient's RFC 9980 composite encryption subkey, parsed from its v6
    /// public-subkey packet. v8.2.0 §1: `suite` selects 768+X25519 (algo 35)
    /// or 1024+X448 (algo 36). The `x25519Public` field name is kept from the
    /// 768-only era and holds the X448 point (56 octets) for the 1024 suite;
    /// renaming it would churn every call site for no wire-level gain.
    struct CompositeRecipient {
        let subkeyFingerprint: [UInt8]  // 32-byte v6 fingerprint of the subkey, or 20-byte v4 SHA-1 (8.3.0, 4.3)
        let x25519Public: [UInt8]       // ECC public: 32 (X25519) or 56 (X448)
        let mlkemPublic: [UInt8]        // ML-KEM public: 1184 (768) or 1568 (1024)
        let suite: CompositeSuite

        init(subkeyFingerprint: [UInt8], x25519Public: [UInt8], mlkemPublic: [UInt8],
             suite: CompositeSuite = .ietf768) {
            self.subkeyFingerprint = subkeyFingerprint
            self.x25519Public = x25519Public
            self.mlkemPublic = mlkemPublic
            self.suite = suite
        }
    }

    /// Encrypt to a single RFC 9980 composite recipient (algorithm 35 or 36).
    /// Emits a v6 PKESK followed by a SEIPDv2 (AES-256-OCB) packet, the exact
    /// inverse of OpenPGPPacketParser's composite decrypt path, and the wire
    /// format Sequoia (sq) produces and consumes for the 768 suite. The 1024
    /// layout is identical apart from the algorithm id and sizes, as
    /// interop-proven on Android against gpg 2.5.x. 8.3.0 (4.4): the one
    /// recipient case of `buildMultiRecipientMessage`.
    static func buildCompositeEncryptedMessage(
        plaintext: Data,
        recipient: CompositeRecipient,
        signingInfo: Ed25519SigningInfo? = nil,
        filename: String? = nil,
        armor: Bool = true
    ) throws -> Data {
        try buildMultiRecipientMessage(
            plaintext: plaintext, recipients: [.composite(recipient)],
            signingInfo: signingInfo, filename: filename, armor: armor)
    }

    /// The composite session key plus its built v6 PKESK, factored out so the
    /// streaming large-file path can emit the identical recipient packet as
    /// `buildCompositeEncryptedMessage` and then stream the SEIPD v2 body itself.
    struct CompositeEnvelope {
        let sessionKey: [UInt8]
        let pkesk: Data
    }

    /// Encapsulate a fresh AES-256 session key to a composite recipient and build
    /// the v6 PKESK (algorithm 35/36). Byte-for-byte the same recipient packet
    /// `buildCompositeEncryptedMessage` produces.
    static func buildCompositeSessionKeyEnvelope(recipient: CompositeRecipient) throws -> CompositeEnvelope {
        let envelope = try buildMultiRecipientEnvelope(recipients: [.composite(recipient)])
        return CompositeEnvelope(sessionKey: envelope.sessionKey, pkesk: envelope.recipientPackets)
    }

    /// v6 PKESK, algorithm 35/36: fingerprint header, then the
    /// algorithm-specific fields at the suite's sizes:
    /// ecdhCipherText || mlkemCipherText || len(1) || wrappedSessionKey.
    private static func buildCompositePKESKPacket(
        sessionKey: [UInt8],
        recipient: CompositeRecipient
    ) throws -> Data {
        // 8.3.0 (4.3): the PKESK stays v6 (SEIPDv2 pairing), but the target key
        // version octet and fingerprint follow the recipient's own key version:
        // 6 with a 32-octet fingerprint, or 4 with the 20-octet SHA-1 of a v4
        // algorithm 35 subkey (RFC 9580 5.1). Android reads both.
        guard recipient.subkeyFingerprint.count == 32 || recipient.subkeyFingerprint.count == 20 else {
            throw PacketBuilderError.invalidKeyData(String(localized: "composite PKESK needs a 32-byte v6 or 20-byte v4 fingerprint"))
        }
        let targetKeyVersion: UInt8 = recipient.subkeyFingerprint.count == 32 ? 6 : 4
        // Composite KEM to a 32-octet KEK, then RFC 3394 key-wrap the session key.
        let enc = try CompositeKEMService.encapsulate(
            mlkemPublicKey: Data(recipient.mlkemPublic),
            ecdhPublicKey: Data(recipient.x25519Public),
            suite: recipient.suite
        )
        let wrapped = try AESKeyWrap.wrap(plaintext: sessionKey, kek: Array(enc.kek))  // 40 octets
        var body: [UInt8] = []
        body.append(6)                                        // PKESK version 6
        body.append(UInt8(1 + recipient.subkeyFingerprint.count))  // size of (keyVersion + fingerprint): 33 or 21
        body.append(targetKeyVersion)                         // target key version: 6 or 4
        body.append(contentsOf: recipient.subkeyFingerprint)  // 32-byte v6 or 20-byte v4 fingerprint
        body.append(recipient.suite.algId)                    // public-key algorithm: 35 or 36
        body.append(contentsOf: Array(enc.ecdhCipherText))    // V (32 or 56)
        body.append(contentsOf: Array(enc.mlkemCipherText))   // ML-KEM ciphertext (1088 or 1568)
        body.append(UInt8(wrapped.count))                     // size of wrapped session key (40)
        body.append(contentsOf: wrapped)                      // wrapped session key
        return buildNewFormatPacket(tag: 1, body: Data(body))
    }

    /// 8.5.1 (PGPonyCore #6): the v3 PKESK for an ML-KEM composite (RFC
    /// 9980 4.3.1 and A.2.3), for a SEIPDv1 message. The recipient is the
    /// subkey's 8-octet key ID, and the cipher rides in clear before the
    /// wrapped session key, because SEIPDv1 names none; AES only. The inverse
    /// of the v3 branch of `OpenPGPPacketParser.parsePKESKv3`:
    ///   3 | keyID(8) | algo | ecdhCipherText | mlkemCipherText | len(1) | cipher(1) | wrapped
    private static func buildV3CompositePKESKPacket(
        sessionKey: [UInt8],
        sessionAlgorithmID: UInt8,
        recipient: CompositeRecipient
    ) throws -> Data {
        guard [7, 8, 9].contains(sessionAlgorithmID) else {
            throw PacketBuilderError.invalidKeyData(String(localized: "a v3 composite PKESK needs AES"))
        }
        let keyID: [UInt8]
        switch recipient.subkeyFingerprint.count {
        case 32: keyID = Array(recipient.subkeyFingerprint.prefix(8))   // v6: the first 8 octets
        case 20: keyID = Array(recipient.subkeyFingerprint.suffix(8))   // v4: the last 8 octets
        default:
            throw PacketBuilderError.invalidKeyData(String(localized: "composite PKESK needs a 32-byte v6 or 20-byte v4 fingerprint"))
        }
        let enc = try CompositeKEMService.encapsulate(
            mlkemPublicKey: Data(recipient.mlkemPublic),
            ecdhPublicKey: Data(recipient.x25519Public),
            suite: recipient.suite
        )
        let wrapped = try AESKeyWrap.wrap(plaintext: sessionKey, kek: Array(enc.kek))
        var body: [UInt8] = [3]
        body.append(contentsOf: keyID)
        body.append(recipient.suite.algId)
        body.append(contentsOf: Array(enc.ecdhCipherText))
        body.append(contentsOf: Array(enc.mlkemCipherText))
        body.append(UInt8(wrapped.count + 1))
        body.append(sessionAlgorithmID)
        body.append(contentsOf: wrapped)
        return buildNewFormatPacket(tag: 1, body: Data(body))
    }

    // MARK: - Recipient features (8.5.1, PGPonyCore #6)

    /// What a recipient's certificate says about the encrypted container:
    /// whether it takes SEIPDv2 (Features subpacket, bit 0x08; nil when the
    /// certificate has no Features subpacket) and its preferred symmetric
    /// algorithms (nil when it lists none).
    struct RecipientFeatures: Equatable {
        let seipdV2: Bool?
        let symmetricPreferences: [UInt8]?
        let isV6Key: Bool

        /// RFC 9580 13.7: a v6 key with no Features subpacket takes SEIPDv2.
        var takesSEIPDv2: Bool { seipdV2 ?? isV6Key }
    }

    /// Read `RecipientFeatures` from a transferable public key: the newest
    /// direct-key signature (0x1F) by the primary that carries the subpacket,
    /// else the newest User ID certification (0x10 to 0x13) by the primary
    /// that does, each looked up separately for Features and for the cipher
    /// preferences. Nil when there is no primary key packet.
    static func recipientFeatures(publicKeyData: [UInt8]) -> RecipientFeatures? {
        guard let packets = try? OpenPGPPacketParser.parsePackets(data: publicKeyData),
              let primary = packets.first(where: { $0.tag == 6 || $0.tag == 5 }),
              let version = primary.body.first else { return nil }
        let isV6 = version == 6
        let primaryBody: [UInt8]
        if primary.tag == 5 {
            if isV6, primary.body.count >= 10 {
                let n = Int(primary.body[6]) << 24 | Int(primary.body[7]) << 16 | Int(primary.body[8]) << 8 | Int(primary.body[9])
                primaryBody = Array(primary.body.prefix(10 + n))
            } else {
                primaryBody = OpenPGPPacketParser.v4PublicPrefix(secretBody: primary.body) ?? primary.body
            }
        } else {
            primaryBody = primary.body
        }
        let primaryKeyID: [UInt8] = isV6
            ? Array(OpenPGPPacketParser.computeV6Fingerprint(packetBody: primaryBody).prefix(8))
            : Array(OpenPGPPacketParser.computeV4Fingerprint(packetBody: primaryBody).suffix(8))

        var direct: [OpenPGPPacketParser.ParsedSignature] = []
        var certs: [OpenPGPPacketParser.ParsedSignature] = []
        for packet in packets {
            if packet.tag == 14 || packet.tag == 7 { break }   // the primary's own signatures come first
            guard packet.tag == 2, let sig = try? OpenPGPPacketParser.parseSignaturePacket(body: packet.body) else { continue }
            if let issuer = sig.issuerKeyID, issuer != primaryKeyID { continue }
            if sig.signatureType == 0x1F { direct.append(sig) }
            else if (0x10...0x13).contains(sig.signatureType) { certs.append(sig) }
        }
        func newestValue(_ type: UInt8) -> [UInt8]? {
            for group in [direct, certs] {
                let carrying = group.filter { sig in sig.hashedSubpackets.contains { $0.type == type } }
                if let sig = carrying.max(by: { ($0.creationTime ?? .distantPast) < ($1.creationTime ?? .distantPast) }) {
                    return sig.hashedSubpackets.first { $0.type == type }?.data
                }
            }
            return nil
        }
        let features = newestValue(30)
        return RecipientFeatures(
            seipdV2: features.map { ($0.first ?? 0) & 0x08 != 0 },
            symmetricPreferences: newestValue(11),
            isV6Key: isV6
        )
    }

    /// The container for a set of recipients: SEIPDv2 only when every one
    /// takes it, and for SEIPDv1 the first of AES-256, AES-192 and AES-128
    /// that every recipient listing preferences lists (AES-128 needs no
    /// listing, RFC 9580 9.3). A recipient whose certificate could not be
    /// read (nil) changes nothing.
    static func envelopeFormat(for recipients: [RecipientFeatures?]) -> (allowSEIPDv2: Bool, seipdV1Cipher: UInt8) {
        let known = recipients.compactMap { $0 }
        let allowV2 = known.allSatisfy { $0.takesSEIPDv2 }
        let cipher: UInt8 = [9, 8].first { c in
            known.allSatisfy { $0.symmetricPreferences?.contains(c) ?? true }
        } ?? 7
        return (allowV2, cipher)
    }

    // MARK: - Multi-recipient envelope (8.3.0, planning 4.4)

    /// One recipient of a message whose set includes a post-quantum key.
    /// Android 4.5.x's rule, followed here so the two apps produce the same
    /// shapes: the container is SEIPDv2 (AES-256, OCB) when any recipient is an
    /// IETF composite or every recipient is a v6 key, and SEIPDv1 (AES-256 CFB
    /// with MDC) otherwise. In SEIPDv2 every key gets a v6 PKESK (35/36 for a
    /// composite, 25 for v6 X25519, 18 and 1 in v6 form for v4 Cv25519 and
    /// RSA); in SEIPDv1 the v3 forms. A LibrePGP key gets its v3 algo-8 PKESK
    /// in either container, the only form GnuPG defines for it. 8.5.1
    /// (PGPonyCore #6): SEIPDv2 also needs every recipient to take it
    /// (`envelopeFormat`); otherwise a composite key gets the v3 form too.
    enum EnvelopeRecipient {
        case composite(CompositeRecipient)
        case x25519V6(Cv25519Recipient)
        case ecdhV4(Cv25519Recipient)
        case rsa(RSARecipient)
        case librePGP(LibrePGPEncryptService.Recipient)

        var isComposite: Bool {
            if case .composite = self { return true }
            return false
        }
        var isV6Key: Bool {
            switch self {
            case .composite, .x25519V6: return true
            case .ecdhV4, .rsa, .librePGP: return false
            }
        }
    }

    /// One AES-256 session key wrapped once per recipient. The session key is
    /// generated here so the in-memory and streaming paths share the packet
    /// builder and cannot drift.
    ///
    /// 8.5.1 (PGPonyCore #6): `allowSEIPDv2` is false when a recipient's
    /// certificate does not advertise SEIPDv2 (`envelopeFormat`). The message
    /// is then SEIPDv1 even with a composite recipient, which gets the v3
    /// composite PKESK (RFC 9980 4.3.1), and `seipdV1Cipher` is the AES the
    /// recipients prefer. A Proton post-quantum key advertises SEIPDv1 only,
    /// and Proton did not open the v6 PKESK + SEIPDv2 it was sent.
    static func buildMultiRecipientEnvelope(recipients: [EnvelopeRecipient],
                                            allowSEIPDv2: Bool = true,
                                            seipdV1Cipher: UInt8 = 9) throws -> SessionKeyEnvelope {
        guard !recipients.isEmpty else { throw PacketBuilderError.noRecipients }
        let isV6 = allowSEIPDv2 && (recipients.contains { $0.isComposite } || recipients.allSatisfy { $0.isV6Key })
        // AES-256 for SEIPDv2: the v6 ecosystem rejects AES-128. For SEIPDv1 the
        // AES the recipients take, AES-256 unless one of them does not list it.
        // The LibrePGP KEK derivation binds the cipher id, so the same value goes
        // into every PKESK.
        let cipherID: UInt8 = isV6 ? 9 : seipdV1Cipher
        let keyLength: Int
        switch cipherID {
        case 7: keyLength = 16
        case 8: keyLength = 24
        case 9: keyLength = 32
        default: throw PacketBuilderError.invalidKeyData(String(localized: "unsupported session cipher \(String(describing: cipherID))"))
        }
        var sessionKey = [UInt8](repeating: 0, count: keyLength)
        guard SecRandomCopyBytes(kSecRandomDefault, keyLength, &sessionKey) == errSecSuccess else {
            throw PacketBuilderError.sessionKeyGenerationFailed
        }
        var packets = Data()
        for recipient in recipients {
            switch recipient {
            case .composite(let r):
                if isV6 {
                    packets.append(try buildCompositePKESKPacket(sessionKey: sessionKey, recipient: r))
                } else {
                    packets.append(try buildV3CompositePKESKPacket(sessionKey: sessionKey, sessionAlgorithmID: cipherID, recipient: r))
                }
            case .x25519V6(let r):
                if isV6 {
                    packets.append(try buildV6PKESKPacket(sessionKey: sessionKey, recipient: r))
                } else {
                    packets.append(try buildV3X25519PKESKPacket(sessionKey: sessionKey, sessionAlgorithmID: cipherID, recipient: r))
                }
            case .ecdhV4(let r):
                if isV6 {
                    packets.append(try buildV6ECDHPKESKPacket(sessionKey: sessionKey, recipient: r))
                } else {
                    packets.append(try buildPKESKPacket(sessionKey: sessionKey, sessionAlgorithmID: cipherID, recipient: r))
                }
            case .rsa(let r):
                if isV6 {
                    packets.append(try buildV6RSAPKESKPacket(sessionKey: sessionKey, recipient: r))
                } else {
                    packets.append(try buildRSAPKESKPacket(sessionKey: sessionKey, sessionAlgorithmID: cipherID, recipient: r))
                }
            case .librePGP(let r):
                packets.append(Data(try LibrePGPEncryptService.buildPKESK(
                    recipient: r, sessionKey: sessionKey, sessionKeyAlgo: cipherID)))
            }
        }
        return SessionKeyEnvelope(sessionKey: sessionKey, cipherID: cipherID, isV6: isV6, recipientPackets: packets)
    }

    /// PKESKs from `buildMultiRecipientEnvelope`, then one encrypted body:
    /// SEIPDv2 for a v6 envelope, SEIPDv1 otherwise.
    static func buildMultiRecipientMessage(
        plaintext: Data,
        recipients: [EnvelopeRecipient],
        signingInfo: Ed25519SigningInfo? = nil,
        prebuiltSignature: (packet: [UInt8], keyID: [UInt8])? = nil,
        filename: String? = nil,
        armor: Bool = true,
        allowSEIPDv2: Bool = true,
        seipdV1Cipher: UInt8 = 9
    ) throws -> Data {
        let envelope = try buildMultiRecipientEnvelope(recipients: recipients, allowSEIPDv2: allowSEIPDv2,
                                                       seipdV1Cipher: seipdV1Cipher)
        var message = envelope.recipientPackets
        if envelope.isV6 {
            message.append(try buildSEIPDv2Packet(
                plaintext: Array(plaintext),
                sessionKey: envelope.sessionKey,
                cipherAlgorithmID: envelope.cipherID,
                signingInfo: signingInfo,
                prebuiltSignature: prebuiltSignature,
                filename: filename
            ))
        } else {
            message.append(try buildSEIPDPacket(
                plaintext: Array(plaintext),
                sessionKey: envelope.sessionKey,
                sessionAlgorithmID: envelope.cipherID,
                signingInfo: signingInfo,
                prebuiltSignature: prebuiltSignature,
                filename: filename
            ))
        }
        if armor {
            let armored = armorMessage(message)
            return armored.data(using: .utf8) ?? message
        }
        return message
    }

    /// RFC 9580 §5.13.2 — SEIPDv2 (tag 18, version 2) with AES-OCB.
    /// Inverse of OpenPGPPacketParser.decryptSEIPDv2, using the identical HKDF so
    /// the two sides derive byte-for-byte the same key and nonce.
    static func buildSEIPDv2Packet(
        plaintext: [UInt8],
        sessionKey: [UInt8],
        cipherAlgorithmID: UInt8,
        signingInfo: Ed25519SigningInfo? = nil,
        prebuiltSignature: (packet: [UInt8], keyID: [UInt8])? = nil,
        filename: String? = nil,
        injectedSalt: [UInt8]? = nil,
        injectedDate: Date? = nil
    ) throws -> Data {
        // Inner packet stream — NO random prefix and NO MDC (AEAD provides integrity).
        // v8.1.0 §3a — injectedSalt/injectedDate are TEST SEAMS matching the ones
        // buildSEIPDPacket already carries, so the streaming v2 writer can be
        // pinned byte-for-byte against this builder. Production omits both.
        let literalPacket = buildLiteralDataPacket(data: plaintext, filename: filename, date: injectedDate)
        var innerPackets: [UInt8]
        if let signer = signingInfo {
            // Phase V6-D: emit v6 inline framing (OPS v6 + v6 sig, shared salt) for
            // v6 signing keys; keep v4 framing for v4 keys.
            if let ed448 = signer.ed448 {
                // 8.4.0 build 9 (plan 5l): Ed448, v5 or v6 framing.
                innerPackets = try OpenPGP448.inlineSigned(key: ed448, literalPacket: literalPacket, data: plaintext)
            } else if signer.fingerprint.count == 32 {
                let fp = Array(signer.fingerprint.prefix(32))
                // 8.3.0 (4.1): a composite ML-DSA + EdDSA primary signs here
                // too; the algorithm octet and signature come from the signer.
                // 8.5.0 build 11 (plan 3m): its hash too, and the salt length
                // that goes with it (32 octets for ML-DSA-87's SHA-512).
                let v6Signer = V6SignatureKey(signer)
                let sigHash = v6Signer.documentHashAlgorithm()
                var sigSalt = [UInt8](repeating: 0, count: V6SignatureKey.saltLength(forHash: sigHash))
                guard SecRandomCopyBytes(kSecRandomDefault, sigSalt.count, &sigSalt) == errSecSuccess else {
                    throw PacketBuilderError.sessionKeyGenerationFailed
                }
                let onePassSig = buildOnePassSignaturePacketV6(sigType: 0x00, salt: sigSalt, fingerprint: fp,
                                                               pubAlgo: v6Signer.publicKeyAlgorithm,
                                                               hashAlgorithm: sigHash)
                let signaturePacket = try buildBinarySignaturePacketV6(
                    signer: v6Signer,
                    fingerprint: fp,
                    literalBody: plaintext,
                    salt: sigSalt,
                    hashAlgorithm: sigHash
                )
                innerPackets = onePassSig
                innerPackets.append(contentsOf: literalPacket)
                innerPackets.append(contentsOf: signaturePacket)
            } else {
                let onePassSig = buildOnePassSignaturePacket(keyID: signer.keyID)
                let signaturePacket = try buildBinarySignaturePacket(
                    signingKey: signer.privateKey,
                    keyID: signer.keyID,
                    fingerprint: signer.fingerprint,
                    literalBody: plaintext
                )
                innerPackets = onePassSig
                innerPackets.append(contentsOf: literalPacket)
                innerPackets.append(contentsOf: signaturePacket)
            }
        } else if let pre = prebuiltSignature {
            let onePassSig = buildOnePassSignaturePacket(keyID: pre.keyID, pubkeyAlgo: signaturePacketPubkeyAlgo(pre.packet),
                                                         hashAlgo: signaturePacketHashAlgo(pre.packet))
            innerPackets = onePassSig
            innerPackets.append(contentsOf: literalPacket)
            innerPackets.append(contentsOf: pre.packet)
        } else {
            innerPackets = literalPacket
        }

        let cipher = cipherAlgorithmID
        let aead = aeadOCB
        let chunkByte = seipdV2ChunkSizeByte
        let keySize = sessionKey.count
        let nonceSize = AEADService.nonceSize(for: aead)
        guard nonceSize > 8 else { throw PacketBuilderError.sessionKeyGenerationFailed }

        // 32-byte salt
        var salt = [UInt8](repeating: 0, count: 32)
        if let injectedSalt, injectedSalt.count == 32 {
            salt = injectedSalt
        } else {
            guard SecRandomCopyBytes(kSecRandomDefault, 32, &salt) == errSecSuccess else {
                throw PacketBuilderError.sessionKeyGenerationFailed
            }
        }

        // HKDF → messageKey(keySize) || iv-prefix(nonceSize-8); last 8 nonce bytes
        // start at zero and are XORed with the big-endian chunk index per chunk.
        let info: [UInt8] = [0xD2, 0x02, cipher, aead, chunkByte]
        let ivPrefixLen = nonceSize - 8
        let derived = try OpenPGPPacketParser.hkdfSHA256(
            ikm: sessionKey,
            salt: salt,
            info: info,
            outputLength: keySize + ivPrefixLen
        )
        let messageKey = Array(derived[0..<keySize])
        var baseIV = Array(derived[keySize...])
        baseIV.append(contentsOf: [UInt8](repeating: 0, count: 8))

        func nonce(forChunk index: UInt64) -> [UInt8] {
            var n = baseIV
            let ib = withUnsafeBytes(of: index.bigEndian) { Array($0) }
            let len = n.count
            for i in 0..<8 { n[len - 8 + i] ^= ib[i] }
            return n
        }

        let chunkSize = 1 << (Int(chunkByte) + 6)
        var encrypted = [UInt8]()
        var chunkIndex: UInt64 = 0
        var total: UInt64 = 0
        var offset = 0
        while offset < innerPackets.count {
            let end = min(offset + chunkSize, innerPackets.count)
            let chunk = Array(innerPackets[offset..<end])
            // RFC 9580 SEIPDv2: per-chunk AAD is the 5 header octets ONLY
            // (0xD2, version, cipher, aead, chunkByte). The chunk index is mixed
            // into the nonce, NOT the associated data. (The old tag-20 AEAD packet
            // folded the index into the AAD; SEIPDv2 does not.)
            let aad = info
            let sealed = try AEADService.encryptWithAppendedTag(
                plaintext: chunk,
                key: messageKey,
                nonce: nonce(forChunk: chunkIndex),
                aeadAlgo: aead,
                associatedData: aad
            )
            encrypted.append(contentsOf: sealed)
            total += UInt64(chunk.count)
            offset = end
            chunkIndex += 1
        }

        // Final authentication tag over empty plaintext.
        // RFC 9580 SEIPDv2: final AAD = the 5 header octets || total plaintext
        // length (8, BE). No chunk index in the AAD. The nonce still advances to
        // the next chunk index.
        var finalAAD = info
        finalAAD.append(contentsOf: withUnsafeBytes(of: total.bigEndian) { Array($0) })
        let finalTag = try AEADService.encryptWithAppendedTag(
            plaintext: [],
            key: messageKey,
            nonce: nonce(forChunk: chunkIndex),
            aeadAlgo: aead,
            associatedData: finalAAD
        )
        encrypted.append(contentsOf: finalTag)

        // SEIPDv2 body: version(2) | cipher | aead | chunkByte | salt(32) | encrypted
        var body: [UInt8] = [2, cipher, aead, chunkByte]
        body.append(contentsOf: salt)
        body.append(contentsOf: encrypted)
        return buildNewFormatPacket(tag: 18, body: Data(body))
    }

    // MARK: - Literal Data Packet (Tag 11)

    /// Build a literal data packet wrapping the plaintext.
    /// Format: format(1) || filename_len(1) || filename || date(4) || data
    /// v8.1.0 §3a — visibility widened so the streaming path and its tests
    /// build the same literal packet rather than a second copy of the format.
    /// - Parameter date: TEST SEAM. The literal packet embeds a 4-byte unix
    ///   timestamp, so two calls a second apart produce different bytes. That is
    ///   correct for production and fatal for any test comparing two
    ///   independently built packets — it makes the comparison quietly
    ///   time-dependent, failing more often the slower the test. Tests pass a
    ///   fixed date; production omits it and gets the current time as before.
    static func buildLiteralDataPacket(data: [UInt8], filename: String? = nil, date: Date? = nil) -> [UInt8] {
        var body: [UInt8] = []

        // Format: 'b' = binary, 't' = text
        body.append(0x62)  // 'b' for binary

        // Filename (truncated to 255 bytes per RFC 4880)
        if let name = filename, !name.isEmpty {
            let nameBytes = Array(name.utf8).prefix(255)
            body.append(UInt8(nameBytes.count))
            body.append(contentsOf: nameBytes)
        } else {
            body.append(0)  // No filename
        }

        // Date (4 bytes — current unix timestamp)
        let now = UInt32((date ?? Date()).timeIntervalSince1970)
        body.append(UInt8((now >> 24) & 0xFF))
        body.append(UInt8((now >> 16) & 0xFF))
        body.append(UInt8((now >> 8) & 0xFF))
        body.append(UInt8(now & 0xFF))

        // Literal data
        body.append(contentsOf: data)

        return buildNewFormatPacketBytes(tag: 11, body: body)
    }

    // MARK: - One-Pass Signature Packet (Tag 4)

    /// Build a v3 One-Pass Signature packet.
    /// This tells the recipient "a signature follows the literal data."
    /// RFC 4880 §5.4
    static func buildOnePassSignaturePacket(keyID: [UInt8], pubkeyAlgo: UInt8 = 22, hashAlgo: UInt8 = 8) -> [UInt8] {
        var body: [UInt8] = []

        body.append(3)            // Version 3
        body.append(0x00)         // Signature type: 0x00 = binary document
        body.append(hashAlgo)     // Hash algorithm: SHA-256, or the curve's pairing for ECDSA (8.3.0 build 4)
        body.append(pubkeyAlgo)   // Public-key algorithm (22 = EdDSA, 1 = RSA)
        body.append(contentsOf: keyID)  // 8-byte signer key ID
        body.append(1)     // Nested flag: 1 = last one-pass packet (not nested)

        return buildNewFormatPacketBytes(tag: 4, body: body)
    }

    /// Read the public-key algorithm byte from a v4 signature packet (new-format
    /// tag 2). Used so the One-Pass Signature that precedes a card-produced inline
    /// signature advertises the same algorithm (otherwise an RSA card signature
    /// would be wrapped in a OnePassSig claiming EdDSA, and verification fails).
    /// 8.3.0 build 4: the hash algorithm byte of a v4 signature packet, so a
    /// prebuilt ECDSA signature on P-384 (SHA-384) or P-521 (SHA-512) gets a
    /// One-Pass Signature naming the hash its verifier must run.
    static func signaturePacketHashAlgo(_ packet: [UInt8]) -> UInt8 {
        guard packet.count >= 2 else { return 8 }
        let l = packet[1]
        let bodyStart: Int
        if l < 192 { bodyStart = 2 }
        else if l < 224 { bodyStart = 3 }
        else if l == 255 { bodyStart = 5 }
        else { bodyStart = 2 }
        let hashIdx = bodyStart + 3   // body: version, sigtype, pubkeyalgo, [hashalgo]
        return packet.count > hashIdx ? packet[hashIdx] : 8
    }

    static func signaturePacketPubkeyAlgo(_ packet: [UInt8]) -> UInt8 {
        guard packet.count >= 2 else { return 22 }
        let l = packet[1]
        let bodyStart: Int
        if l < 192 { bodyStart = 2 }
        else if l < 224 { bodyStart = 3 }
        else if l == 255 { bodyStart = 5 }
        else { bodyStart = 2 }
        let algoIdx = bodyStart + 2   // body: version, sigtype, [pubkeyalgo]
        return packet.count > algoIdx ? packet[algoIdx] : 22
    }

    // MARK: - Binary Document Signature Packet (Tag 2)

    /// Build a v4 binary document signature (type 0x00) using Ed25519.
    /// Signs the raw literal data body (not the packet wrapper).
    /// RFC 4880 §5.2.1
    static func buildBinarySignaturePacket(
        signingKey: Curve25519.Signing.PrivateKey,
        keyID: [UInt8],
        fingerprint: [UInt8],
        literalBody: [UInt8],
        creationTime: Date? = nil
    ) throws -> [UInt8] {
        // v8.1.0 §3a — delegates to StreamingBinarySigner rather than keeping a
        // second copy of the subpacket layout and hashed trailer. The signature
        // over a whole buffer is the streaming case with exactly one update, so
        // there is no reason for two implementations — and two would eventually
        // disagree by a byte, producing signatures nothing accepts.
        let signer = StreamingBinarySigner(
            signingKey: signingKey, keyID: keyID, fingerprint: fingerprint, creationTime: creationTime
        )
        signer.update(literalBody)
        return try signer.finish()
    }

    // MARK: - v6 inline signing (RFC 9580) — Phase V6-D

    /// Build a v6 One-Pass Signature packet (RFC 9580 §5.4). The salt MUST be the
    /// same one used by the corresponding v6 signature packet.
    /// Field order: version(6) | sigType | hashAlgo | pubAlgo | saltSize | salt |
    ///              issuerFingerprint(32) | nestedFlag.
    private static func buildOnePassSignaturePacketV6(
        sigType: UInt8,
        salt: [UInt8],
        fingerprint: [UInt8],
        pubAlgo: UInt8 = 27,
        hashAlgorithm: UInt8 = 8
    ) -> [UInt8] {
        var body: [UInt8] = []
        body.append(6)            // version 6
        body.append(sigType)      // 0x00 = binary document
        body.append(hashAlgorithm) // hash algo: SHA-256, or SHA-512 for ML-DSA-87 (8.5.0 build 11, plan 3m)
        body.append(pubAlgo)      // pub algo: 27 Ed25519 (native), 30/31 composite (8.3.0, 4.1)
        body.append(UInt8(salt.count))
        body.append(contentsOf: salt)
        body.append(contentsOf: fingerprint)  // 32-byte issuer fingerprint
        body.append(1)            // nested flag: last OPS
        return buildNewFormatPacketBytes(tag: 4, body: body)
    }

    /// Build a v6 binary document signature (type 0x00) over `literalBody` using
    /// Ed25519, with the provided salt (shared with the v6 OPS packet). Mirrors
    /// SigningService.signDetachedEd25519v6 but returns a raw tag-2 packet (not
    /// armored) and signs the raw literal body (no canonicalization).
    private static func buildBinarySignaturePacketV6(
        signer: V6SignatureKey,
        fingerprint: [UInt8],
        literalBody: [UInt8],
        salt: [UInt8],
        hashAlgorithm: UInt8 = 8
    ) throws -> [UInt8] {
        let v6FP = Array(fingerprint.prefix(32))
        let creationTime = UInt32(Date().timeIntervalSince1970)
        // 8.3.0 (4.1): 27 for Ed25519, 30/31 for a composite ML-DSA + EdDSA
        // key. 8.5.0 build 11 (plan 3m): SHA-256 with a 16-octet salt, or
        // SHA-512 with 32 for ML-DSA-87 + Ed448, chosen by the caller.
        let pubAlgo = signer.publicKeyAlgorithm

        // Hashed subpackets: creation time (2) + issuer fingerprint (33, v6 = 6||fp).
        var hashedSubpackets: [UInt8] = []
        hashedSubpackets.append(contentsOf: buildSignatureSubpacket(type: 2, data: [
            UInt8((creationTime >> 24) & 0xFF),
            UInt8((creationTime >> 16) & 0xFF),
            UInt8((creationTime >> 8) & 0xFF),
            UInt8(creationTime & 0xFF)
        ]))
        var fpData: [UInt8] = [6]
        fpData.append(contentsOf: v6FP)
        hashedSubpackets.append(contentsOf: buildSignatureSubpacket(type: 33, data: fpData))

        // Unhashed: issuer key ID (16) = leading 8 of the v6 fingerprint (courtesy).
        var unhashedSubpackets: [UInt8] = []
        unhashedSubpackets.append(contentsOf: buildSignatureSubpacket(type: 16, data: Array(v6FP.prefix(8))))

        // rawHashedPortion: 6 | sigType | algo | hash(8) | hashedLen(4) | hashed
        let sigType: UInt8 = 0x00
        var rawHashedPortion: [UInt8] = [6, sigType, pubAlgo, hashAlgorithm]
        let hashedLen32 = UInt32(hashedSubpackets.count)
        rawHashedPortion.append(UInt8((hashedLen32 >> 24) & 0xFF))
        rawHashedPortion.append(UInt8((hashedLen32 >> 16) & 0xFF))
        rawHashedPortion.append(UInt8((hashedLen32 >> 8) & 0xFF))
        rawHashedPortion.append(UInt8(hashedLen32 & 0xFF))
        rawHashedPortion.append(contentsOf: hashedSubpackets)

        // Hash input (v6): salt || literalBody || rawHashedPortion || 0x06 0xFF || 4-byte BE total
        var hashInput = Data()
        hashInput.append(contentsOf: salt)
        hashInput.append(contentsOf: literalBody)
        hashInput.append(contentsOf: rawHashedPortion)
        let totalHashed4 = UInt32(rawHashedPortion.count)
        hashInput.append(0x06)
        hashInput.append(0xFF)
        hashInput.append(UInt8((totalHashed4 >> 24) & 0xFF))
        hashInput.append(UInt8((totalHashed4 >> 16) & 0xFF))
        hashInput.append(UInt8((totalHashed4 >>  8) & 0xFF))
        hashInput.append(UInt8( totalHashed4        & 0xFF))

        let digestBytes = V6SignatureKey.digest(hashInput, hashAlgorithm: hashAlgorithm)
        let sigBytes: [UInt8]
        do {
            sigBytes = try signer.sign(digest: digestBytes)
        } catch {
            throw PacketBuilderError.signingFailed((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)
        }
        guard sigBytes.count == signer.signatureLength else {
            throw PacketBuilderError.signingFailed(String(localized: "v6 signature must be \(String(describing: signer.signatureLength)) bytes, got \(sigBytes.count)"))
        }

        // Packet body: 6 | sigType | algo | hash | hashedLen(4) | hashed | unhashedLen(4) |
        //              unhashed | hashPrefix(2) | saltLen(1) | salt | sig
        var sigBody: [UInt8] = [6, sigType, pubAlgo, hashAlgorithm]
        sigBody.append(UInt8((hashedLen32 >> 24) & 0xFF))
        sigBody.append(UInt8((hashedLen32 >> 16) & 0xFF))
        sigBody.append(UInt8((hashedLen32 >> 8) & 0xFF))
        sigBody.append(UInt8(hashedLen32 & 0xFF))
        sigBody.append(contentsOf: hashedSubpackets)
        let unhashedLen32 = UInt32(unhashedSubpackets.count)
        sigBody.append(UInt8((unhashedLen32 >> 24) & 0xFF))
        sigBody.append(UInt8((unhashedLen32 >> 16) & 0xFF))
        sigBody.append(UInt8((unhashedLen32 >> 8) & 0xFF))
        sigBody.append(UInt8(unhashedLen32 & 0xFF))
        sigBody.append(contentsOf: unhashedSubpackets)
        sigBody.append(digestBytes[0])
        sigBody.append(digestBytes[1])
        sigBody.append(UInt8(salt.count))
        sigBody.append(contentsOf: salt)
        sigBody.append(contentsOf: sigBytes)   // native signature value (no MPI)

        return buildNewFormatPacketBytes(tag: 2, body: sigBody)
    }

    /// Build a signature subpacket: length(1-2) || type(1) || data
    static func buildSignatureSubpacket(type: UInt8, data: [UInt8]) -> [UInt8] {
        var subpacket: [UInt8] = []
        let totalLen = data.count + 1  // +1 for type byte

        if totalLen < 192 {
            subpacket.append(UInt8(totalLen))
        } else if totalLen < 16576 {
            let adj = totalLen - 192
            subpacket.append(UInt8((adj >> 8) + 192))
            subpacket.append(UInt8(adj & 0xFF))
        }

        subpacket.append(type)
        subpacket.append(contentsOf: data)
        return subpacket
    }

    // MARK: - OpenPGP CFB Encryption

    /// OpenPGP CFB encryption (continuous CFB-128, no resync).
    ///
    /// Modern GnuPG uses standard CFB without the legacy "resync after prefix"
    /// shift described in RFC 4880 §13.9. The entire plaintext is encrypted
    /// as one continuous CFB-128 stream:
    ///   1. IV = zero block
    ///   2. Encrypt all bytes sequentially in 16-byte blocks
    ///   3. Feedback register = previous ciphertext block (standard CFB)
    ///
    /// This matches the decrypt side in OpenPGPPacketParser.openPGPCFBDecrypt.
    /// v8.1.0 §3a — visibility widened so tests can pin the STREAMING
    /// encryptor against this shipping one-shot implementation byte for byte.
    /// This remains the reference; the streaming version must agree with it.
    static func openPGPCFBEncrypt(
        plaintext: [UInt8],
        key: [UInt8],
        algorithmID: UInt8
    ) throws -> [UInt8] {

        let bs = try cipherBlockSize(for: algorithmID)
        var ciphertext = [UInt8](repeating: 0, count: plaintext.count)

        // Continuous CFB-128: encrypt the entire plaintext as one stream
        var feedback = [UInt8](repeating: 0, count: bs)  // IV = all zeros
        var offset = 0

        while offset < plaintext.count {
            let keystream = try aesECBBlock(input: feedback, key: key)
            let blockEnd = min(offset + bs, plaintext.count)

            for i in offset..<blockEnd {
                ciphertext[i] = plaintext[i] ^ keystream[i - offset]
            }

            // Feedback = ciphertext block (standard CFB)
            if blockEnd - offset == bs {
                feedback = Array(ciphertext[offset..<blockEnd])
            } else {
                // Final partial block: pad with zeros for feedback
                var newFB = Array(ciphertext[offset..<blockEnd])
                newFB.append(contentsOf: [UInt8](repeating: 0, count: bs - newFB.count))
                feedback = newFB
            }

            offset += bs
        }

        return ciphertext
    }

    // MARK: - Packet Helpers

    /// Build new-format OpenPGP packet as Data
    private static func buildNewFormatPacket(tag: UInt8, body: Data) -> Data {
        var packet = Data()
        packet.append(0xC0 | tag)

        let len = body.count
        if len < 192 {
            packet.append(UInt8(len))
        } else if len < 8384 {
            let adj = len - 192
            packet.append(UInt8((adj >> 8) + 192))
            packet.append(UInt8(adj & 0xFF))
        } else {
            packet.append(0xFF)
            packet.append(UInt8((len >> 24) & 0xFF))
            packet.append(UInt8((len >> 16) & 0xFF))
            packet.append(UInt8((len >> 8) & 0xFF))
            packet.append(UInt8(len & 0xFF))
        }

        packet.append(body)
        return packet
    }

    /// Build new-format packet as [UInt8] (for nesting)
    static func buildNewFormatPacketBytes(tag: UInt8, body: [UInt8]) -> [UInt8] {
        var packet: [UInt8] = [0xC0 | tag]

        let len = body.count
        if len < 192 {
            packet.append(UInt8(len))
        } else if len < 8384 {
            let adj = len - 192
            packet.append(UInt8((adj >> 8) + 192))
            packet.append(UInt8(adj & 0xFF))
        } else {
            packet.append(0xFF)
            packet.append(UInt8((len >> 24) & 0xFF))
            packet.append(UInt8((len >> 16) & 0xFF))
            packet.append(UInt8((len >> 8) & 0xFF))
            packet.append(UInt8(len & 0xFF))
        }

        packet.append(contentsOf: body)
        return packet
    }

    // MARK: - Crypto Helpers

    /// v8.1.0 §3a — visibility widened from `private` so the streaming CFB
    /// encryptor can share the exact same primitive rather than owning a second
    /// copy of it. Two implementations of a cipher core is how they drift.
    static func aesECBBlock(input: [UInt8], key: [UInt8]) throws -> [UInt8] {
        var output = [UInt8](repeating: 0, count: 32) // Extra space for CCCrypt
        var outLen = 0

        let status = CCCrypt(
            CCOperation(kCCEncrypt),
            CCAlgorithm(kCCAlgorithmAES),
            CCOptions(kCCOptionECBMode),
            key, key.count,
            nil,  // no IV for ECB
            input, 16,
            &output, 32,
            &outLen
        )
        guard status == kCCSuccess else {
            throw PacketBuilderError.encryptionFailed(String(localized: "AES-ECB encrypt failed: status \(String(describing: status))"))
        }
        return Array(output[0..<16])
    }

    static func cipherBlockSize(for algorithmID: UInt8) throws -> Int {
        switch algorithmID {
        case 7, 8, 9: return 16  // AES-128/192/256 all use 128-bit blocks
        default: throw PacketBuilderError.encryptionFailed(String(localized: "Unsupported cipher: \(String(describing: algorithmID))"))
        }
    }

    static func countLeadingZeroBits(_ bytes: [UInt8]) -> Int {
        for (i, byte) in bytes.enumerated() {
            if byte != 0 {
                return i * 8 + byte.leadingZeroBitCount
            }
        }
        return bytes.count * 8
    }

    // MARK: - ASCII Armor

    static func armorMessage(_ data: Data) -> String {
        let base64 = data.base64EncodedString(options: .lineLength76Characters)
        let crc = crc24(data)
        let crcBase64 = Data(crc).base64EncodedString()
        // Splice in the user-configured Comment header (or nothing) between
        // the BEGIN line and the required blank-line separator.
        return "-----BEGIN PGP MESSAGE-----\n\(ArmorComment.headerBlock())\n\(base64)\n=\(crcBase64)\n-----END PGP MESSAGE-----"
    }

    private static func crc24(_ data: Data) -> [UInt8] {
        var crc: UInt32 = 0xB704CE
        for byte in data {
            crc ^= UInt32(byte) << 16
            for _ in 0..<8 {
                crc <<= 1
                if crc & 0x1000000 != 0 {
                    crc ^= 0x1864CFB
                }
            }
        }
        crc &= 0xFFFFFF
        return [
            UInt8((crc >> 16) & 0xFF),
            UInt8((crc >> 8) & 0xFF),
            UInt8(crc & 0xFF)
        ]
    }

    // MARK: - v8.2.0 §3f streaming armor

    /// Incremental CRC-24 (RFC 4880 §6.1) for streaming armor: seed once,
    /// update per chunk, finalize to the three checksum octets. The scalar loop
    /// is identical to the one in `crc24`, split so a large message can be
    /// checksummed as it streams past instead of held whole.
    struct StreamingCRC24 {
        // Table-driven (one lookup per byte, not eight shift-and-test loops),
        // generated from the same bit loop `crc24` uses. StreamingArmorTests
        // cross-checks the streamed CRC against `armorMessage`'s on the same
        // bytes, so this optimization can't silently diverge from the wire CRC.
        private static let table: [UInt32] = {
            var t = [UInt32](repeating: 0, count: 256)
            for i in 0..<256 {
                var crc = UInt32(i) << 16
                for _ in 0..<8 {
                    crc <<= 1
                    if crc & 0x1000000 != 0 { crc ^= 0x1864CFB }
                }
                t[i] = crc & 0xFFFFFF
            }
            return t
        }()
        private var crc: UInt32 = 0xB704CE
        mutating func update(_ bytes: Data) {
            var c = crc
            for byte in bytes {
                c = ((c << 8) ^ Self.table[Int(((c >> 16) ^ UInt32(byte)) & 0xFF)]) & 0xFFFFFF
            }
            crc = c
        }
        func finalize() -> [UInt8] {
            let c = crc & 0xFFFFFF
            return [UInt8((c >> 16) & 0xFF), UInt8((c >> 8) & 0xFF), UInt8(c & 0xFF)]
        }
    }

    /// §3f — write the OpenPGP message at `binaryURL` as ASCII armor into an
    /// already-open `output`, streaming. The file is read in bounded chunks and
    /// base64-encoded in 57-byte units (one 76-char line each; 57 is a multiple
    /// of 3 so no intermediate padding), and the CRC-24 is accumulated across
    /// the stream, so neither the message nor its armor is ever held whole.
    /// `nl` is "\n" for a standalone .asc and "\r\n" when writing inside a MIME
    /// part. The result is a valid armored `PGP MESSAGE`, semantically identical
    /// to `armorMessage` (locked by StreamingArmorTests' de-armor round trip);
    /// the user Comment header is omitted so the streamed output is
    /// deterministic and self-contained.
    static func streamArmoredMessage(
        binaryAt binaryURL: URL,
        to output: FileHandle,
        lineEnding nl: String,
        progress: ((Int) -> Void)? = nil
    ) throws {
        let input = try FileHandle(forReadingFrom: binaryURL)
        defer { try? input.close() }
        func w(_ s: String) throws { try output.write(contentsOf: Data(s.utf8)) }

        try w("-----BEGIN PGP MESSAGE-----\(nl)\(nl)")

        let lineBytes = 57
        let chunkBytes = lineBytes * 3000
        let nlData = Data(nl.utf8)
        var carry = Data()
        var crc = StreamingCRC24()
        var read = 0

        // Encode one 57-byte block into a 76-char base64 line and append it,
        // with its terminator, to the per-read output buffer. Batching a whole
        // read's worth of lines into one write is the fix for the export stall:
        // a write per line is a syscall, and a large message has millions.
        func encode(_ block: Data, into out: inout Data) {
            crc.update(block)
            out.append(Data(block.base64EncodedString().utf8))
            out.append(nlData)
        }

        while let chunk = try input.read(upToCount: chunkBytes), !chunk.isEmpty {
            read += chunk.count
            carry.append(chunk)
            var out = Data()
            var offset = 0
            while carry.count - offset >= lineBytes {
                encode(carry.subdata(in: offset..<(offset + lineBytes)), into: &out)
                offset += lineBytes
            }
            if offset > 0 { carry = carry.subdata(in: offset..<carry.count) }
            if !out.isEmpty { try output.write(contentsOf: out) }
            progress?(read)
        }
        if !carry.isEmpty {
            var out = Data()
            encode(carry, into: &out)
            try output.write(contentsOf: out)
        }

        let crcB64 = Data(crc.finalize()).base64EncodedString()
        try w("=\(crcB64)\(nl)-----END PGP MESSAGE-----\(nl)")
    }

    /// Stream the OpenPGP message at `binaryURL` to a standalone armored `.asc`
    /// file at `output` (LF line endings), never holding the message.
    static func streamArmoredFile(binaryAt binaryURL: URL, to output: URL, progress: ((Int) -> Void)? = nil) throws {
        FileManager.default.createFile(atPath: output.path, contents: nil)
        let handle = try FileHandle(forWritingTo: output)
        defer { try? handle.close() }
        try streamArmoredMessage(binaryAt: binaryURL, to: handle, lineEnding: "\n", progress: progress)
    }
}
