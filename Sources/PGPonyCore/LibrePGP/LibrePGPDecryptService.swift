// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NorseHorse

// LibrePGPDecryptService.swift
// PGPony — Phase F (PQC), LibrePGP / GnuPG interop (decrypt side).
//
// Inverse of LibrePGPEncryptService: decrypts a GnuPG LibrePGP PQC message
// (v3 PKESK for a v5 Kyber subkey, algorithm 8) using a stored composite secret
// subkey. Recovers the session key via the SHA3-256(rawECDH‖ct‖pk) + KMAC256
// combiner and AES-256 key-unwrap, then hands it to the shared SEIPD/AEAD
// pipeline (GnuPG wraps these in SEIPDv1 when the recipient key does not
// advertise AEAD, so compression + MDC are handled downstream).
//
// Validated end to end: gpg encrypts to a PGPony-generated LibrePGP key and this
// path recovers the plaintext.

import Foundation
import CryptoKit
import CommonCrypto
import Security

enum LibrePGPDecryptService {

    enum Failure: Error, LocalizedError {
        case noCompositeSubkey
        case noPKESK
        case malformed(String)
        case passphraseRequired
        case invalidPassphrase
        case foreignSecretFormat

        var errorDescription: String? {
            switch self {
            case .noCompositeSubkey: return String(localized: "No LibrePGP ML-KEM+X25519 secret subkey found")
            case .noPKESK:           return String(localized: "No LibrePGP (algorithm 8) PKESK in the message")
            case .malformed(let m):  return String(localized: "Malformed LibrePGP data: \(m)")
            case .passphraseRequired: return String(localized: "This LibrePGP key is passphrase-protected")
            case .invalidPassphrase:  return String(localized: "Incorrect passphrase for this LibrePGP key")
            case .foreignSecretFormat:
                return String(localized: "This key's private material was exported by GnuPG in its internal format, which PGPony can't use to decrypt. Use a LibrePGP key generated in PGPony.")
            }
        }
    }

    /// Decryption material extracted from a v5 Kyber (algorithm 8) secret
    /// subkey. v8.2.0 §1 (K2a): `suite` (from the key's curve OID) selects
    /// ky768_cv25519 or ky1024_cv448; ECC fields are at the curve's length.
    struct DecryptionKey {
        let keyID: [UInt8]          // leading 8 octets of the v5 fingerprint
        let v5Fingerprint: [UInt8]  // 32 octets
        let eccPublic: [UInt8]      // recipient ECC public (R): 32 or 56, or a 65 / 97 brainpool point
        let eccSecret: [UInt8]      // raw ECC scalar: 32 or 56, or 32 / 48 for brainpool
        let mlkemSeed: [UInt8]      // 64-octet ML-KEM seed (d‖z)
        let suite: LibrePGPSuite

        init(keyID: [UInt8], v5Fingerprint: [UInt8], eccPublic: [UInt8],
             eccSecret: [UInt8], mlkemSeed: [UInt8],
             suite: LibrePGPSuite = .ky768_cv25519) {
            self.keyID = keyID
            self.v5Fingerprint = v5Fingerprint
            self.eccPublic = eccPublic
            self.eccSecret = eccSecret
            self.mlkemSeed = mlkemSeed
            self.suite = suite
        }
    }

    // MARK: - Public API

    /// Decrypt a LibrePGP PQC message using a transferable secret key that
    /// contains a v5 Kyber subkey. Returns the literal plaintext.
    static func decrypt(messageData: [UInt8], secretKeyData: [UInt8], passphrase: String? = nil) throws -> Data {
        try decryptContents(messageData: messageData, secretKeyData: secretKeyData, passphrase: passphrase).literalData
    }

    /// Same as `decrypt`, but returns the full decrypted contents (literal data
    /// plus the inner packet stream) so the caller can find and verify an inline
    /// OnePassSignature/Signature that a signing sender embedded.
    static func decryptContents(messageData: [UInt8], secretKeyData: [UInt8], passphrase: String? = nil) throws -> OpenPGPPacketParser.DecryptedMessageContents {
        // Parse the PKESK FIRST so we know which recipient key ID the message
        // targets, then unlock ONLY the matching key. Otherwise a keyring with
        // several LibrePGP keys tries the wrong key's passphrase and loops the
        // decrypt prompt forever.
        let packets = try OpenPGPPacketParser.parsePackets(data: messageData)
        // 8.3.0 (4.4): every algorithm-8 PKESK is a candidate, not only the
        // first tag 1 packet. A multi-recipient message carries one PKESK per
        // recipient, in the sender's order, and other recipients' packets (v6
        // composite, classical) sit in the same stream; those do not parse as
        // algorithm 8 and are skipped.
        let pkesks: [PKESK] = packets
            .filter { $0.tag == 1 }
            .compactMap { try? parsePKESK($0.body) }
        guard !pkesks.isEmpty else { throw Failure.noPKESK }

        var matched: (pkesk: PKESK, key: DecryptionKey)? = nil
        for candidate in pkesks {
            if let key = try extractDecryptionKey(privateKeyData: secretKeyData, passphrase: passphrase, matchKeyID: candidate.keyID) {
                matched = (candidate, key)
                break
            }
        }
        guard let (pkesk, key) = matched else { throw Failure.noCompositeSubkey }
        let sessionKey = try recoverSessionKey(pkesk: pkesk, key: key)
        return try OpenPGPPacketParser.decryptMessageWithSessionKey(
            messageData: Data(messageData),
            sessionKey: sessionKey,
            cipherAlgorithmID: pkesk.sessionKeyAlgo)
    }

    /// 8.5.0 build 11 (plan 2.2b): the session key for a large file, from
    /// the PKESK bodies at its head, so its body (SEIPD v1 or tag 20) can
    /// stream instead of being read whole. Nil when the message names none of
    /// this key's Kyber subkeys.
    static func recoverStreamingSessionKey(pkeskBodies: [[UInt8]], secretKeyData: [UInt8],
                                           passphrase: String?) throws -> (algorithmID: UInt8, sessionKey: [UInt8])? {
        let pkesks = pkeskBodies.compactMap { try? parsePKESK($0) }
        for candidate in pkesks {
            if let key = try extractDecryptionKey(privateKeyData: secretKeyData, passphrase: passphrase,
                                                  matchKeyID: candidate.keyID) {
                return (candidate.sessionKeyAlgo, try recoverSessionKey(pkesk: candidate, key: key))
            }
        }
        return nil
    }

    // MARK: - Unprotected v5 secret layout

    /// The tail of an unprotected (S2K usage 0) v5 secret subkey after the
    /// public material, as rfc4880bis / LibrePGP lay it out and as PGPony
    /// Android writes it:
    ///   usage(0) | protection-parameter count(0) | count(4) | material | checksum(2)
    /// PGPony iOS through 8.2.x omitted the zero count octet and the checksum
    /// (usage | count | material), so an Android key would not open here and
    /// an iOS key misparsed on Android, found by the 8.3.0 build 2 fixtures.
    /// Both readers below accept either layout; the writers emit this one.
    static func unprotectedV5SecretTail(_ secret: [UInt8]) -> [UInt8] {
        // The caller writes the usage octet; this starts with the protection
        // parameter count, zero for an unprotected key.
        var tail: [UInt8] = [0]
        let n = UInt32(secret.count)
        tail.append(contentsOf: [UInt8(n >> 24), UInt8((n >> 16) & 0xFF), UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)])
        tail.append(contentsOf: secret)
        let sum = secret.reduce(UInt16(0)) { $0 &+ UInt16($1) }
        tail.append(UInt8(sum >> 8))
        tail.append(UInt8(sum & 0xFF))
        return tail
    }

    /// Read the material of an unprotected v5 secret subkey starting at the
    /// octet after the usage octet, in either layout. `expected` is the
    /// suite's material length, which is what tells the layouts apart: the
    /// four octets at `start` read as that length in the old iOS layout and
    /// as zero (the protection count octet plus three of the count) in the
    /// LibrePGP one. Returns nil when neither fits or a checksum is wrong.
    static func readUnprotectedV5Secret(body: [UInt8], start: Int, expected: Int) -> [UInt8]? {
        func count(at o: Int) -> Int? {
            guard o + 4 <= body.count else { return nil }
            return Int(body[o]) << 24 | Int(body[o + 1]) << 16 | Int(body[o + 2]) << 8 | Int(body[o + 3])
        }
        var o = start
        var checksummed = false
        if count(at: o) != expected, body.count > o, body[o] == 0, count(at: o + 1) == expected {
            o += 1
            checksummed = true
        }
        guard count(at: o) == expected else { return nil }
        o += 4
        guard o + expected <= body.count else { return nil }
        let secret = Array(body[o..<(o + expected)])
        if checksummed, o + expected + 2 <= body.count {
            let sum = secret.reduce(UInt16(0)) { $0 &+ UInt16($1) }
            let stored = UInt16(body[o + expected]) << 8 | UInt16(body[o + expected + 1])
            guard sum == stored else { return nil }
        }
        return secret
    }

    // MARK: - Key extraction

    static func extractDecryptionKey(privateKeyData: [UInt8], passphrase: String? = nil, matchKeyID: [UInt8]? = nil) throws -> DecryptionKey? {
        let packets = try OpenPGPPacketParser.parsePackets(data: privateKeyData)
        for packet in packets where packet.tag == 7 || packet.tag == 5 {
            if let key = try parseKyberSecretSubkey(body: packet.body, passphrase: passphrase, matchKeyID: matchKeyID) { return key }
        }
        return nil
    }

    /// Parse a v5 unprotected Kyber secret-subkey body (the inverse of
    /// Ed25519KeyGenerator.buildKyberSecretKeyBody).
    private static func parseKyberSecretSubkey(body: [UInt8], passphrase: String? = nil, matchKeyID: [UInt8]? = nil) throws -> DecryptionKey? {
        guard body.count > 10, body[0] == 5 else { return nil }
        var o = 1 + 4                                   // version + creation time
        let algo = body[o]; o += 1
        guard algo == 8 else { return nil }

        guard o + 4 <= body.count else { return nil }
        let keyMatLen = Int(body[o]) << 24 | Int(body[o+1]) << 16 | Int(body[o+2]) << 8 | Int(body[o+3])
        o += 4
        let matStart = o
        guard matStart + keyMatLen <= body.count else { return nil }

        var p = matStart
        // v8.2.0 §1 (K2a): the curve OID is what tells a 768 key from a 1024
        // key at algo 8; derive the suite from it instead of skipping it.
        let oidLen = Int(body[p]); p += 1
        guard p + oidLen <= matStart + keyMatLen else { return nil }
        guard let suite = LibrePGPSuite.fromOidTail(Array(body[p..<(p + oidLen)])) else { return nil }
        p += oidLen
        guard p + 2 <= matStart + keyMatLen else { return nil }
        let ptBits = Int(body[p]) << 8 | Int(body[p+1]); p += 2
        let ptBytes = (ptBits + 7) / 8
        guard p + ptBytes <= matStart + keyMatLen, ptBytes >= 1,
              ptBytes <= suite.eccPointBytes + 1 else { return nil }
        let eccPoint = suite.normalizePoint(Array(body[p..<(p + ptBytes)]))

        o = matStart + keyMatLen
        let publicBody = Array(body[0..<o])
        let v5fp = LibrePGPEncryptService.computeV5Fingerprint(packetBody: publicBody)

        // Only attempt the subkey the message was actually encrypted to. This is
        // computed from PUBLIC material (no passphrase needed), so a non-matching
        // key is skipped WITHOUT prompting for or rejecting a passphrase — which
        // is what otherwise loops the decrypt prompt across a multi-key keyring.
        if let want = matchKeyID, Array(v5fp.prefix(8)) != want { return nil }

        guard o < body.count else { return nil }
        let usage = body[o]; o += 1

        // 8.5.0 build 11 (Android 4.8.3, and 4.8.5 #140): GnuPG 2.5 writes a
        // composite secret in gpg-agent's own form behind a GNU S2K (mode
        // 1003). Read it here, unlocking its ECC half with the passphrase.
        if GnuCompositeSecret.isGnuBody(body) {
            let material = try GnuCompositeSecret.unlock(body: body, passphrase: passphrase, suite: suite)
            return DecryptionKey(
                keyID: Array(v5fp.prefix(8)),
                v5Fingerprint: v5fp,
                eccPublic: eccPoint,
                eccSecret: material.eccSecret,
                mlkemSeed: material.mlkemSeed,
                suite: suite)
        }

        let secretLen = suite.secretBytes               // 96 @768, 120 @1024
        let secret: [UInt8]
        if usage == 0 {
            // Either unprotected layout (see readUnprotectedV5Secret).
            guard let material = readUnprotectedV5Secret(body: body, start: o, expected: secretLen) else { return nil }
            secret = material
        } else if usage == 254 || usage == 255 {
            guard let pass = passphrase, !pass.isEmpty else { throw Failure.passphraseRequired }
            // v5 keys prepend a 1-octet protection-material length before the
            // cipher (GnuPG requires it; PGPony 8.0.0 now writes it). Keys from
            // earlier builds omitted it, so detect and skip: a valid cipher octet
            // (7/8/9) here means the legacy layout; anything else is the v5 length
            // octet, which we step over so both round-trip.
            guard o < body.count else { return nil }
            if !(body[o] == 7 || body[o] == 8 || body[o] == 9) { o += 1 }
            guard o + 1 + 1 + 1 + 8 + 1 + 16 + 4 <= body.count else { return nil }
            // PGPony writes AES-128 / iterated-salted(3) / SHA-256. Anything else
            // on an algorithm-8 key is GnuPG's internal s-expression export (which
            // uses a "GNU" S2K extension), not something we can unlock — surface a
            // clear, non-retryable error instead of looping the passphrase prompt.
            let cipher = body[o]; o += 1
            guard cipher == 7 else { throw Failure.foreignSecretFormat }
            let s2kType = body[o]; o += 1
            guard s2kType == 3 else { throw Failure.foreignSecretFormat }
            let hashAlgo = body[o]; o += 1
            guard hashAlgo == 8 else { throw Failure.foreignSecretFormat }
            let salt = Array(body[o..<(o + 8)]); o += 8
            let codedCount = body[o]; o += 1
            let iv = Array(body[o..<(o + 16)]); o += 16
            let count = Int(body[o]) << 24 | Int(body[o+1]) << 16 | Int(body[o+2]) << 8 | Int(body[o+3])
            o += 4
            guard count > 0, o + count <= body.count else { return nil }
            let encrypted = Array(body[o..<(o + count)])
            let key = s2kDeriveKeySHA256(passphrase: pass, salt: salt, codedCount: codedCount, keySize: 16)
            let decrypted = aesCFBDecrypt(ciphertext: encrypted, key: key, iv: iv)
            if usage == 254 {
                guard decrypted.count == secretLen + 20 else { throw Failure.invalidPassphrase }
                let material = Array(decrypted[0..<secretLen])
                var sha1 = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
                CC_SHA1(material, CC_LONG(material.count), &sha1)
                guard Array(decrypted[secretLen..<(secretLen + 20)]) == sha1 else { throw Failure.invalidPassphrase }
                secret = material
            } else {
                guard decrypted.count == secretLen + 2 else { throw Failure.invalidPassphrase }
                let material = Array(decrypted[0..<secretLen])
                let sum = material.reduce(UInt16(0)) { $0 &+ UInt16($1) }
                let stored = UInt16(decrypted[secretLen]) << 8 | UInt16(decrypted[secretLen + 1])
                guard sum == stored else { throw Failure.invalidPassphrase }
                secret = material
            }
        } else {
            throw Failure.malformed(String(localized: "unsupported S2K usage \(String(describing: usage))"))
        }

        return DecryptionKey(
            keyID: Array(v5fp.prefix(8)),
            v5Fingerprint: v5fp,
            eccPublic: eccPoint,
            eccSecret: Array(secret[0..<suite.eccKeyBytes]),
            mlkemSeed: Array(secret[suite.eccKeyBytes..<secretLen]),
            suite: suite)
    }

    // MARK: - PKESK parsing + KEM decapsulation

    private struct PKESK {
        let keyID: [UInt8]
        let eccCipherText: [UInt8]    // 32-octet X25519 ephemeral public (V)
        let mlkemCipherText: [UInt8]  // 1088 octets
        let sessionKeyAlgo: UInt8
        let wrappedKey: [UInt8]       // 40-octet AES-256 key wrap
    }

    /// Parse a v3 PKESK for the Kyber composite (algorithm 8):
    ///   ver(3) ‖ keyID(8) ‖ algo(8)
    ///     ‖ eccCT (bit-length SOS) ‖ mlkemCT (4-octet length)
    ///     ‖ sessionKeyAlgo(1) ‖ wrappedKeyLen(1) ‖ wrappedKey.
    private static func parsePKESK(_ b: [UInt8]) throws -> PKESK {
        var o = 0
        guard b.count > 11, b[o] == 3 else { throw Failure.malformed(String(localized: "expected v3 PKESK")) }
        o += 1
        let keyID = Array(b[o..<(o + 8)]); o += 8
        guard b[o] == 8 else { throw Failure.malformed(String(localized: "PKESK is not algorithm 8")) }
        o += 1

        guard o + 2 <= b.count else { throw Failure.malformed(String(localized: "truncated ecc length")) }
        let bits = Int(b[o]) << 8 | Int(b[o+1]); o += 2
        let nBytes = (bits + 7) / 8
        guard o + nBytes <= b.count else { throw Failure.malformed(String(localized: "truncated ecc ciphertext")) }
        let eccCT = Array(b[o..<(o + nBytes)]); o += nBytes

        guard o + 4 <= b.count else { throw Failure.malformed(String(localized: "truncated ML-KEM length")) }
        let mLen = Int(b[o]) << 24 | Int(b[o+1]) << 16 | Int(b[o+2]) << 8 | Int(b[o+3]); o += 4
        guard o + mLen <= b.count else { throw Failure.malformed(String(localized: "truncated ML-KEM ciphertext")) }
        let mlkemCT = Array(b[o..<(o + mLen)]); o += mLen

        guard o + 2 <= b.count else { throw Failure.malformed(String(localized: "truncated wrapped key header")) }
        let symAlgo = b[o]; o += 1
        let wLen = Int(b[o]); o += 1
        guard o + wLen <= b.count else { throw Failure.malformed(String(localized: "truncated wrapped key")) }
        let wrapped = Array(b[o..<(o + wLen)])

        return PKESK(keyID: keyID, eccCipherText: eccCT, mlkemCipherText: mlkemCT,
                     sessionKeyAlgo: symAlgo, wrappedKey: wrapped)
    }

    private static func recoverSessionKey(pkesk: PKESK, key: DecryptionKey) throws -> [UInt8] {
        let suite = key.suite
        // gpg can emit the ephemeral as a minimal MPI; the KEM needs the full
        // curve length on both sides of the wire.
        let eccCT = suite.normalizePoint(pkesk.eccCipherText)

        // ECC agreement on the suite's curve: X = ECDH(r, V).
        let rawECDH: [UInt8]
        switch suite {
        case .ky768_cv25519:
            let priv: Curve25519.KeyAgreement.PrivateKey
            do { priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(key.eccSecret)) }
            catch { throw Failure.malformed(String(localized: "invalid X25519 secret")) }
            let ephemeral: Curve25519.KeyAgreement.PublicKey
            do { ephemeral = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(eccCT)) }
            catch { throw Failure.malformed(String(localized: "invalid X25519 ephemeral public")) }
            rawECDH = try priv.sharedSecretFromKeyAgreement(with: ephemeral).withUnsafeBytes { Array($0) }
        case .ky1024_cv448:
            do {
                rawECDH = [UInt8](try X448.sharedSecret(privateKey: Data(key.eccSecret),
                                                        publicKey: Data(eccCT)))
            } catch { throw Failure.malformed(String(localized: "X448 agreement failed")) }
        case .ky768_bp256, .ky1024_bp384:
            // 8.4.0 build 7 wave 2 (plan K3): ECDH on the brainpool curve. The
            // ephemeral must be an uncompressed point on the curve (checked
            // before the secret scalar is used); the raw ECDH input to the KDF
            // is the whole uncompressed shared point, as gpg computes it.
            guard let curve = suite.brainpoolCurve else {
                throw Failure.malformed(String(localized: "brainpool agreement failed"))
            }
            do {
                rawECDH = try BrainpoolECDH.sharedPoint(curve: curve, scalar: key.eccSecret, peerPoint: eccCT)
            } catch { throw Failure.malformed(String(localized: "brainpool agreement failed")) }
        }

        // ML-KEM decapsulation using the seed-derived secret key.
        let (_, mlkemSecret) = try MLKEMService.generateKeyPair(seed: Data(key.mlkemSeed),
                                                               level: suite.mlkemLevel)
        let mlkemSS = try MLKEMService.decapsulate(
            ciphertext: Data(pkesk.mlkemCipherText), secretKey: mlkemSecret,
            level: suite.mlkemLevel)

        // Same combiner as the encrypt path.
        let kek = LibrePGPEncryptService.compositeKEK(
            rawECDH: rawECDH,
            eccCipherText: eccCT,
            eccPublic: key.eccPublic,
            mlkemShared: [UInt8](mlkemSS),
            mlkemCipherText: pkesk.mlkemCipherText,
            sessionKeyAlgo: pkesk.sessionKeyAlgo,
            v5Fingerprint: key.v5Fingerprint,
            suite: suite)

        return try AESKeyWrap.unwrap(ciphertext: pkesk.wrappedKey, kek: kek)
    }

    private static func s2kDeriveKeySHA256(passphrase: String, salt: [UInt8],
                                           codedCount: UInt8, keySize: Int) -> [UInt8] {
        let expbias: UInt32 = 6
        let c = UInt32(codedCount)
        let count = Int((16 + (c & 15)) << ((c >> 4) + expbias))
        let saltedPass = salt + Array(passphrase.utf8)
        var keyMaterial: [UInt8] = []
        var prefixCount = 0
        while keyMaterial.count < keySize {
            var ctx = CC_SHA256_CTX()
            CC_SHA256_Init(&ctx)
            if prefixCount > 0 {
                let prefix = [UInt8](repeating: 0, count: prefixCount)
                CC_SHA256_Update(&ctx, prefix, CC_LONG(prefix.count))
            }
            S2KStream.feed(saltedPass, count: count) { bytes, n in CC_SHA256_Update(&ctx, bytes, CC_LONG(n)) }
            var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
            CC_SHA256_Final(&hash, &ctx)
            keyMaterial.append(contentsOf: hash)
            prefixCount += 1
        }
        return Array(keyMaterial.prefix(keySize))
    }

    private static func aesCFBDecrypt(ciphertext: [UInt8], key: [UInt8], iv: [UInt8]) -> [UInt8] {
        let blockSize = 16
        var plaintext = [UInt8](repeating: 0, count: ciphertext.count)
        var feedback = iv
        var offset = 0
        while offset < ciphertext.count {
            var keystream = [UInt8](repeating: 0, count: blockSize)
            var outLen = 0
            var cryptorRef: CCCryptorRef?
            CCCryptorCreate(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionECBMode), key, key.count, nil, &cryptorRef)
            if let cryptor = cryptorRef {
                CCCryptorUpdate(cryptor, feedback, blockSize, &keystream, blockSize, &outLen)
                CCCryptorRelease(cryptor)
            }
            let blockEnd = min(offset + blockSize, ciphertext.count)
            for i in offset..<blockEnd {
                plaintext[i] = ciphertext[i] ^ keystream[i - offset]
            }
            if blockEnd - offset == blockSize {
                feedback = Array(ciphertext[offset..<blockEnd])
            }
            offset += blockSize
        }
        return plaintext
    }
}

// MARK: - 8.5.0 build 11 (Android 4.8.3 and 4.8.5 #140): GnuPG 2.5's own composite secret

/// A LibrePGP composite (algorithm 8) secret subkey as GnuPG 2.5 exports it.
/// gpg does not write the secret as OpenPGP key material: after the usage
/// octet comes a GNU-extension S2K (type 101, "GNU", mode 3, which gpg calls
/// 1003), a 4-octet length and the key as gpg-agent keeps it, a canonical
/// S-expression:
///
///   (composite-key
///     (protected-private-key (ecc (curve <c>)[(flags djb-tweak)](q <q>)
///        (protected openpgp-s2k3-ocb-aes ((sha1 <salt8> <count>) <nonce12>) <ct>)
///        (protected-at <ts>)))
///     (private-key (<kyber> (p <p>)(s <s>)[(seed <seed64>)])))
///
/// Only the ECC half is encrypted (AES-128-OCB, the key from an iterated and
/// salted SHA-1 S2K, the ecc list without its protected element as associated
/// data). An unprotected key has (private-key (ecc ... (d <d>))). libgcrypt
/// keeps a Curve25519 secret flagged djb-tweak big-endian, as the OpenPGP MPI
/// has it; X25519 wants it little-endian, so a flagged one is reversed. The
/// packet is kept as gpg wrote it, so it goes back to gpg octet for octet.
/// PGPony for Android stores the same packet with eight zero octets before the
/// length and two after the S-expression (Bouncy Castle's layout); both read.
enum GnuCompositeSecret {

    private static let gnuHeader: [UInt8] = [0xFF, 0x07, 0x00, 0x65, 0x00, 0x47, 0x4E, 0x55, 0x03]
    private static let protection = "openpgp-s2k3-ocb-aes"
    /// The S2K count PGPony writes, as Android's LibrePGPGnuSecretExport.
    private static let s2kCount = 106_521_600
    /// The most SHA-1 input a key may ask for before its passphrase is tried.
    private static let maxS2KCount = 1_000_000_000
    private static let maxDepth = 12

    struct Material {
        let eccSecret: [UInt8]
        let mlkemSeed: [UInt8]
    }

    private struct Region {
        let android: Bool
        let secretStart: Int
        let sexpStart: Int
        let sexpLength: Int
    }

    // MARK: Recognising the packet

    private static func u32(_ b: [UInt8], _ o: Int) -> Int {
        Int(b[o]) << 24 | Int(b[o + 1]) << 16 | Int(b[o + 2]) << 8 | Int(b[o + 3])
    }

    private static func region(_ body: [UInt8]) -> Region? {
        guard body.count > 10, body[0] == 5, body[5] == 8 else { return nil }
        let keyMaterial = u32(body, 6)
        guard keyMaterial >= 0, keyMaterial <= body.count - 10 else { return nil }
        let s = 10 + keyMaterial
        let n = body.count - s
        guard n >= gnuHeader.count + 4, Array(body[s..<(s + gnuHeader.count)]) == gnuHeader else { return nil }
        if u32(body, s + gnuHeader.count) == n - gnuHeader.count - 4 {
            return Region(android: false, secretStart: s, sexpStart: s + gnuHeader.count + 4,
                          sexpLength: n - gnuHeader.count - 4)
        }
        let padded = gnuHeader.count + 8 + 4
        guard n >= padded + 2 else { return nil }
        let count = u32(body, s + gnuHeader.count + 8)
        guard count >= 0, count == n - padded - 2 || count == n - padded,
              body[(s + gnuHeader.count)..<(s + gnuHeader.count + 8)].allSatisfy({ $0 == 0 }),
              body[body.count - 1] == 0, body[body.count - 2] == 0 else { return nil }
        return Region(android: true, secretStart: s, sexpStart: s + padded, sexpLength: n - padded - 2)
    }

    /// True when the secret key packet `body` holds gpg's S-expression.
    static func isGnuBody(_ body: [UInt8]) -> Bool { region(body) != nil }

    // MARK: Unlocking

    /// The ECC scalar (in the byte order the rest of this file uses) and the
    /// 64-octet ML-KEM seed of the gpg composite subkey `body`.
    static func unlock(body: [UInt8], passphrase: String?, suite: LibrePGPSuite) throws -> Material {
        guard let r = region(body) else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
        let root = try SExp.parse(body, from: r.sexpStart, to: r.sexpStart + r.sexpLength)
        let parts = try Parts(root)
        let stored = try normalize(try eccScalar(parts, passphrase: passphrase), suite: suite)
        let ecc = parts.isDjbTweak ? Array(stored.reversed()) : stored
        guard parts.kyberPart.head == "private-key" else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
        // CryptoKit's ML-KEM takes the seed; gpg 2.5.24 and later write it.
        guard let seed = parts.kyber.child("seed")?.value(at: 1), seed.count == 64 else {
            throw LibrePGPDecryptService.Failure.foreignSecretFormat
        }
        return Material(eccSecret: ecc, mlkemSeed: seed)
    }

    private struct Parts {
        let root: SExp
        let eccPart: SExp
        let ecc: SExp
        let kyberPart: SExp
        let kyber: SExp

        var isProtected: Bool { eccPart.head == "protected-private-key" }
        var isDjbTweak: Bool {
            ecc.child("flags")?.children.dropFirst().contains { $0.isAtom && $0.text == "djb-tweak" } == true
        }

        init(_ root: SExp) throws {
            guard root.head == "composite-key" else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
            var eccPart: SExp?
            var kyberPart: SExp?
            for part in root.children.dropFirst() where !part.isAtom {
                guard part.head == "private-key" || part.head == "protected-private-key",
                      part.children.count > 1, !part.children[1].isAtom, let alg = part.children[1].head else { continue }
                if alg == "ecc" { eccPart = part } else if alg.hasPrefix("kyber") { kyberPart = part }
            }
            guard let eccPart, let kyberPart else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
            self.root = root
            self.eccPart = eccPart
            self.ecc = eccPart.children[1]
            self.kyberPart = kyberPart
            self.kyber = kyberPart.children[1]
        }
    }

    private static func eccScalar(_ parts: Parts, passphrase: String?) throws -> [UInt8] {
        guard parts.isProtected else {
            guard let d = parts.ecc.child("d")?.value(at: 1) else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
            return d
        }
        guard let passphrase, !passphrase.isEmpty else { throw LibrePGPDecryptService.Failure.passphraseRequired }
        guard let prot = parts.ecc.child("protected"), prot.children.count > 3,
              prot.children[1].isAtom, prot.children[1].text == protection,
              !prot.children[2].isAtom else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
        let params = prot.children[2]
        guard let s2k = params.children.first, !s2k.isAtom, s2k.head == "sha1",
              let salt = s2k.value(at: 1), s2k.children.count > 2, s2k.children[2].isAtom,
              let countText = s2k.children[2].text, let count = Int(countText), count >= 0, count <= maxS2KCount,
              let nonce = params.value(at: 1), let ct = prot.value(at: 3) else {
            throw LibrePGPDecryptService.Failure.foreignSecretFormat
        }
        // The associated data is the ecc list without its protected element.
        var aad: [UInt8] = [0x28]
        for c in parts.ecc.children where c.start != prot.start { aad += c.bytes }
        aad.append(0x29)
        let key = s2kSHA1(passphrase: Array(passphrase.utf8), salt: salt, count: count, keyLength: 16)
        let plain: [UInt8]
        do {
            plain = try AEADService.decryptWithAppendedTag(data: ct, key: key, nonce: nonce,
                                                           aeadAlgo: AEADService.ocbAlgoID, associatedData: aad)
        } catch {
            throw LibrePGPDecryptService.Failure.invalidPassphrase
        }
        let inner = try SExp.parse(plain, from: 0, to: plain.count)
        guard let d = inner.find("d", depth: 0)?.value(at: 1) else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
        return d
    }

    /// A Weierstrass scalar is an MPI (leading zeros come and go); a
    /// Montgomery one is a fixed-length string.
    private static func normalize(_ d: [UInt8], suite: LibrePGPSuite) throws -> [UInt8] {
        let length = suite.eccKeyBytes
        if d.count == length { return d }
        guard suite.brainpoolCurve != nil else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
        if d.count > length {
            let extra = d.count - length
            guard d.prefix(extra).allSatisfy({ $0 == 0 }) else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
            return Array(d.suffix(length))
        }
        return [UInt8](repeating: 0, count: length - d.count) + d
    }

    /// gpg-agent's key: iterated and salted SHA-1 (RFC 4880 type 3) over
    /// `count` octets of salt || passphrase, at least one whole pass.
    static func s2kSHA1(passphrase: [UInt8], salt: [UInt8], count: Int, keyLength: Int) -> [UInt8] {
        let unit = salt + passphrase
        var hasher = Insecure.SHA1()
        var remaining = max(count, unit.count)
        if !unit.isEmpty {
            var chunk: [UInt8] = []
            chunk.reserveCapacity(max(unit.count, 65_536))
            while chunk.count + unit.count <= 65_536 { chunk += unit }
            if chunk.isEmpty { chunk = unit }
            while remaining >= chunk.count {
                hasher.update(data: chunk)
                remaining -= chunk.count
            }
            if remaining > 0 { hasher.update(data: chunk[0..<remaining]) }
        }
        return Array(Array(hasher.finalize()).prefix(keyLength))
    }

    // MARK: Changing the passphrase

    /// The gpg composite subkey `body` with its ECC half under `new` (nil for
    /// none), opened with `old` first when it is protected; the ML-KEM half and
    /// the rest of the S-expression are kept octet for octet, and the packet
    /// keeps its layout. Nil for any other packet, or when there is nothing to
    /// change (protected with no `old`, or unprotected and staying so). Throws
    /// invalidPassphrase when `old` does not open it.
    static func reprotect(body: [UInt8], old: String?, new: String?) throws -> [UInt8]? {
        guard let r = region(body) else { return nil }
        let parts = try Parts(try SExp.parse(body, from: r.sexpStart, to: r.sexpStart + r.sexpLength))
        if parts.isProtected && (old == nil || old?.isEmpty == true) { return nil }
        if !parts.isProtected && (new == nil || new?.isEmpty == true) { return nil }
        let d = try eccScalar(parts, passphrase: parts.isProtected ? old : nil)

        let kept = parts.ecc.children.filter { c in
            c.isAtom || (c.head != "d" && c.head != "protected" && c.head != "protected-at")
        }
        var newEccPart: [UInt8] = [0x28]
        if let new, !new.isEmpty {
            var salt = [UInt8](repeating: 0, count: 8)
            var nonce = [UInt8](repeating: 0, count: 12)
            _ = SecRandomCopyBytes(kSecRandomDefault, salt.count, &salt)
            _ = SecRandomCopyBytes(kSecRandomDefault, nonce.count, &nonce)
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(identifier: "UTC")
            formatter.dateFormat = "yyyyMMdd'T'HHmmss"
            let protectedAt: [UInt8] = [0x28] + SExp.atom("protected-at") + SExp.atom(Array(formatter.string(from: Date()).utf8)) + [0x29]
            let aad: [UInt8] = [0x28] + kept.flatMap(\.bytes) + protectedAt + [0x29]
            let plain: [UInt8] = [0x28, 0x28, 0x28] + SExp.atom("d") + SExp.atom(d) + [0x29, 0x29, 0x29]
            let key = s2kSHA1(passphrase: Array(new.utf8), salt: salt, count: s2kCount, keyLength: 16)
            let sealed = try AEADService.encrypt(plaintext: plain, key: key, nonce: nonce,
                                                 aeadAlgo: AEADService.ocbAlgoID, associatedData: aad)
            newEccPart += SExp.atom("protected-private-key")
            newEccPart.append(0x28)
            for c in kept { newEccPart += c.bytes }
            newEccPart += [0x28] + SExp.atom("protected") + SExp.atom(protection)
            newEccPart += [0x28, 0x28] + SExp.atom("sha1") + SExp.atom(salt) + SExp.atom(String(s2kCount)) + [0x29]
            newEccPart += SExp.atom(nonce) + [0x29]
            newEccPart += SExp.atom(sealed.ciphertext + sealed.tag) + [0x29]
            newEccPart += protectedAt
            newEccPart.append(0x29)
        } else {
            newEccPart += SExp.atom("private-key")
            newEccPart.append(0x28)
            for c in kept { newEccPart += c.bytes }
            newEccPart += [0x28] + SExp.atom("d") + SExp.atom(d) + [0x29]
            newEccPart.append(0x29)
        }
        newEccPart.append(0x29)

        var sexp: [UInt8] = [0x28]
        for c in parts.root.children { sexp += c.start == parts.eccPart.start ? newEccPart : c.bytes }
        sexp.append(0x29)

        var out = Array(body[0..<r.secretStart]) + gnuHeader
        if r.android { out += [UInt8](repeating: 0, count: 8) }
        out += [UInt8((sexp.count >> 24) & 0xFF), UInt8((sexp.count >> 16) & 0xFF),
                UInt8((sexp.count >> 8) & 0xFF), UInt8(sexp.count & 0xFF)]
        out += sexp
        if r.android { out += [0, 0] }
        return out
    }

    // MARK: Canonical S-expressions

    /// One element of a canonical S-expression, as a range of its source.
    fileprivate struct SExp {
        let source: [UInt8]
        let start: Int
        let end: Int
        let isAtom: Bool
        let valueStart: Int
        let children: [SExp]

        /// The element as it stands in the source, length prefix or parentheses included.
        var bytes: [UInt8] { Array(source[start..<end]) }
        var value: [UInt8] { Array(source[valueStart..<end]) }
        var text: String? {
            guard isAtom, end - valueStart <= 64 else { return nil }
            return String(bytes: source[valueStart..<end], encoding: .ascii)
        }
        /// The first atom of a list, as text.
        var head: String? { isAtom ? nil : children.first?.text }
        func child(_ name: String) -> SExp? { children.first { !$0.isAtom && $0.head == name } }
        func value(at i: Int) -> [UInt8]? {
            guard !isAtom, i < children.count, children[i].isAtom else { return nil }
            return children[i].value
        }
        func find(_ name: String, depth: Int) -> SExp? {
            guard !isAtom, depth <= GnuCompositeSecret.maxDepth else { return nil }
            if head == name { return self }
            for c in children { if let f = c.find(name, depth: depth + 1) { return f } }
            return nil
        }

        static func atom(_ text: String) -> [UInt8] { atom(Array(text.utf8)) }
        static func atom(_ bytes: [UInt8]) -> [UInt8] { Array(String(bytes.count).utf8) + [0x3A] + bytes }

        /// The one list that fills `source` from `from` to `to`.
        static func parse(_ source: [UInt8], from: Int, to: Int) throws -> SExp {
            guard from < to, to <= source.count, source[from] == 0x28 else {
                throw LibrePGPDecryptService.Failure.foreignSecretFormat
            }
            let node = try parseList(source, from: from, to: to, depth: 0)
            guard node.end == to else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
            return node
        }

        private static func parseList(_ source: [UInt8], from: Int, to: Int, depth: Int) throws -> SExp {
            guard depth <= GnuCompositeSecret.maxDepth else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
            var i = from + 1
            var children: [SExp] = []
            while true {
                guard i < to else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
                let c = source[i]
                if c == 0x29 {
                    return SExp(source: source, start: from, end: i + 1, isAtom: false, valueStart: from, children: children)
                }
                if c == 0x28 {
                    let child = try parseList(source, from: i, to: to, depth: depth + 1)
                    children.append(child)
                    i = child.end
                    continue
                }
                var n = 0
                var digits = 0
                while i < to, source[i] >= 0x30, source[i] <= 0x39 {
                    n = n * 10 + Int(source[i] - 0x30)
                    digits += 1
                    i += 1
                    guard digits <= 7 else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
                }
                guard digits > 0, i < to, source[i] == 0x3A else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
                let valueStart = i + 1
                guard n <= to - valueStart else { throw LibrePGPDecryptService.Failure.foreignSecretFormat }
                children.append(SExp(source: source, start: valueStart - digits - 1, end: valueStart + n,
                                     isAtom: true, valueStart: valueStart, children: []))
                i = valueStart + n
            }
        }
    }
}
