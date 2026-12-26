// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NorseHorse

// Cv25519ECDHService.swift
// PGPony
//
// Native Cv25519 ECDH encryption/decryption for OpenPGP.
// Implements RFC 6637 §7-8 key derivation and session key wrapping
// using Apple CryptoKit for X25519 key agreement.

import Foundation
import CryptoKit
import CommonCrypto

enum ECDHError: LocalizedError {
    case keyAgreementFailed(String)
    case kdfFailed
    case sessionKeyWrapFailed(String)
    case sessionKeyUnwrapFailed(String)
    case invalidPublicKey
    case invalidEphemeralKey
    case invalidWrappedData
    case unsupportedAlgorithm(UInt8)

    var errorDescription: String? {
        switch self {
        case .keyAgreementFailed(let msg): return String(localized: "ECDH key agreement failed: \(msg)")
        case .kdfFailed: return String(localized: "ECDH KDF failed")
        case .sessionKeyWrapFailed(let msg): return String(localized: "Session key wrap failed: \(msg)")
        case .sessionKeyUnwrapFailed(let msg): return String(localized: "Session key unwrap failed: \(msg)")
        case .invalidPublicKey: return String(localized: "Invalid Cv25519 public key")
        case .invalidEphemeralKey: return String(localized: "Invalid ephemeral key data")
        case .invalidWrappedData: return String(localized: "Invalid wrapped session key data")
        case .unsupportedAlgorithm(let id): return String(localized: "Unsupported symmetric algorithm ID: \(String(describing: id))")
        }
    }
}

// MARK: - ECDH Session Key Result

struct ECDHEncryptedSessionKey {
    let ephemeralPublicKey: [UInt8]   // 33 bytes: 0x40 prefix + 32-byte X25519 public key
    let wrappedSessionKey: [UInt8]    // AES key-wrapped session key
}

// MARK: - Cv25519 ECDH Service

class Cv25519ECDHService {

    // Cv25519 OID: 1.3.6.1.4.1.3029.1.5.1
    static let cv25519OID: [UInt8] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01]

    // OpenPGP symmetric algorithm IDs
    static let aes128ID: UInt8 = 7
    static let aes192ID: UInt8 = 8
    static let aes256ID: UInt8 = 9

    // OpenPGP hash algorithm IDs
    static let sha256ID: UInt8 = 8

    // MARK: - Encrypt Session Key

    /// Encrypt a session key to a Cv25519 ECDH recipient.
    /// Per RFC 6637 §8:
    ///   1. Generate ephemeral X25519 keypair
    ///   2. Compute shared secret via X25519(ephemeral_private, recipient_public)
    ///   3. Derive KEK via KDF(shared_secret, params)
    ///   4. Wrap session key with AES Key Wrap (RFC 3394)
    ///
    /// - Parameters:
    ///   - sessionKey: The symmetric session key to wrap (e.g., 16 bytes for AES-128)
    ///   - sessionAlgorithmID: OpenPGP algorithm ID for the session cipher (e.g., 7 = AES-128)
    ///   - recipientPublicKey: 32-byte raw Cv25519 public key
    ///   - recipientFingerprint: 20-byte V4 fingerprint of the recipient's encryption subkey
    ///   - kdfHashID: Hash algorithm for KDF (default: SHA-256 = 8)
    ///   - kdfCipherID: Cipher for key wrapping (default: AES-128 = 7)
    static func encryptSessionKey(
        sessionKey: [UInt8],
        sessionAlgorithmID: UInt8,
        recipientPublicKey: [UInt8],
        recipientFingerprint: [UInt8],
        kdfHashID: UInt8 = sha256ID,
        kdfCipherID: UInt8 = aes128ID,
        includesAlgorithmID: Bool = true,
        curve: ECCurve = .cv25519
    ) throws -> ECDHEncryptedSessionKey {

        // 1. + 2. Ephemeral keypair and shared secret. 8.3.0 (NIST B): on a
        // NIST curve the recipient key and the ephemeral key are SEC 1
        // points (0x04 || X || Y) and the shared secret is the X coordinate;
        // the KDF below then takes that curve's OID (NIST A).
        let ephemeralPublicBytes: [UInt8]
        let sharedSecretBytes: [UInt8]
        let curveOID: [UInt8]
        if let nist = curve.nistCurve {
            let ephemeral = NISTECDHService.generateEphemeral(curve: nist)
            ephemeralPublicBytes = ephemeral.point
            do {
                sharedSecretBytes = try NISTECDHService.sharedSecret(curve: nist, scalar: ephemeral.scalar, peerPoint: recipientPublicKey)
            } catch {
                throw ECDHError.keyAgreementFailed(error.localizedDescription)
            }
            curveOID = nist.oid
        } else if curve == .x448 {
            // 8.4.0 build 9 (plan 5l): X448 in GnuPG's ECDH convention (a
            // LibrePGP v5 cv448 subkey): the shared secret is the raw X448
            // output and the ephemeral goes out bare (56 octets, no 0x40). An
            // ephemeral whose first octet is zero is drawn again, so its MPI
            // is always the full 56 octets, as GnuPG's own are.
            guard recipientPublicKey.count == 56 else { throw ECDHError.invalidPublicKey }
            var secret = try X448.generatePrivateKey()
            var publicValue = Array(try X448.publicKey(for: secret))
            while publicValue.first == 0 {
                secret = try X448.generatePrivateKey()
                publicValue = Array(try X448.publicKey(for: secret))
            }
            ephemeralPublicBytes = publicValue
            do {
                sharedSecretBytes = Array(try X448.sharedSecret(privateKey: secret, publicKey: Data(recipientPublicKey)))
            } catch {
                throw ECDHError.keyAgreementFailed(error.localizedDescription)
            }
            curveOID = OpenPGP448.x448OID
        } else {
            let ephemeralKey = Curve25519.KeyAgreement.PrivateKey()
            ephemeralPublicBytes = Array(ephemeralKey.publicKey.rawRepresentation)

            let recipientPubKey: Curve25519.KeyAgreement.PublicKey
            do {
                recipientPubKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: recipientPublicKey)
            } catch {
                throw ECDHError.invalidPublicKey
            }

            let sharedSecret: SharedSecret
            do {
                sharedSecret = try ephemeralKey.sharedSecretFromKeyAgreement(with: recipientPubKey)
            } catch {
                throw ECDHError.keyAgreementFailed(error.localizedDescription)
            }
            sharedSecretBytes = sharedSecret.withUnsafeBytes { Array($0) }
            curveOID = Cv25519ECDHService.cv25519OID
        }

        // 3. Derive KEK via RFC 6637 §7 KDF
        let kekSize = try keySize(for: kdfCipherID)
        let kdfParams = buildKDFParams(
            kdfHashID: kdfHashID,
            kdfCipherID: kdfCipherID
        )
        let kek = try deriveKEK(
            sharedSecret: sharedSecretBytes,
            curveOID: curveOID,
            kdfParams: kdfParams,
            fingerprint: recipientFingerprint,
            keySize: kekSize,
            hashID: kdfHashID
        )

        // 4. Build plaintext for wrapping: algorithm ID + session key + 2-byte checksum.
        //    8.3.0 (4.4): a v6 PKESK (RFC 9580 11.5) carries no algorithm octet;
        //    the cipher is declared by the SEIPDv2 packet instead.
        var wrappingInput: [UInt8] = []
        if includesAlgorithmID { wrappingInput.append(sessionAlgorithmID) }
        wrappingInput.append(contentsOf: sessionKey)
        let checksum = sessionKey.reduce(UInt16(0)) { ($0 &+ UInt16($1)) }
        wrappingInput.append(UInt8((checksum >> 8) & 0xFF))
        wrappingInput.append(UInt8(checksum & 0xFF))

        // Pad to multiple of 8 bytes for AES Key Wrap
        let padded = pkcs5Pad(wrappingInput, blockSize: 8)

        // 5. AES Key Wrap
        let wrapped: [UInt8]
        do {
            wrapped = try AESKeyWrap.wrap(plaintext: padded, kek: kek)
        } catch {
            throw ECDHError.sessionKeyWrapFailed(error.localizedDescription)
        }

        // Ephemeral public key with 0x40 prefix (OpenPGP Cv25519 encoding); a
        // NIST point is already in its SEC 1 form 0x04 || X || Y (8.3.0, NIST B).
        let ephemeralEncoded: [UInt8] = (curve.nistCurve == nil && curve != .x448) ? [0x40] + ephemeralPublicBytes : ephemeralPublicBytes

        return ECDHEncryptedSessionKey(
            ephemeralPublicKey: ephemeralEncoded,
            wrappedSessionKey: wrapped
        )
    }

    // MARK: - Decrypt Session Key

    /// Decrypt a session key from a Cv25519 ECDH PKESK packet.
    ///
    /// - Parameters:
    ///   - ephemeralPublicKey: The ephemeral public key from PKESK (33 bytes: 0x40 + 32)
    ///   - wrappedSessionKey: The AES-wrapped session key data
    ///   - recipientPrivateKey: 32-byte raw Cv25519 private key
    ///   - recipientFingerprint: 20-byte V4 fingerprint of the recipient's encryption subkey
    ///   - kdfHashID: Hash algorithm for KDF (from the recipient's public key KDF params)
    ///   - kdfCipherID: Cipher for key wrapping (from the recipient's public key KDF params)
    /// - Returns: Tuple of (sessionAlgorithmID, sessionKey)
    static func decryptSessionKey(
        ephemeralPublicKey: [UInt8],
        wrappedSessionKey: [UInt8],
        recipientPrivateKey: [UInt8],
        recipientFingerprint: [UInt8],
        kdfHashID: UInt8 = sha256ID,
        kdfCipherID: UInt8 = aes128ID,
        includesAlgorithmID: Bool = true,
        curve: ECCurve = .cv25519
    ) throws -> (algorithmID: UInt8, sessionKey: [UInt8]) {

        // 8.3.0 (NIST B): a NIST subkey agrees on its own curve; the KDF and
        // unwrap are the same RFC 6637 steps with that curve's OID.
        if let nist = curve.nistCurve {
            let shared: [UInt8]
            do {
                shared = try NISTECDHService.sharedSecret(curve: nist, scalar: recipientPrivateKey, peerPoint: ephemeralPublicKey)
            } catch {
                throw ECDHError.keyAgreementFailed(error.localizedDescription)
            }
            return try sessionKeyFromSharedSecret(
                sharedSecret: shared,
                wrappedSessionKey: wrappedSessionKey,
                recipientFingerprint: recipientFingerprint,
                kdfHashID: kdfHashID,
                kdfCipherID: kdfCipherID,
                includesAlgorithmID: includesAlgorithmID,
                curveOID: nist.oid
            )
        }

        // 8.4.0 build 9 (plan 5l): X448 (GnuPG's cv448). The ephemeral is
        // accepted bare or 0x40-prefixed, with any leading zero octets the
        // MPI dropped put back. A key that does not open the packet fails
        // the key unwrap below, the normal wrong-key result.
        if curve == .x448 {
            var eph = ephemeralPublicKey
            if eph.count == 57, eph.first == 0x40 { eph.removeFirst() }
            guard !eph.isEmpty, eph.count <= 56, recipientPrivateKey.count == 56 else {
                throw ECDHError.invalidEphemeralKey
            }
            eph = [UInt8](repeating: 0, count: 56 - eph.count) + eph
            let shared: [UInt8]
            do {
                shared = Array(try X448.sharedSecret(privateKey: Data(recipientPrivateKey), publicKey: Data(eph)))
            } catch {
                throw ECDHError.keyAgreementFailed(error.localizedDescription)
            }
            return try sessionKeyFromSharedSecret(
                sharedSecret: shared,
                wrappedSessionKey: wrappedSessionKey,
                recipientFingerprint: recipientFingerprint,
                kdfHashID: kdfHashID,
                kdfCipherID: kdfCipherID,
                includesAlgorithmID: includesAlgorithmID,
                curveOID: OpenPGP448.x448OID
            )
        }

        // 1. Parse ephemeral public key (strip 0x40 prefix)
        var ephemeralRaw = ephemeralPublicKey
        if ephemeralRaw.first == 0x40 {
            ephemeralRaw = Array(ephemeralRaw.dropFirst())
        }
        guard ephemeralRaw.count == 32 else {
            throw ECDHError.invalidEphemeralKey
        }

        // 2. Compute shared secret
        let privKey: Curve25519.KeyAgreement.PrivateKey
        do {
            privKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: recipientPrivateKey)
        } catch {
            throw ECDHError.keyAgreementFailed(String(localized: "Invalid private key: \(error.localizedDescription)"))
        }

        let ephPubKey: Curve25519.KeyAgreement.PublicKey
        do {
            ephPubKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeralRaw)
        } catch {
            throw ECDHError.invalidEphemeralKey
        }

        let sharedSecret: SharedSecret
        do {
            sharedSecret = try privKey.sharedSecretFromKeyAgreement(with: ephPubKey)
        } catch {
            throw ECDHError.keyAgreementFailed(error.localizedDescription)
        }

        let sharedSecretBytes = sharedSecret.withUnsafeBytes { Array($0) }

        return try sessionKeyFromSharedSecret(
            sharedSecret: sharedSecretBytes,
            wrappedSessionKey: wrappedSessionKey,
            recipientFingerprint: recipientFingerprint,
            kdfHashID: kdfHashID,
            kdfCipherID: kdfCipherID,
            includesAlgorithmID: includesAlgorithmID
        )
    }

    /// Steps 3–5 of session-key recovery, factored out so the hardware-key path
    /// can supply the ECDH shared secret from the card (PSO:DECIPHER) and reuse
    /// the identical RFC 6637 KDF + AES key-unwrap + checksum logic. `sharedSecret`
    /// is the 32-byte X coordinate of the ECDH point.
    static func sessionKeyFromSharedSecret(
        sharedSecret: [UInt8],
        wrappedSessionKey: [UInt8],
        recipientFingerprint: [UInt8],
        kdfHashID: UInt8 = sha256ID,
        kdfCipherID: UInt8 = aes128ID,
        includesAlgorithmID: Bool = true,
        curveOID: [UInt8] = Cv25519ECDHService.cv25519OID
    ) throws -> (algorithmID: UInt8, sessionKey: [UInt8]) {

        // 3. Derive KEK (8.3.0, NIST A: with the recipient key's own curve OID)
        let kekSize = try keySize(for: kdfCipherID)
        let kdfParams = buildKDFParams(
            kdfHashID: kdfHashID,
            kdfCipherID: kdfCipherID
        )
        let kek = try deriveKEK(
            sharedSecret: sharedSecret,
            curveOID: curveOID,
            kdfParams: kdfParams,
            fingerprint: recipientFingerprint,
            keySize: kekSize,
            hashID: kdfHashID
        )

        // 4. AES Key Unwrap
        let unwrapped: [UInt8]
        do {
            unwrapped = try AESKeyWrap.unwrap(ciphertext: wrappedSessionKey, kek: kek)
        } catch {
            throw ECDHError.sessionKeyUnwrapFailed(error.localizedDescription)
        }

        // 5. Parse: algorithm_id(1) + session_key(N) + checksum(2)
        guard unwrapped.count >= 4 else {
            throw ECDHError.invalidWrappedData
        }

        // Strip PKCS5 padding
        let unpadded = pkcs5Unpad(unwrapped)

        // 8.3.0 (4.4): a v6 PKESK payload carries no algorithm octet (RFC 9580
        // 11.5); the cipher comes from the SEIPDv2 header, reported here as 0.
        guard unpadded.count >= (includesAlgorithmID ? 4 : 3) else {
            throw ECDHError.invalidWrappedData
        }
        let algorithmID: UInt8 = includesAlgorithmID ? unpadded[0] : 0
        let sessionKey = Array(unpadded[(includesAlgorithmID ? 1 : 0)..<(unpadded.count - 2)])
        let checksumHi = unpadded[unpadded.count - 2]
        let checksumLo = unpadded[unpadded.count - 1]
        let expectedChecksum = UInt16(checksumHi) << 8 | UInt16(checksumLo)
        let actualChecksum = sessionKey.reduce(UInt16(0)) { ($0 &+ UInt16($1)) }

        guard expectedChecksum == actualChecksum else {
            throw ECDHError.sessionKeyUnwrapFailed(String(localized: "Session key checksum mismatch"))
        }

        return (algorithmID, sessionKey)
    }

    // MARK: - RFC 6637 §7 KDF

    /// Key Derivation Function per RFC 6637 §7:
    ///   Hash(00 || 00 || 00 || 01 || ZZ || param)
    /// Where param = curve_OID_len || curve_OID || public_algo_id(18) ||
    ///               03 || 01 || kdf_hash || kdf_cipher ||
    ///               "Anonymous Sender    " || fingerprint
    private static func deriveKEK(
        sharedSecret: [UInt8],
        curveOID: [UInt8],
        kdfParams: [UInt8],
        fingerprint: [UInt8],
        keySize: Int,
        hashID: UInt8
    ) throws -> [UInt8] {

        // Build the param block
        var param: [UInt8] = []

        // Curve OID with length prefix
        param.append(UInt8(curveOID.count))
        param.append(contentsOf: curveOID)

        // Public key algorithm ID (18 = ECDH)
        param.append(18)

        // KDF params (already includes 03 01 hash cipher)
        param.append(contentsOf: kdfParams)

        // "Anonymous Sender    " (20 bytes, padded with spaces)
        let anonSender: [UInt8] = [
            0x41, 0x6E, 0x6F, 0x6E, 0x79, 0x6D, 0x6F, 0x75,
            0x73, 0x20, 0x53, 0x65, 0x6E, 0x64, 0x65, 0x72,
            0x20, 0x20, 0x20, 0x20
        ]
        param.append(contentsOf: anonSender)

        // Recipient fingerprint (20 bytes for v4)
        param.append(contentsOf: fingerprint)

        // Hash: SHA-256(00 00 00 01 || shared_secret || param)
        var hashInput: [UInt8] = [0x00, 0x00, 0x00, 0x01]
        hashInput.append(contentsOf: sharedSecret)
        hashInput.append(contentsOf: param)

        // 8.3.0 (NIST A): SHA-384 and SHA-512 too. GnuPG pairs P-384 with
        // SHA-384 and P-521 with SHA-512 (both with an AES-256 KEK).
        let digest: [UInt8]
        switch hashID {
        case sha256ID:
            digest = Array(SHA256.hash(data: hashInput))
        case 9:
            digest = Array(SHA384.hash(data: hashInput))
        case 10:
            digest = Array(SHA512.hash(data: hashInput))
        default:
            throw ECDHError.unsupportedAlgorithm(hashID)
        }

        // Truncate to KEK size
        return Array(digest.prefix(keySize))
    }

    // MARK: - Helpers

    /// Build KDF params bytes: length(3) || 01 || hash_id || cipher_id
    static func buildKDFParams(kdfHashID: UInt8, kdfCipherID: UInt8) -> [UInt8] {
        return [0x03, 0x01, kdfHashID, kdfCipherID]
    }

    /// Get the key size in bytes for an OpenPGP symmetric algorithm
    /// The KEK length, in bytes, for a symmetric algorithm ID appearing in a
    /// recipient's ECDH KDF parameters.
    ///
    /// RFC 6637 wraps the session key with AES Key Wrap (RFC 3394) no matter
    /// which symmetric algorithm the recipient's KDF parameters name; that field
    /// only fixes the KEK length. So a non-AES value here is not an algorithm we
    /// have to implement — it just says how many key bytes to derive, and AES
    /// Key Wrap then runs on the resulting 16-, 24-, or 32-byte KEK as usual.
    /// Rejecting these outright (the old behaviour) meant PGPony could neither
    /// encrypt to nor decrypt from any key whose ECDH subkey specified Twofish
    /// or Camellia, stopping with "Unsupported symmetric algorithm ID: 10" the
    /// moment such a contact's key was used. GnuPG and Sequoia both size the KEK
    /// this way and AES-wrap, so accepting them is what keeps interop working.
    static func keySize(for algorithmID: UInt8) throws -> Int {
        switch algorithmID {
        case 7:  return 16   // AES-128
        case 8:  return 24   // AES-192
        case 9:  return 32   // AES-256
        case 10: return 32   // Twofish-256
        case 11: return 16   // Camellia-128
        case 12: return 24   // Camellia-192
        case 13: return 32   // Camellia-256
        default: throw ECDHError.unsupportedAlgorithm(algorithmID)
        }
    }

    /// PKCS5 pad to block size
    private static func pkcs5Pad(_ data: [UInt8], blockSize: Int) -> [UInt8] {
        let padLen = blockSize - (data.count % blockSize)
        return data + [UInt8](repeating: UInt8(padLen), count: padLen)
    }

    /// PKCS5 unpad
    /// 8.5.1 (PGPonyDesktop #16, iOS side): any pad length, not 1 to 8 only.
    /// RFC 9580 11.5 pads to a multiple of 8, but go-crypto (Proton) pads the
    /// session key to 40 octets, which with AES-128 is 21 octets of pad; the
    /// old limit returned that data unpadded and the session key read from it
    /// was wrong. At least one octet (the cipher id) has to stay in front of
    /// the pad; the checksum after the key catches anything else.
    static func pkcs5Unpad(_ data: [UInt8]) -> [UInt8] {
        guard let last = data.last, last > 0 else { return data }
        let padLen = Int(last)
        guard data.count > padLen else { return data }
        // Verify all padding bytes are the same
        let padStart = data.count - padLen
        for i in padStart..<data.count {
            if data[i] != last { return data }
        }
        return Array(data[0..<padStart])
    }

    /// Calculate the V4 fingerprint of a subkey body (for KDF param)
    static func subkeyFingerprint(keyBody: [UInt8]) -> [UInt8] {
        var data: [UInt8] = [0x99]
        let len = UInt16(keyBody.count)
        data.append(UInt8((len >> 8) & 0xFF))
        data.append(UInt8(len & 0xFF))
        data.append(contentsOf: keyBody)

        var hash = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        CC_SHA1(data, CC_LONG(data.count), &hash)
        return hash
    }
}
