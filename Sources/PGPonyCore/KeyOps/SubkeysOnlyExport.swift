// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NorseHorse

// SubkeysOnlyExport.swift
// PGPony
//
// 8.5.0 build 10 (Android 4.8.5 item 3): export a key pair with only its
// subkeys' secrets, as `gpg --export-secret-subkeys` does.
//
// The primary's secret packet keeps its public part and carries a GNU dummy
// S2K (mode 1001, no secret) where the secret was. Every other packet passes
// through as it is, so each subkey secret keeps the protection it has.
//
//   v4: S2K usage 255, cipher 0, S2K type 101, hash 0, "GNU", mode 1. Octet
//       for octet what gpg 2.4 writes.
//   v6: RFC 9580 forbids usage 255 on v6 keys, so usage 254 with the v6
//       parameter count and S2K length octets: FE 08 00 06 65 00 "GNU" 01,
//       as Android (Bouncy Castle) writes it.
//
// The primary then shows as `sec#` in gpg. A composite ML-DSA primary is not
// offered (gpg does not read ML-DSA keys), nor is a LibrePGP v5 primary.

import Foundation

enum SubkeysOnlyExport {

    private static let tagSecretKey: UInt8 = 5
    private static let tagSecretSubkey: UInt8 = 7
    private static let s2kGNU: UInt8 = 101
    private static let gnuNoSecret: UInt8 = 1
    private static let gnuCard: UInt8 = 2
    private static let gnu: [UInt8] = [0x47, 0x4E, 0x55]

    static let v4Stub: [UInt8] = [0xFF, 0x00, s2kGNU, 0x00] + gnu + [gnuNoSecret]
    static let v6Stub: [UInt8] = [0xFE, 0x08, 0x00, 0x06, s2kGNU, 0x00] + gnu + [gnuNoSecret]

    /// Primary algorithms whose secret can be left out: RSA, DSA, ECDSA,
    /// EdDSA (legacy), Ed25519 and Ed448.
    private static let eligiblePrimaryAlgorithms: Set<UInt8> = [1, 3, 17, 19, 22, 27, 28]

    /// True when `transferable` (a binary transferable secret key) can be
    /// exported with its primary's secret left out: a v4 or v6 primary that
    /// is not composite and holds its secret here, and at least one subkey
    /// that holds its secret here too.
    static func canExport(_ transferable: [UInt8]) -> Bool {
        guard let packets = try? OpenPGPPacketParser.parsePackets(data: transferable),
              let primary = packets.first, primary.tag == tagSecretKey,
              primaryEligible(primary.body), holdsSecret(primary.body) == true else { return false }
        return packets.dropFirst().contains { $0.tag == tagSecretSubkey && holdsSecret($0.body) == true }
    }

    /// `transferable` with the primary's secret replaced by the GNU 1001
    /// stub, or nil when `canExport` is false for it.
    static func stubPrimary(_ transferable: [UInt8]) -> [UInt8]? {
        guard canExport(transferable),
              let packets = try? OpenPGPPacketParser.parsePackets(data: transferable),
              let primary = packets.first,
              let publicBody = KeyToCard.keyPacket(body: primary.body)?.publicBody else { return nil }
        let stub: [UInt8]
        switch primary.body[0] {
        case 4: stub = v4Stub
        case 6: stub = v6Stub
        default: return nil
        }
        var out = frame(tag: tagSecretKey, body: publicBody + stub)
        for p in packets.dropFirst() { out += frame(tag: p.tag, body: p.body) }
        return out
    }

    /// The armored export with the primary's secret left out, or nil when
    /// the key cannot be exported this way.
    static func armoredStubbed(_ armoredPrivateKey: String) -> String? {
        guard let raw = try? OpenPGPPacketParser.dearmor(armoredPrivateKey),
              let stubbed = stubPrimary(Array(raw)) else { return nil }
        return armor(stubbed)
    }

    private static func primaryEligible(_ body: [UInt8]) -> Bool {
        guard body.count >= 6, body[0] == 4 || body[0] == 6 else { return false }
        return eligiblePrimaryAlgorithms.contains(body[5])
    }

    /// Whether a secret key packet body carries its secret here: false for a
    /// GNU dummy in mode 1001 (offline) or 1002 (card), true otherwise, nil
    /// when the body cannot be read.
    static func holdsSecret(_ body: [UInt8]) -> Bool? {
        // A Secure Enclave stub: the secret is on this device, but it cannot
        // be exported.
        if SecretStub.isEnclaveStub(secretBody: body) { return false }
        guard let publicBody = KeyToCard.keyPacket(body: body)?.publicBody else { return nil }
        var p = publicBody.count
        guard p < body.count else { return nil }
        let version = body[0]
        let usage = body[p]; p += 1
        if usage == 0 { return true }
        if version == 5 || version == 6 { p += 1 }               // parameter count
        guard usage == 253 || usage == 254 || usage == 255 else { return true }
        p += 1                                                    // symmetric algorithm
        if usage == 253 { p += 1 }                                // AEAD algorithm
        if version == 6 && (usage == 253 || usage == 254) { p += 1 } // S2K length
        guard p + 6 <= body.count, body[p] == s2kGNU,
              Array(body[(p + 2)..<(p + 5)]) == gnu else { return true }
        let mode = body[p + 5]
        return mode != gnuNoSecret && mode != gnuCard
    }

    private static func frame(tag: UInt8, body: [UInt8]) -> [UInt8] {
        var out: [UInt8] = [0xC0 | (tag & 0x3F)]
        let n = body.count
        if n < 192 {
            out.append(UInt8(n))
        } else if n < 8384 {
            let adj = n - 192
            out.append(UInt8((adj >> 8) + 192)); out.append(UInt8(adj & 0xFF))
        } else {
            out.append(0xFF)
            out += [UInt8((n >> 24) & 0xFF), UInt8((n >> 16) & 0xFF), UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)]
        }
        return out + body
    }

    private static func armor(_ data: [UInt8]) -> String {
        let b64 = Data(data).base64EncodedString(options: .lineLength76Characters)
        let crc = Data(crc24(data)).base64EncodedString()
        return "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n\(b64)\n=\(crc)\n-----END PGP PRIVATE KEY BLOCK-----\n"
    }

    private static func crc24(_ data: [UInt8]) -> [UInt8] {
        var crc: UInt32 = 0xB704CE
        for b in data {
            crc ^= UInt32(b) << 16
            for _ in 0..<8 {
                crc <<= 1
                if (crc & 0x1000000) != 0 { crc ^= 0x1864CFB }
            }
        }
        crc &= 0xFFFFFF
        return [UInt8((crc >> 16) & 0xFF), UInt8((crc >> 8) & 0xFF), UInt8(crc & 0xFF)]
    }
}
