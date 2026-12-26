// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NorseHorse

// RecipientContainerTests.swift
// PGPonyCore
//
// 8.5.1. The encrypted container follows the recipients' certificates (#6): a
// recipient that does not take SEIPDv2 gets SEIPDv1, and an ML-KEM composite
// recipient in such a message gets the v3 composite PKESK (RFC 9980 4.3.1),
// with the AES the recipients prefer. Also the ECDH session key pad of any
// length. The app's Build851Tests, on keys the core generates.

import XCTest
@testable import PGPonyCore

final class RecipientContainerTests: XCTestCase {

    // MARK: - Helpers

    private func packets(_ data: Data) throws -> [ParsedPacket] {
        try OpenPGPPacketParser.parsePackets(data: Array(data))
    }

    private func firstPKESK(_ message: Data) throws -> ParsedPKESK {
        try OpenPGPPacketParser.parsePKESK(body: try XCTUnwrap(try packets(message).first { $0.tag == 1 }).body)
    }

    private func seipdVersion(_ message: Data) throws -> UInt8 {
        try XCTUnwrap(try packets(message).first { $0.tag == 18 }).body[0]
    }

    private func decrypt(_ message: Data, _ key: CompositeKEMPacket.DecryptionKey) throws -> Data {
        try OpenPGPPacketParser.decryptMessageReturningInnerPackets(
            messageData: message, decryptionKeys: [], compositeKeys: [key]).literalData
    }

    /// The composite subkey of an unprotected v6 key, both halves.
    private func v6Composite(_ publicKey: Data, _ secretKey: Data, _ suite: CompositeSuite) throws
        -> (OpenPGPPacketBuilder.CompositeRecipient, CompositeKEMPacket.DecryptionKey) {
        let pub = try XCTUnwrap(try packets(publicKey).first { $0.tag == 14 && $0.body[5] == suite.algId }).body
        let sec = try XCTUnwrap(try packets(secretKey).first { $0.tag == 7 && $0.body[5] == suite.algId }).body
        let fingerprint = OpenPGPPacketParser.computeV6Fingerprint(packetBody: pub)
        let split = 10 + suite.eccKeyBytes
        let recipient = OpenPGPPacketBuilder.CompositeRecipient(
            subkeyFingerprint: fingerprint,
            x25519Public: Array(pub[10..<split]),
            mlkemPublic: Array(pub[split..<(split + suite.mlkemPublicBytes)]),
            suite: suite)
        let key = CompositeKEMPacket.DecryptionKey(
            subkeyID: Array(fingerprint.prefix(8)), subkeyFingerprint: fingerprint,
            secret: try CompositeKEMPacket.parseUnprotectedSecretMaterial(secretBody: sec))
        return (recipient, key)
    }

    /// The algorithm 35 subkey of an unprotected v4 key:
    /// ver(1)=4 | created(4) | algo(1)=35 | X25519(32) | ML-KEM(1184) | usage(1)=0 | X25519(32) | seed(64)
    private func v4Composite(_ publicKey: Data, _ secretKey: Data) throws
        -> (OpenPGPPacketBuilder.CompositeRecipient, CompositeKEMPacket.DecryptionKey) {
        let pub = try XCTUnwrap(try packets(publicKey).first { $0.tag == 14 && $0.body[5] == 35 }).body
        let sec = try XCTUnwrap(try packets(secretKey).first { $0.tag == 7 && $0.body[5] == 35 }).body
        XCTAssertEqual(pub.count, 1222)
        XCTAssertEqual(sec[1222], 0, "unprotected")
        let fingerprint = OpenPGPPacketParser.computeV4Fingerprint(packetBody: pub)
        let recipient = OpenPGPPacketBuilder.CompositeRecipient(
            subkeyFingerprint: fingerprint, x25519Public: Array(pub[6..<38]),
            mlkemPublic: Array(pub[38..<1222]), suite: .ietf768)
        let key = CompositeKEMPacket.DecryptionKey(
            subkeyID: Array(fingerprint.suffix(8)), subkeyFingerprint: fingerprint,
            secret: CompositeKEMPacket.SecretMaterial(
                ecdhSecret: Array(sec[1223..<1255]), ecdhPublic: Array(pub[6..<38]),
                mlkemSeed: Array(sec[1255..<1319])))
        return (recipient, key)
    }

    // MARK: - The v3 composite PKESK

    func testV4CompositeSubkeyInSEIPDv1WithEveryAES() throws {
        let result = try Ed25519KeyGenerator.generate(name: "Interop", email: "interop@example.com",
                                                      passphrase: nil, expirationInterval: nil, v4Algo35Subkey: true)
        let (recipient, key) = try v4Composite(result.publicKeyData, result.privateKeyData)
        let plaintext = Data("to a recipient that reads SEIPDv1 only".utf8)
        for cipher in [9, 8, 7] as [UInt8] {
            let message = try OpenPGPPacketBuilder.buildMultiRecipientMessage(
                plaintext: plaintext, recipients: [.composite(recipient)], armor: false,
                allowSEIPDv2: false, seipdV1Cipher: cipher)
            let pkesk = try firstPKESK(message)
            XCTAssertEqual(pkesk.version, 3, "cipher \(cipher)")
            XCTAssertEqual(pkesk.algorithm, 35)
            XCTAssertEqual(pkesk.keyID, key.subkeyID, "a v4 subkey's key ID, its last 8 octets")
            XCTAssertEqual(pkesk.symmetricAlgorithm, cipher)
            XCTAssertEqual(pkesk.ephemeralPublicKey.count, 32)
            XCTAssertEqual(pkesk.mlkemCipherText.count, 1088)
            XCTAssertEqual(try seipdVersion(message), 1)
            XCTAssertEqual(try decrypt(message, key), plaintext, "cipher \(cipher)")
        }
    }

    func testV6CompositeKeyGetsV3WhenSEIPDv2IsNotAllowedAndV6Otherwise() throws {
        for suite in [CompositeSuite.ietf768, .ietf1024] {
            let result = try V6KeyGenerator.generate(name: "Eight Five One", email: "851@example.com",
                                                     passphrase: nil, expirationInterval: nil,
                                                     pqcEncryption: true, pqcSuite: suite)
            let (recipient, key) = try v6Composite(result.publicKeyData, result.privateKeyData, suite)
            let plaintext = Data("v6 composite, both containers".utf8)

            let v1 = try OpenPGPPacketBuilder.buildMultiRecipientMessage(
                plaintext: plaintext, recipients: [.composite(recipient)], armor: false, allowSEIPDv2: false)
            let p1 = try firstPKESK(v1)
            XCTAssertEqual(p1.version, 3)
            XCTAssertEqual(p1.algorithm, suite.algId)
            XCTAssertEqual(p1.keyID, Array(recipient.subkeyFingerprint.prefix(8)), "a v6 subkey's key ID, its first 8 octets")
            XCTAssertEqual(try seipdVersion(v1), 1)
            XCTAssertEqual(try decrypt(v1, key), plaintext)

            let v2 = try OpenPGPPacketBuilder.buildMultiRecipientMessage(
                plaintext: plaintext, recipients: [.composite(recipient)], armor: false)
            XCTAssertEqual(try firstPKESK(v2).version, 6)
            XCTAssertEqual(try seipdVersion(v2), 2)
            XCTAssertEqual(try decrypt(v2, key), plaintext)
        }
    }

    // MARK: - Reading the certificates

    func testRecipientFeaturesOfGeneratedKeys() throws {
        let v6 = try V6KeyGenerator.generate(name: "Six", email: "six@example.com", passphrase: nil,
                                             expirationInterval: nil, pqcEncryption: true)
        let f6 = try XCTUnwrap(OpenPGPPacketBuilder.recipientFeatures(publicKeyData: Array(v6.publicKeyData)))
        XCTAssertEqual(f6.seipdV2, true, "generated v6 keys advertise 0x09")
        XCTAssertTrue(f6.isV6Key)

        let plain = try Ed25519KeyGenerator.generate(name: "Plain", email: "plain@example.com",
                                                     passphrase: nil, expirationInterval: nil)
        let f4 = try XCTUnwrap(OpenPGPPacketBuilder.recipientFeatures(publicKeyData: Array(plain.publicKeyData)))
        XCTAssertEqual(f4.seipdV2, false, "a plain v4 key advertises 0x01")
        XCTAssertFalse(f4.takesSEIPDv2)

        let interop = try Ed25519KeyGenerator.generate(name: "Interop", email: "interop@example.com",
                                                       passphrase: nil, expirationInterval: nil, v4Algo35Subkey: true)
        XCTAssertEqual(OpenPGPPacketBuilder.recipientFeatures(publicKeyData: Array(interop.publicKeyData))?.seipdV2, true)
    }

    func testEnvelopeFormatFollowsEveryRecipient() {
        typealias F = OpenPGPPacketBuilder.RecipientFeatures
        let takesV2 = F(seipdV2: true, symmetricPreferences: [9, 8, 7], isV6Key: true)
        // A Proton post-quantum key: v6, Features 0x01, no AEAD preferences.
        let protonPQ = F(seipdV2: false, symmetricPreferences: [9, 8, 7], isV6Key: true)
        let v6NoFeatures = F(seipdV2: nil, symmetricPreferences: nil, isV6Key: true)
        let v4NoFeatures = F(seipdV2: nil, symmetricPreferences: nil, isV6Key: false)

        XCTAssertTrue(OpenPGPPacketBuilder.envelopeFormat(for: [takesV2]).allowSEIPDv2)
        XCTAssertFalse(OpenPGPPacketBuilder.envelopeFormat(for: [protonPQ]).allowSEIPDv2)
        XCTAssertFalse(OpenPGPPacketBuilder.envelopeFormat(for: [takesV2, protonPQ]).allowSEIPDv2)
        XCTAssertTrue(OpenPGPPacketBuilder.envelopeFormat(for: [v6NoFeatures]).allowSEIPDv2, "RFC 9580 13.7")
        XCTAssertFalse(OpenPGPPacketBuilder.envelopeFormat(for: [v4NoFeatures]).allowSEIPDv2)
        XCTAssertTrue(OpenPGPPacketBuilder.envelopeFormat(for: [nil, takesV2]).allowSEIPDv2, "an unreadable key changes nothing")

        XCTAssertEqual(OpenPGPPacketBuilder.envelopeFormat(for: [protonPQ]).seipdV1Cipher, 9)
        XCTAssertEqual(OpenPGPPacketBuilder.envelopeFormat(
            for: [F(seipdV2: false, symmetricPreferences: [8, 7], isV6Key: false), protonPQ]).seipdV1Cipher, 8)
        XCTAssertEqual(OpenPGPPacketBuilder.envelopeFormat(
            for: [F(seipdV2: false, symmetricPreferences: [3, 2], isV6Key: false)]).seipdV1Cipher, 7,
                       "AES-128 needs no listing")
        XCTAssertEqual(OpenPGPPacketBuilder.envelopeFormat(for: [v4NoFeatures]).seipdV1Cipher, 9)
    }

    // MARK: - ECDH pad length

    func testECDHPadOfAnyLengthIsStripped() {
        let payload: [UInt8] = [7] + [UInt8](repeating: 0xAB, count: 16) + [0x0A, 0xB0]   // AES-128 key + checksum
        let go = payload + [UInt8](repeating: 21, count: 21)                            // padded to 40 octets
        XCTAssertEqual(Cv25519ECDHService.pkcs5Unpad(go), payload)
        let rfc = payload + [UInt8](repeating: 5, count: 5)                             // padded to 24 octets
        XCTAssertEqual(Cv25519ECDHService.pkcs5Unpad(rfc), payload)
        XCTAssertEqual(Cv25519ECDHService.pkcs5Unpad([3, 3, 3]), [3, 3, 3], "nothing left in front of the pad")
        XCTAssertEqual(Cv25519ECDHService.pkcs5Unpad(payload + [4, 4, 9, 4]), payload + [4, 4, 9, 4], "uneven pad")
    }
}
