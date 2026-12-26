// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NorseHorse

// V6UnlockTagTests.swift
// PGPonyCore
//
// 8.5.1. Composite ML-DSA primaries that PGPony Android (before 4.8.6)
// protected with packet tag 0xC7 instead of the primary's 0xC5.
//
// RFC 9580 section 5.5.3 binds the packet type octet into both the HKDF info
// and the AEAD associated data of an S2K usage 253 secret key. These tests
// build protected v6 key packets by hand, so they do not depend on a key
// generator.

import XCTest
@testable import PGPonyCore

final class V6UnlockTagTests: XCTestCase {

    private let passphrase = "unlock-tag-test"

    // MARK: - Helpers

    private func randomBytes(_ n: Int) -> [UInt8] {
        (0..<n).map { _ in UInt8.random(in: 0...255) }
    }

    /// v6 public key body: version | created | algorithm | material length | material.
    private func publicBody(algorithm: UInt8, materialLength: Int) -> [UInt8] {
        var body: [UInt8] = [6, 0x67, 0x6C, 0x00, 0x00, algorithm]
        body += [UInt8((materialLength >> 24) & 0xFF), UInt8((materialLength >> 16) & 0xFF),
                 UInt8((materialLength >> 8) & 0xFF), UInt8(materialLength & 0xFF)]
        body += randomBytes(materialLength)
        return body
    }

    /// Protect `raw` with Argon2id + AES-256-OCB (S2K usage 253), binding `tagID`.
    private func protect(raw: [UInt8], publicBody: [UInt8], tagID: UInt8, passphrase: String) throws -> [UInt8] {
        let salt = randomBytes(16)
        let t = 1, p = 1, m = 14
        let s2kKey = try Argon2Service.deriveKey(passphrase: passphrase, salt: salt,
                                                 iterations: t, parallelism: p,
                                                 memoryExponent: m, hashLength: 32)
        let cipher: UInt8 = 9, aead: UInt8 = 2
        let nonce = randomBytes(AEADService.nonceSize(for: aead))
        let kek = try OpenPGPPacketParser.hkdfSHA256(ikm: s2kKey, salt: [],
                                                     info: [tagID, 0x06, cipher, aead], outputLength: 32)
        let sealed = try AEADService.encryptWithAppendedTag(plaintext: raw, key: kek, nonce: nonce,
                                                            aeadAlgo: aead, associatedData: [tagID] + publicBody)
        var spec: [UInt8] = [4] + salt
        spec += [UInt8(t), UInt8(p), UInt8(m)]
        var body = publicBody
        body.append(253)
        body.append(UInt8(3 + spec.count + nonce.count))
        body += [cipher, aead, UInt8(spec.count)]
        body += spec + nonce + sealed
        return body
    }

    /// Unlock through the core's own path, as a primary (0xC5).
    private func unlockAsPrimary(body: [UInt8], publicBody: [UInt8], secretLength: Int, passphrase: String) throws -> [UInt8] {
        var offset = publicBody.count + 1
        return try PGPService.shared.decryptV6SecretKeyMaterial(
            body: body, offset: &offset, publicBody: publicBody,
            packetTagID: 0xC5, passphrase: passphrase, expectedKeyLen: secretLength)
    }

    private let mldsa65 = (algorithm: UInt8(30), publicLength: 32 + 1952, secretLength: 32 + 32)

    // MARK: - Tests

    func testCandidates() {
        XCTAssertEqual(PGPService.v6UnlockTagCandidates(packetTagID: 0xC5, algorithm: 30), [0xC5, 0xC7])
        XCTAssertEqual(PGPService.v6UnlockTagCandidates(packetTagID: 0xC5, algorithm: 31), [0xC5, 0xC7])
        XCTAssertEqual(PGPService.v6UnlockTagCandidates(packetTagID: 0xC5, algorithm: 27), [0xC5])
        XCTAssertEqual(PGPService.v6UnlockTagCandidates(packetTagID: 0xC7, algorithm: 30), [0xC7])
    }

    func testCompositePrimaryWithCorrectTagUnlocks() throws {
        let pub = publicBody(algorithm: mldsa65.algorithm, materialLength: mldsa65.publicLength)
        let raw = randomBytes(mldsa65.secretLength)
        let body = try protect(raw: raw, publicBody: pub, tagID: 0xC5, passphrase: passphrase)
        XCTAssertEqual(try unlockAsPrimary(body: body, publicBody: pub, secretLength: raw.count, passphrase: passphrase), raw)
    }

    func testCompositePrimaryFromOlderAndroidUnlocks() throws {
        let pub = publicBody(algorithm: mldsa65.algorithm, materialLength: mldsa65.publicLength)
        let raw = randomBytes(mldsa65.secretLength)
        let body = try protect(raw: raw, publicBody: pub, tagID: 0xC7, passphrase: passphrase)
        XCTAssertEqual(try unlockAsPrimary(body: body, publicBody: pub, secretLength: raw.count, passphrase: passphrase), raw)
    }

    func testWrongPassphraseStillFailsBothWays() throws {
        let pub = publicBody(algorithm: mldsa65.algorithm, materialLength: mldsa65.publicLength)
        let raw = randomBytes(mldsa65.secretLength)
        for tagID: UInt8 in [0xC5, 0xC7] {
            let body = try protect(raw: raw, publicBody: pub, tagID: tagID, passphrase: passphrase)
            XCTAssertThrowsError(try unlockAsPrimary(body: body, publicBody: pub, secretLength: raw.count, passphrase: "wrong")) { error in
                guard case PGPServiceError.invalidPassphrase = error else { return XCTFail("\(error)") }
            }
        }
    }

    func testEd25519PrimaryGetsNoFallback() throws {
        let pub = publicBody(algorithm: 27, materialLength: 32)
        let raw = randomBytes(32)
        let body = try protect(raw: raw, publicBody: pub, tagID: 0xC7, passphrase: passphrase)
        XCTAssertThrowsError(try unlockAsPrimary(body: body, publicBody: pub, secretLength: raw.count, passphrase: passphrase))
    }
}
