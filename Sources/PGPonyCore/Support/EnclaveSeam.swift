// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NorseHorse

// EnclaveSeam.swift
// PGPonyCore
//
// CORE SEAM (8.5.0): Secure Enclave keys. In the app these types live in
// Services/SecureEnclaveKeys.swift, which is bound to the platform (CryptoKit's
// Secure Enclave keys) and to the app's Keychain, so it stays in the app. The
// engine files lifted in 8.5.0 (V6KeyGenerator, ClassicalSubkeyGen,
// CompositeSignService, CompositeKEMPacket, CompositeKEMService) call them, so
// this file gives those calls a home with the same names:
//
// - Copied verbatim from the app: the component kinds, the errors, the
//   provider protocol, the record and its encoding, the session, the stub
//   reader (SecretStub, the GNU S2K stub forms including PGPony's enclave
//   stub), and the parts of EnclaveKeyStore that only read packets.
// - Forwarded to the host: the provider (`EnclaveKeySession.provider`) and
//   the Keychain side of EnclaveKeyStore (`EnclaveKeyStore.host`). A host that
//   sets neither gets `.unavailable`: every key with an enclave component
//   reads as one whose secret is not on this device, and everything else
//   works as before.

import Foundation
import Security
import LocalAuthentication

// MARK: - Kinds

/// The post-quantum half the enclave holds for one key component.
enum EnclaveKeyKind: UInt8, CaseIterable, Equatable {
    case mlkem768 = 1
    case mlkem1024 = 2
    case mldsa65 = 3
    case mldsa87 = 4

    init(level: MLKEMService.Level) {
        switch level {
        case .mlkem768: self = .mlkem768
        case .mlkem1024: self = .mlkem1024
        }
    }

    init(suite: CompositeSignSuite) {
        switch suite {
        case .mldsa65Ed25519: self = .mldsa65
        case .mldsa87Ed448: self = .mldsa87
        }
    }

    var isKEM: Bool { self == .mlkem768 || self == .mlkem1024 }

    /// The length of the public key the enclave hands back, which is the
    /// post-quantum half of the OpenPGP public key material.
    var publicKeyLength: Int {
        switch self {
        case .mlkem768: return MLKEMService.Level.mlkem768.publicKeyBytes
        case .mlkem1024: return MLKEMService.Level.mlkem1024.publicKeyBytes
        case .mldsa65: return CompositeSignSuite.mldsa65Ed25519.mldsaPublicLength
        case .mldsa87: return CompositeSignSuite.mldsa87Ed448.mldsaPublicLength
        }
    }

    /// The length of the classical secret stored next to the blob.
    var classicalSecretLength: Int {
        switch self {
        case .mlkem768: return 32   // X25519
        case .mlkem1024: return 56  // X448
        case .mldsa65: return 32    // Ed25519 seed
        case .mldsa87: return 57    // Ed448 seed
        }
    }
}

// MARK: - Errors

enum EnclaveKeyError: LocalizedError, Equatable {
    case unavailable
    case passcodeNotSet
    case cancelled
    case recordMissing
    case recordDamaged
    case wrongKind
    case operationFailed(String)

    var errorDescription: String? {
        switch self {
        case .unavailable:
            return String(localized: "Secure Enclave keys need iOS 26 or later and a device with a Secure Enclave.")
        case .passcodeNotSet:
            return String(localized: "Secure Enclave keys need a device passcode. Set one in the Settings app, then try again.")
        case .cancelled:
            return String(localized: "Authentication was cancelled.")
        case .recordMissing:
            return String(localized: "This key's Secure Enclave secret is not on this device.")
        case .recordDamaged:
            return String(localized: "This key's Secure Enclave record could not be read.")
        case .wrongKind:
            return String(localized: "This key's Secure Enclave record does not match the key.")
        case let .operationFailed(operation):
            return String(localized: "The Secure Enclave could not finish this step (\(operation)).")
        }
    }

    /// The error to show for whatever CryptoKit, LocalAuthentication or the
    /// Keychain threw during `operation`.
    static func from(_ error: Error, operation: String) -> EnclaveKeyError {
        if let own = error as? EnclaveKeyError { return own }
        let ns = error as NSError
        if ns.domain == LAError.errorDomain {
            switch ns.code {
            case LAError.Code.userCancel.rawValue, LAError.Code.appCancel.rawValue,
                 LAError.Code.systemCancel.rawValue:
                return .cancelled
            case LAError.Code.passcodeNotSet.rawValue:
                return .passcodeNotSet
            default:
                break
            }
        }
        if ns.domain == NSOSStatusErrorDomain {
            if ns.code == Int(errSecUserCanceled) { return .cancelled }
        }
        return .operationFailed(operation)
    }
}

// MARK: - Provider

/// What the enclave does for a key. `blob` is the enclave's opaque handle
/// (`dataRepresentation`); `context` is the one LAContext of the operation
/// in hand, so several enclave calls in it ask the user once.
protocol EnclaveKeyProvider {
    /// True when keys can be generated and used on this device and OS.
    var isAvailable: Bool { get }

    /// A new key of `kind`. `publicKey` is the raw FIPS 203 or FIPS 204
    /// public key, as the OpenPGP public key material carries it.
    func generate(kind: EnclaveKeyKind, context: LAContext?) throws -> (blob: Data, publicKey: Data)

    /// The 32-octet ML-KEM shared secret for `ciphertext`.
    func decapsulate(kind: EnclaveKeyKind, blob: Data, ciphertext: Data, context: LAContext?) throws -> Data

    /// A pure ML-DSA signature over `message` with an empty context.
    func sign(kind: EnclaveKeyKind, blob: Data, message: Data, context: LAContext?) throws -> Data
}

/// CORE SEAM: the provider of a host with no Secure Enclave keys.
struct UnavailableEnclaveKeyProvider: EnclaveKeyProvider {
    var isAvailable: Bool { false }
    func generate(kind: EnclaveKeyKind, context: LAContext?) throws -> (blob: Data, publicKey: Data) {
        throw EnclaveKeyError.unavailable
    }
    func decapsulate(kind: EnclaveKeyKind, blob: Data, ciphertext: Data, context: LAContext?) throws -> Data {
        throw EnclaveKeyError.unavailable
    }
    func sign(kind: EnclaveKeyKind, blob: Data, message: Data, context: LAContext?) throws -> Data {
        throw EnclaveKeyError.unavailable
    }
}

// MARK: - Record

/// What the device keeps for one enclave-held component.
///
/// Encoding: version (1) | kind (1) | classical length (2, big-endian) |
/// classical secret | blob length (4, big-endian) | blob. Nothing follows.
struct EnclaveKeyRecord: Equatable {
    static let formatVersion: UInt8 = 1

    let kind: EnclaveKeyKind
    /// The classical half's secret: X25519 or X448 secret, Ed25519 or Ed448 seed.
    let classicalSecret: [UInt8]
    /// The enclave's opaque handle for the post-quantum half.
    let blob: Data

    init(kind: EnclaveKeyKind, classicalSecret: [UInt8], blob: Data) {
        self.kind = kind
        self.classicalSecret = classicalSecret
        self.blob = blob
    }

    func encoded() -> Data {
        var out: [UInt8] = [Self.formatVersion, kind.rawValue]
        out += [UInt8(classicalSecret.count >> 8 & 0xFF), UInt8(classicalSecret.count & 0xFF)]
        out += classicalSecret
        let n = blob.count
        out += [UInt8(n >> 24 & 0xFF), UInt8(n >> 16 & 0xFF), UInt8(n >> 8 & 0xFF), UInt8(n & 0xFF)]
        out += Array(blob)
        return Data(out)
    }

    init?(encoded data: Data) {
        let b = Array(data)
        guard b.count >= 8, b[0] == Self.formatVersion, let kind = EnclaveKeyKind(rawValue: b[1]) else { return nil }
        let classicalLength = Int(b[2]) << 8 | Int(b[3])
        guard classicalLength == kind.classicalSecretLength, b.count >= 4 + classicalLength + 4 else { return nil }
        let classical = Array(b[4..<(4 + classicalLength)])
        let o = 4 + classicalLength
        let blobLength = Int(b[o]) << 24 | Int(b[o + 1]) << 16 | Int(b[o + 2]) << 8 | Int(b[o + 3])
        guard blobLength > 0, b.count == o + 4 + blobLength else { return nil }
        self.init(kind: kind, classicalSecret: classical, blob: Data(b[(o + 4)...]))
    }
}


// MARK: - Store

/// The Keychain records of enclave-held components. CORE SEAM: the reads and
/// writes go to the host; the packet readers are the app's, verbatim.
enum EnclaveKeyStore {

    /// The host's Keychain side. Nil in the standalone core.
    struct Host {
        var recordAccessControl: () throws -> SecAccessControl
        var save: (_ record: EnclaveKeyRecord, _ fingerprint: String, _ accessControl: SecAccessControl?) throws -> Void
        var load: (_ fingerprint: String, _ context: LAContext?) throws -> EnclaveKeyRecord
        var exists: (_ fingerprint: String) -> Bool
        var delete: (_ fingerprint: String) -> Void
    }

    nonisolated(unsafe) static var host: Host?

    static func recordAccessControl() throws -> SecAccessControl {
        guard let host else { throw EnclaveKeyError.unavailable }
        return try host.recordAccessControl()
    }

    static func save(_ record: EnclaveKeyRecord, fingerprint: String, accessControl: SecAccessControl?) throws {
        guard let host else { throw EnclaveKeyError.unavailable }
        try host.save(record, fingerprint, accessControl)
    }

    static func load(fingerprint: String, context: LAContext?) throws -> EnclaveKeyRecord {
        guard let host else { throw EnclaveKeyError.unavailable }
        return try host.load(fingerprint, context)
    }

    static func exists(fingerprint: String) -> Bool {
        host?.exists(fingerprint) ?? false
    }

    static func delete(fingerprint: String) {
        host?.delete(fingerprint)
    }

    /// The fingerprints (uppercase hex) of the components of `secretRing` that
    /// are Secure Enclave stubs, in ring order. Empty for any other key.
    static func enclaveComponentFingerprints(inSecretRing secretRing: Data) -> [String] {
        guard let packets = try? OpenPGPPacketParser.parsePackets(data: Array(secretRing)) else { return [] }
        var out: [String] = []
        for packet in packets where packet.tag == 5 || packet.tag == 7 {
            guard SecretStub.isEnclaveStub(secretBody: packet.body),
                  let publicBody = SecretStub.v6PublicBody(ofKeyBody: packet.body) else { continue }
            out.append(OpenPGPPacketParser.computeV6Fingerprint(packetBody: publicBody)
                .map { String(format: "%02X", $0) }.joined())
        }
        return out
    }

    /// True when `secretRing` belongs to a Secure Enclave key.
    static func isEnclaveKey(secretRing: Data) -> Bool {
        !enclaveComponentFingerprints(inSecretRing: secretRing).isEmpty
    }

    /// 8.5.0 build 10 (plan 2e): true when some secret component of
    /// `secretRing` is an ordinary secret here, in software, not a stub of
    /// any kind.
    static func hasSoftwareSecret(secretRing: Data) -> Bool {
        guard let packets = try? OpenPGPPacketParser.parsePackets(data: Array(secretRing)) else { return false }
        return packets.contains { ($0.tag == 5 || $0.tag == 7) && SecretStub.read(secretBody: $0.body) == nil }
    }

    /// 8.5.0 build 10 (plan 2e, Q1): true when the enclave holds every secret
    /// this device has for the key, so nothing of it can be exported, backed
    /// up or paired. A key with software secrets beside its enclave parts
    /// (mixed) is not: those go out as usual, the enclave parts as stubs.
    static func isFullyEnclave(secretRing: Data) -> Bool {
        isEnclaveKey(secretRing: secretRing) && !hasSoftwareSecret(secretRing: secretRing)
    }

    /// Remove the records of every enclave-held component of `secretRing`.
    /// Called when the key is deleted for good; the key cannot be used or
    /// recovered afterwards.
    static func deleteRecords(forSecretRing secretRing: Data) {
        for fingerprint in enclaveComponentFingerprints(inSecretRing: secretRing) {
            delete(fingerprint: fingerprint)
        }
    }
}

// MARK: - Session

/// One use of an enclave-held component. The key parsers hand one out when
/// they meet a stub; nothing is read and the user is not asked until the
/// session is first used to sign or decapsulate. The record is then read once
/// and kept, and every enclave call goes through the session's one LAContext,
/// so an operation that signs several times asks once.
final class EnclaveKeySession {

    /// The provider sessions use unless given another. The unit tests put a
    /// mock here; the app never changes it.
    // CORE SEAM: the app uses SecureEnclaveKeyProvider (CryptoKit's Secure
    // Enclave ML-KEM and ML-DSA keys). The standalone core has none.
    nonisolated(unsafe) static var provider: EnclaveKeyProvider = UnavailableEnclaveKeyProvider()

    let fingerprint: String
    let kind: EnclaveKeyKind
    private let provider: EnclaveKeyProvider
    private let context: LAContext
    private var record: EnclaveKeyRecord?

    /// A context for one operation, with the line the system prompt shows.
    static func newContext() -> LAContext {
        let context = LAContext()
        context.localizedReason = String(localized: "Use your Secure Enclave key")
        return context
    }

    /// `record` is given at key generation, before anything is in the
    /// Keychain. `context` is shared when several sessions belong to one
    /// operation.
    init(fingerprint: String, kind: EnclaveKeyKind, record: EnclaveKeyRecord? = nil,
         context: LAContext? = nil, provider: EnclaveKeyProvider? = nil) {
        self.fingerprint = fingerprint
        self.kind = kind
        self.record = record
        self.context = context ?? EnclaveKeySession.newContext()
        self.provider = provider ?? EnclaveKeySession.provider
    }

    private func loadedRecord() throws -> EnclaveKeyRecord {
        if let record { return record }
        let loaded = try EnclaveKeyStore.load(fingerprint: fingerprint, context: context)
        guard loaded.kind == kind else { throw EnclaveKeyError.wrongKind }
        record = loaded
        return loaded
    }

    /// The classical half's secret (X25519 or X448 secret, Ed25519 or Ed448 seed).
    func classicalSecret() throws -> [UInt8] {
        try loadedRecord().classicalSecret
    }

    /// The 32-octet ML-KEM shared secret for `ciphertext`, from the enclave.
    func decapsulate(ciphertext: Data) throws -> Data {
        let record = try loadedRecord()
        return try provider.decapsulate(kind: kind, blob: record.blob, ciphertext: ciphertext, context: context)
    }

    /// A pure ML-DSA signature over `message`, from the enclave.
    func sign(message: Data) throws -> Data {
        let record = try loadedRecord()
        return try provider.sign(kind: kind, blob: record.blob, message: message, context: context)
    }
}

// MARK: - Stubs

/// 8.5.0 build 1 (plan 1.3): a secret key packet that holds no secret, and
/// where the secret is instead. The one reader for "is the secret really in
/// this packet": GnuPG's two stubs (v4 packets, S2K 101 with the marker "GNU")
/// and PGPony's own for a Secure Enclave key (v6 packets, S2K 101 with the
/// marker "PNY").
///
/// The Secure Enclave stub is the key's full public part followed by a v6
/// protected-key header and nothing else:
///
///   254   S2K usage
///   8     length of the fields that follow (v6)
///   0     symmetric algorithm: none
///   6     length of the S2K specifier (v6)
///   101   S2K type, private use
///   0     hash algorithm: none
///   "PNY" marker
///   1     mode 1: the secret is held by this device's Secure Enclave
///
/// No secret octets of either half of the composite key are in it. The
/// secrets are in EnclaveKeyStore, keyed by the component's fingerprint. The
/// marker is "PNY", not "GNU": GnuPG owns the mode numbers under its own
/// marker, and a PGPony number there could one day mean something else.
enum SecretStub: Equatable {
    case offline
    case divertToCard
    case secureEnclave

    /// What follows the public part in a Secure Enclave stub.
    static let enclaveTrailer: [UInt8] = [0xFE, 0x08, 0x00, 0x06, 0x65, 0x00, 0x50, 0x4E, 0x59, 0x01]

    /// The public part of a v6 key packet body, public or secret: version,
    /// creation time, algorithm, the 4-octet material length and the
    /// material. Nil when `body` is not a v6 key packet.
    static func v6PublicBody(ofKeyBody body: [UInt8]) -> [UInt8]? {
        guard body.count > 10, body[0] == 6 else { return nil }
        let length = Int(body[6]) << 24 | Int(body[7]) << 16 | Int(body[8]) << 8 | Int(body[9])
        guard length > 0, length <= body.count - 10 else { return nil }
        return Array(body.prefix(10 + length))
    }

    /// The secret packet body that stands for an enclave-held component with
    /// the v6 public key packet body `publicBody`. Nil when that is not a
    /// whole v6 public key body.
    static func enclaveStubBody(publicBody: [UInt8]) -> [UInt8]? {
        guard let prefix = v6PublicBody(ofKeyBody: publicBody), prefix.count == publicBody.count else { return nil }
        return publicBody + enclaveTrailer
    }

    /// True when `body` is exactly a Secure Enclave stub.
    static func isEnclaveStub(secretBody body: [UInt8]) -> Bool {
        guard let prefix = v6PublicBody(ofKeyBody: body) else { return false }
        return Array(body[prefix.count...]) == enclaveTrailer
    }

    /// The stub `body` is, or nil when the packet carries secret material
    /// (plain or protected) or is not a secret key packet this reads.
    static func read(secretBody body: [UInt8]) -> SecretStub? {
        if isEnclaveStub(secretBody: body) { return .secureEnclave }
        switch OpenPGPPacketParser.gnuStub(secretBody: body) {
        case .offline: return .offline
        case .divertToCard: return .divertToCard
        case nil: return nil
        }
    }
}
