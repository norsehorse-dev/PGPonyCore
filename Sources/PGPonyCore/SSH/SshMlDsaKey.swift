// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NorseHorse

// SshMlDsaKey.swift
// PGPony
//
// 8.5.0 build 13 (Android 4.8.0): SSH-only keys of OpenSSH's experimental
// composite type ssh-mldsa44-ed25519, which OpenSSH 10.6 turns on by default.
//
// The OpenPGP post-quantum spec has no ML-DSA-44 composite, so this key
// cannot live in the OpenPGP keyring. It is a plain SSH key held on the
// phone, in the wire format OpenSSH 10.6 uses (ssh-mldsa-eddsa.c), which
// follows draft-ietf-sshm-composite-sigs-00:
//
//   public key blob   string(type) + string(ML-DSA-44 pk[1312] || Ed25519 pk[32])
//   private key       ML-DSA-44 seed[32] (FIPS 204 KeyGen_internal xi) ||
//                     Ed25519 seed[32] (RFC 8032); nothing expanded is stored
//
// A port of PGPonyAndroid's crypto/ssh (MlDsaEd25519Ssh, OpenSshKeyFile),
// checked against the same OpenSSH 10.6 test files. iOS has no SSH agent, so
// nothing here signs: PGPony makes or imports the key, shows its
// authorized_keys line and writes the key file for an SSH client to use.
// That needs three things CryptoKit does not have: ML-DSA-44 key generation
// (CryptoKit stops at ML-DSA-65), bcrypt_pbkdf (the KDF of OpenSSH key
// files) and Blowfish under it. All three are here, in plain Swift.
//
// Names. OpenSSH 10.4 and 10.5 called the type ssh-mldsa44-ed25519@openssh.com;
// 10.6 took the IANA name and dropped the old one. PGPony writes only the new
// name and reads both, so a key made on 10.4 imports and comes out renamed.

import Foundation
import CryptoKit
import CommonCrypto

// MARK: - ML-DSA-44 key generation (FIPS 204)

/// ML-DSA-44 public key from its 32 octet seed (FIPS 204, Algorithm 6,
/// ML-DSA.KeyGen_internal). Key generation only: PGPony does not sign with
/// this key, an SSH client does.
enum MLDSA44 {
    static let seedLength = 32
    static let publicKeyLength = 1312

    private static let q: Int64 = 8_380_417
    private static let k = 4
    private static let l = 4

    /// zeta^BitRev8(i) mod q, zeta = 1753 (FIPS 204, Appendix B).
    private static let zetas: [Int64] = (0..<256).map { index -> Int64 in
        var reversed = 0
        for bit in 0..<8 where index & (1 << bit) != 0 { reversed |= 1 << (7 - bit) }
        var result: Int64 = 1
        var base: Int64 = 1753
        var exponent = reversed
        while exponent > 0 {
            if exponent & 1 == 1 { result = result * base % q }
            base = base * base % q
            exponent >>= 1
        }
        return result
    }

    @inline(__always) private static func mod(_ x: Int64) -> Int64 {
        let r = x % q
        return r < 0 ? r + q : r
    }

    private static func ntt(_ input: [Int64]) -> [Int64] {
        var w = input
        var m = 0
        var length = 128
        while length >= 1 {
            var start = 0
            while start < 256 {
                m += 1
                let z = zetas[m]
                for j in start..<(start + length) {
                    let t = z * w[j + length] % q
                    w[j + length] = mod(w[j] - t)
                    w[j] = mod(w[j] + t)
                }
                start += 2 * length
            }
            length /= 2
        }
        return w
    }

    private static func inverseNTT(_ input: [Int64]) -> [Int64] {
        var w = input
        var m = 256
        var length = 1
        while length < 256 {
            var start = 0
            while start < 256 {
                m -= 1
                let z = -zetas[m]
                for j in start..<(start + length) {
                    let t = w[j]
                    w[j] = mod(t + w[j + length])
                    w[j + length] = mod(z * mod(t - w[j + length]))
                }
                start += 2 * length
            }
            length *= 2
        }
        // 256^-1 mod q.
        return w.map { $0 * 8_347_681 % q }
    }

    /// RejNTTPoly: a polynomial in the NTT domain from SHAKE128(seed).
    private static func rejNTTPoly(_ seed: [UInt8]) -> [Int64] {
        var out: [Int64] = []
        out.reserveCapacity(256)
        var length = 1_344
        while true {
            let stream = Keccak.shake128(seed, outLen: length)
            out.removeAll(keepingCapacity: true)
            var i = 0
            while out.count < 256, i + 2 < stream.count {
                let low = Int64(stream[i])
                let middle = Int64(stream[i + 1]) << 8
                let high = Int64(stream[i + 2] & 0x7F) << 16
                let z: Int64 = low | middle | high
                i += 3
                if z < q { out.append(z) }
            }
            if out.count == 256 { return out }
            length *= 2   // the same stream, longer: an XOF's output is a prefix of a longer one
        }
    }

    /// RejBoundedPoly for eta = 2: coefficients in [-2, 2] from SHAKE256(seed).
    private static func rejBoundedPoly(_ seed: [UInt8]) -> [Int64] {
        var out: [Int64] = []
        out.reserveCapacity(256)
        var length = 544
        while true {
            let stream = Keccak.shake256(seed, outLen: length)
            out.removeAll(keepingCapacity: true)
            for byte in stream {
                for half in [byte & 0x0F, byte >> 4] where half < 15 && out.count < 256 {
                    out.append(mod(2 - Int64(half % 5)))
                }
                if out.count == 256 { break }
            }
            if out.count == 256 { return out }
            length *= 2
        }
    }

    /// The 1312 octet public key for `seed`, or nil when the seed is not 32 octets.
    static func publicKey(seed: [UInt8]) -> [UInt8]? {
        guard seed.count == seedLength else { return nil }
        let sizes: [UInt8] = [UInt8(k), UInt8(l)]
        let expanded = Keccak.shake256(seed + sizes, outLen: 128)
        let rho = Array(expanded[0..<32])
        let rhoPrime = Array(expanded[32..<96])

        var s1Hat: [[Int64]] = []
        for r in 0..<l {
            let index: [UInt8] = [UInt8(truncatingIfNeeded: r), UInt8(truncatingIfNeeded: r >> 8)]
            let seedS1: [UInt8] = rhoPrime + index
            s1Hat.append(ntt(rejBoundedPoly(seedS1)))
        }
        var publicKey = rho
        publicKey.reserveCapacity(publicKeyLength)
        for r in 0..<k {
            var accumulator = [Int64](repeating: 0, count: 256)
            for s in 0..<l {
                let position: [UInt8] = [UInt8(truncatingIfNeeded: s), UInt8(truncatingIfNeeded: r)]
                let seedA: [UInt8] = rho + position
                let a = rejNTTPoly(seedA)
                for i in 0..<256 {
                    let product: Int64 = a[i] * s1Hat[s][i]
                    accumulator[i] = (accumulator[i] + product) % q
                }
            }
            let row = r + l
            let rowIndex: [UInt8] = [UInt8(truncatingIfNeeded: row), UInt8(truncatingIfNeeded: row >> 8)]
            let seedS2: [UInt8] = rhoPrime + rowIndex
            let s2 = rejBoundedPoly(seedS2)
            let t = inverseNTT(accumulator)
            // Power2Round with d = 13, keeping t1, packed ten bits a coefficient.
            var bits: UInt64 = 0
            var count: UInt64 = 0
            for i in 0..<256 {
                let coefficient = mod(t[i] + s2[i])
                var r0 = coefficient % 8_192
                if r0 > 4_096 { r0 -= 8_192 }
                let t1 = UInt64((coefficient - r0) >> 13)
                bits |= t1 << count
                count += 10
                while count >= 8 {
                    publicKey.append(UInt8(bits & 0xFF))
                    bits >>= 8
                    count -= 8
                }
            }
        }
        return publicKey.count == publicKeyLength ? publicKey : nil
    }
}

// MARK: - bcrypt_pbkdf (OpenBSD), the KDF of OpenSSH key files

enum BcryptPBKDF {

    /// The hexadecimal digits of pi after the point: Blowfish's P array (18
    /// words) and its four S boxes (256 words each), as every Blowfish has them.
    private static let piDigits = """
        243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89452821e638d01377be5466cf34e90c6c\
        c0ac29b7c97c50dd3f84d5b5b54709179216d5d98979fb1bd1310ba698dfb5ac2ffd72dbd01adfb7b8e1afed6a267e96\
        ba7c9045f12c7f9924a19947b3916cf70801f2e2858efc16636920d871574e69a458fea3f4933d7e0d95748f728eb658\
        718bcd5882154aee7b54a41dc25a59b59c30d5392af26013c5d1b023286085f0ca417918b8db38ef8e79dcb0603a180e\
        6c9e0e8bb01e8a3ed71577c1bd314b2778af2fda55605c60e65525f3aa55ab945748986263e8144055ca396a2aab10b6\
        b4cc5c341141e8cea15486af7c72e993b3ee1411636fbc2a2ba9c55d741831f6ce5c3e169b87931eafd6ba336c24cf5c\
        7a325381289586773b8f48986b4bb9afc4bfe81b6628219361d809ccfb21a991487cac605dec8032ef845d5de98575b1\
        dc262302eb651b8823893e81d396acc50f6d6ff383f442392e0b4482a484200469c8f04a9e1f9b5e21c66842f6e96c9a\
        670c9c61abd388f06a51a0d2d8542f68960fa728ab5133a36eef0b6c137a3be4ba3bf0507efb2a98a1f1651d39af0176\
        66ca593e82430e888cee8619456f9fb47d84a5c33b8b5ebee06f75d885c12073401a449f56c16aa64ed3aa62363f7706\
        1bfedf72429b023d37d0d724d00a1248db0fead349f1c09b075372c980991b7b25d479d8f6e8def7e3fe501ab6794c3b\
        976ce0bd04c006bac1a94fb6409f60c45e5c9ec2196a246368fb6faf3e6c53b51339b2eb3b52ec6f6dfc511f9b30952c\
        cc814544af5ebd09bee3d004de334afd660f2807192e4bb3c0cba85745c8740fd20b5f39b9d3fbdb5579c0bd1a60320a\
        d6a100c6402c7279679f25fefb1fa3cc8ea5e9f8db3222f83c7516dffd616b152f501ec8ad0552ab323db5fafd238760\
        53317b483e00df829e5c57bbca6f8ca01a87562edf1769dbd542a8f6287effc3ac6732c68c4f5573695b27b0bbca58c8\
        e1ffa35db8f011a010fa3d98fd2183b84afcb56c2dd1d35b9a53e479b6f84565d28e49bc4bfb9790e1ddf2daa4cb7e33\
        62fb1341cee4c6e8ef20cada36774c01d07e9efe2bf11fb495dbda4dae909198eaad8e716b93d5a0d08ed1d0afc725e0\
        8e3c5b2f8e7594b78ff6e2fbf2122b648888b812900df01c4fad5ea0688fc31cd1cff191b3a8c1ad2f2f2218be0e1777\
        ea752dfe8b021fa1e5a0cc0fb56f74e818acf3d6ce89e299b4a84fe0fd13e0b77cc43b81d2ada8d9165fa26680957705\
        93cc7314211a1477e6ad206577b5fa86c75442f5fb9d35cfebcdaf0c7b3e89a0d6411bd3ae1e7e4900250e2d2071b35e\
        226800bb57b8e0af2464369bf009b91e5563911d59dfa6aa78c14389d95a537f207d5ba202e5b9c5832603766295cfa9\
        11c819684e734a41b3472dca7b14a94a1b5100529a532915d60f573fbc9bc6e42b60a47681e6740008ba6fb5571be91f\
        f296ec6b2a0dd915b6636521e7b9f9b6ff34052ec585566453b02d5da99f8fa108ba47996e85076a4b7a70e9b5b32944\
        db75092ec4192623ad6ea6b049a7df7d9cee60b88fedb266ecaa8c71699a17ff5664526cc2b19ee1193602a575094c29\
        a0591340e4183a3e3f54989a5b429d656b8fe4d699f73fd6a1d29c07efe830f54d2d38e6f0255dc14cdd20868470eb26\
        6382e9c6021ecc5e09686b3f3ebaefc93c9718146b6a70a1687f358452a0e286b79c5305aa5007373e07841c7fdeae5c\
        8e7d44ec5716f2b8b03ada37f0500c0df01c1f040200b3ffae0cf51a3cb574b225837a58dc0921bdd19113f97ca92ff6\
        9432477322f547013ae5e58137c2dadcc8b576349af3dda7a94461460fd0030eecc8c73ea4751e41e238cd993bea0e2f\
        3280bba1183eb3314e548b384f6db9086f420d03f60a04bf2cb8129024977c795679b072bcaf89afde9a771fd9930810\
        b38bae12dccf3f2e5512721f2e6b7124501adde69f84cd877a5847187408da17bc9f9abce94b7d8cec7aec3adb851dfa\
        63094366c464c3d2ef1c18473215d908dd433b3724c2ba1612a14d432a65c45150940002133ae4dd71dff89e10314e55\
        81ac77d65f11199b043556f1d7a3c76b3c11183b5924a509f28fe6ed97f1fbfa9ebabf2c1e153c6e86e34570eae96fb1\
        860e5e0a5a3e2ab3771fe71c4e3d06fa2965dcb999e71d0f803e89d65266c8252e4cc9789c10b36ac6150eba94e2ea78\
        a5fc3c531e0a2df4f2f74ea7361d2b3d1939260f19c279605223a708f71312b6ebadfe6eeac31f66e3bc4595a67bc883\
        b17f37d1018cff28c332ddefbe6c5aa56558218568ab9802eecea50fdb2f953b2aef7dad5b6e2f841521b62829076170\
        ecdd4775619f151013cca830eb61bd960334fe1eaa0363cfb5735c904c70a239d59e9e0bcbaade14eecc86bc60622ca7\
        9cab5cabb2f3846e648b1eaf19bdf0caa02369b9655abb5040685a323c2ab4b3319ee9d5c021b8f79b540b19875fa099\
        95f7997e623d7da8f837889a97e32d7711ed935f166812810e358829c7e61fd696dedfa17858ba9957f584a51b227263\
        9b83c3ff1ac24696cdb30aeb532e30548fd948e46dbc312858ebf2ef34c6ffeafe28ed61ee7c3c735d4a14d9e864b7e3\
        42105d14203e13e045eee2b6a3aaabeadb6c4f15facb4fd0c742f442ef6abbb5654f3b1d41cd2105d81e799e86854dc7\
        e44b476a3d816250cf62a1f25b8d2646fc8883a0c1c7b6a37f1524c369cb749247848a0b5692b285095bbf00ad19489d\
        1462b17423820e0058428d2a0c55f5ea1dadf43e233f70613372f0928d937e41d65fecf16c223bdb7cde3759cbee7460\
        4085f2a7ce77326ea607808419f8509ee8efd85561d99735a969a7aac50c06c25a04abfc800bcadc9e447a2ec3453484\
        fdd567050e1e9ec9db73dbd3105588cd675fda79e3674340c5c43465713e38d83d28f89ef16dff20153e21e78fb03d4a\
        e6e39f2bdb83adf7e93d5a68948140f7f64c261c94692934411520f77602d4f7bcf46b2ed4a20068d40824713320f46a\
        43b7d4b7500061af1e39f62e9724454614214f74bf8b88404d95fc1d96b591af70f4ddd366a02f45bfbc09ec03bd9785\
        7fac6dd031cb850496eb27b355fd3941da2547e6abca0a9a28507825530429f40a2c86dae9b66dfb68dc1462d7486900\
        680ec0a427a18dee4f3ffea2e887ad8cb58ce0067af4d6b6aace1e7cd3375fecce78a399406b2a4220fe9e35d9f385b9\
        ee39d7ab3b124e8b1dc9faf74b6d185626a36631eae397b23a6efa74dd5b43326841e7f7ca7820fbfb0af54ed8feb397\
        454056acba48952755533a3a20838d87fe6ba9b7d096954b55a867bca1159a58cca9296399e1db33a62a4a563f3125f9\
        5ef47e1c9029317cfdf8e80204272f7080bb155c05282ce395c11548e4c66d2248c1133fc70f86dc07f9c9ee41041f0f\
        404779a45d886e17325f51ebd59bc0d1f2bcc18f41113564257b7834602a9c60dff8e8a31f636c1b0e12b4c202e1329e\
        af664fd1cad181156b2395e0333e92e13b240b62eebeb92285b2a20ee6ba0d99de720c8c2da2f728d012784595b794fd\
        647d0862e7ccf5f05449a36f877d48fac39dfd27f33e8d1e0a476341992eff743a6f6eabf4f8fd37a812dc60a1ebddf8\
        991be14cdb6e6b0dc67b55106d672c372765d43bdcd0e804f1290dc7cc00ffa3b5390f92690fed0b667b9ffbcedb7d9c\
        a091cf0bd9155ea3bb132f88515bad247b9479bf763bd6eb37392eb3cc1159798026e297f42e312d6842ada7c66a2b3b\
        12754ccc782ef11c6a124237b79251e706a1bbe64bfb63501a6b101811caedfa3d25bdd8e2e1c3c9444216590a121386\
        d90cec6ed5abea2a64af674eda86a85fbebfe98864e4c3fe9dbc8057f0f7c08660787bf86003604dd1fd8346f6381fb0\
        7745ae04d736fccc83426b33f01eab71b08041873c005e5f77a057bebde8ae2455464299bf582e614e58f48ff2ddfda2\
        f474ef388789bdc25366f9c3c8b38e74b475f25546fcd9b97aeb26618b1ddf84846a0e79915f95e2466e598e20b45770\
        8cd55591c902de4cb90bace1bb8205d011a862487574a99eb77f19b6e0a9dc09662d09a1c4324633e85a1f0209f0be8c\
        4a99a0251d6efe101ab93d1d0ba5a4dfa186f20f2868f169dcb7da83573906fea1e2ce9b4fcd7f5250115e01a70683fa\
        a002b5c40de6d0279af88c27773f8641c3604c0661a806b5f0177a28c0f586e0006058aa30dc7d6211e69ed72338ea63\
        53c2dd94c2c21634bbcbee5690bcb6deebfc7da1ce591d766f05e4094b7c018839720a3d7c927c2486e3725f724d9db9\
        1ac15bb4d39eb8fced54557808fca5b5d83d7cd34dad0fc41e50ef5eb161e6f8a28514d96c51133c6fd5c7e756e14ec4\
        362abfceddc6c837d79a323492638212670efa8e406000e03a39ce37d3faf5cfabc277375ac52d1b5cb0679e4fa33742\
        d382274099bc9bbed5118e9dbf0f7315d62d1c7ec700c47bb78c1b6b21a19045b26eb1be6a366eb45748ab2fbc946e79\
        c6a376d26549c2c8530ff8ee468dde7dd5730a1d4cd04dc62939bbdba9ba4650ac9526e8be5ee304a1fad5f06a2d519a\
        63ef8ce29a86ee22c089c2b843242ef6a51e03aa9cf2d0a483c061ba9be96a4d8fe51550ba645bd62826a2f9a73a3ae1\
        4ba99586ef5562e9c72fefd3f752f7da3f046f6977fa0a5980e4a91587b086019b09e6ad3b3ee593e990fd5a9e34d797\
        2cf0b7d9022b8b5196d5ac3a017da67dd1cf3ed67c7d2d281f9f25cfadf2b89b5ad6b4725a88f54ce029ac71e019a5e6\
        47b0acfded93fa9be8d3c48d283b57ccf8d5662979132e28785f0191ed756055f7960e44e3d35e8c15056dd488f46dba\
        03a161250564f0bdc3eb9e153c9057a297271aeca93a072a1b3f6d9b1e6321f5f59c66fb26dcf3197533d928b155fdf5\
        035634828aba3cbb28517711c20ad9f8abcc5167ccad925f4de817513830dc8e379d58629320f991ea7a90c2fb3e7bce\
        5121ce64774fbe32a8b6e37ec3293d4648de53696413e680a2ae0810dd6db22469852dfd09072166b39a460a6445c0dd\
        586cdecf1c20c8ae5bbef7dd1b588d40ccd2017f6bb4e3bbdda26a7e3a59ff453e350a44bcb4cdd572eacea8fa6484bb\
        8d6612aebf3c6f47d29be463542f5d9eaec2771bf64e6370740e0d8de75b1357f8721671af537d5d4040cb084eb4e2cc\
        34d2466a0115af84e1b0042895983a1d06b89fb4ce6ea0486f3f3b823520ab82011a1d4b277227f8611560b1e7933fdc\
        bb3a792b344525bda08839e151ce794b2f32c9b7a01fbac9e01cc87ebcc7d1f6cf0111c3a1e8aac71a908749d44fbd9a\
        d0dadecbd50ada380339c32ac69136678df9317ce0b12b4ff79e59b743f5bb3af2d519ff27d9459cbf97222c15e6fc2a\
        0f91fc719b941525fae59361ceb69cebc2a8645912baa8d1b6c1075ee3056a0c10d25065cb03a442e0ec6e0e1698db3b\
        4c98a0be3278e9649f1f9532e0d392dfd3a0342b8971f21e1b0a74414ba3348cc5be7120c37632d8df359f8d9b992f2e\
        e60b6f470fe3f11de54cda541edad891ce6279cfcd3e7e6f1618b166fd2c1d05848fd2c5f6fb2299f523f357a6327623\
        93a8353156cccd02acf081625a75ebb56e16369788d273ccde96629281b949d04c50901b71c65614e6c6c7bd327a140a\
        45e1d006c3f27b9ac9aa53fd62a80f00bb25bfe235bdd2f671126905b2040222b6cbcf7ccd769c2b53113ec01640e3d3\
        38abbd602547adf0ba38209cf746ce7677afa1c52075606085cbfe4e8ae88dd87aaaf9b04cf9aa7e1948c25c02fb8a8c\
        01c36ae4d6ebe1f990d4f869a65cdea03f09252dc208e69fb74e6132ce77e25b578fdfe33ac372e6
        """

    private static let initial: [UInt32] = {
        let digits = Array(piDigits.utf8)
        var words: [UInt32] = []
        words.reserveCapacity(1_042)
        var i = 0
        while i + 8 <= digits.count {
            var word: UInt32 = 0
            for j in 0..<8 {
                let c = digits[i + j]
                word = word << 4 | UInt32(c <= 0x39 ? c - 0x30 : c - 0x57)
            }
            words.append(word)
            i += 8
        }
        return words
    }()

    /// Blowfish with the two key schedules bcrypt uses.
    private struct Blowfish {
        var p: [UInt32]
        var s: [UInt32]   // four boxes of 256, one after the other

        init() {
            p = Array(BcryptPBKDF.initial[0..<18])
            s = Array(BcryptPBKDF.initial[18..<1_042])
        }

        /// Blowfish's F: ((S0[a] + S1[b]) ^ S2[c]) + S3[d] over the four octets of x.
        @inline(__always) private static func round(_ s: UnsafeMutablePointer<UInt32>, _ x: UInt32) -> UInt32 {
            let a: UInt32 = s[Int(x >> 24)]
            let b: UInt32 = s[256 + Int((x >> 16) & 0xFF)]
            let c: UInt32 = s[512 + Int((x >> 8) & 0xFF)]
            let d: UInt32 = s[768 + Int(x & 0xFF)]
            let sum: UInt32 = a &+ b
            let mixed: UInt32 = sum ^ c
            return mixed &+ d
        }

        @inline(__always) private static func encipher(_ p: UnsafeMutablePointer<UInt32>, _ s: UnsafeMutablePointer<UInt32>,
                                                       _ left: inout UInt32, _ right: inout UInt32) {
            var l = left ^ p[0]
            var r = right
            var i = 1
            while i < 17 {
                r ^= round(s, l) ^ p[i]
                l ^= round(s, r) ^ p[i + 1]
                i += 2
            }
            left = r ^ p[17]
            right = l
        }

        /// Four octets of `data` from `position`, big endian, wrapping around.
        @inline(__always) private static func word(_ data: UnsafeBufferPointer<UInt8>, _ position: inout Int) -> UInt32 {
            var value: UInt32 = 0
            for _ in 0..<4 {
                value = (value << 8) | UInt32(data[position])
                position += 1
                if position == data.count { position = 0 }
            }
            return value
        }

        /// Blowfish_expandstate when `data` is given, Blowfish_expand0state when it is nil.
        mutating func expand(data: [UInt8]?, key: [UInt8]) {
            // Taken out of self for the call: two properties of one value
            // cannot both be open for writing from inside a closure.
            var localP = p
            var localS = s
            p = []
            s = []
            defer {
                p = localP
                s = localS
            }
            localP.withUnsafeMutableBufferPointer { pBuffer in
                localS.withUnsafeMutableBufferPointer { sBuffer in
                    key.withUnsafeBufferPointer { keyBuffer in
                        guard let p = pBuffer.baseAddress, let s = sBuffer.baseAddress else { return }
                        var position = 0
                        for i in 0..<18 { p[i] ^= Blowfish.word(keyBuffer, &position) }
                        var left: UInt32 = 0
                        var right: UInt32 = 0
                        let run: (UnsafeBufferPointer<UInt8>?) -> Void = { dataBuffer in
                            var dataPosition = 0
                            var i = 0
                            while i < 18 {
                                if let dataBuffer {
                                    left ^= Blowfish.word(dataBuffer, &dataPosition)
                                    right ^= Blowfish.word(dataBuffer, &dataPosition)
                                }
                                Blowfish.encipher(p, s, &left, &right)
                                p[i] = left
                                p[i + 1] = right
                                i += 2
                            }
                            i = 0
                            while i < 1_024 {
                                if let dataBuffer {
                                    left ^= Blowfish.word(dataBuffer, &dataPosition)
                                    right ^= Blowfish.word(dataBuffer, &dataPosition)
                                }
                                Blowfish.encipher(p, s, &left, &right)
                                s[i] = left
                                s[i + 1] = right
                                i += 2
                            }
                        }
                        if let data {
                            data.withUnsafeBufferPointer { run($0) }
                        } else {
                            run(nil)
                        }
                    }
                }
            }
        }

        mutating func encrypt(_ words: inout [UInt32]) {
            var localP = p
            var localS = s
            p = []
            s = []
            defer {
                p = localP
                s = localS
            }
            localP.withUnsafeMutableBufferPointer { pBuffer in
                localS.withUnsafeMutableBufferPointer { sBuffer in
                    guard let p = pBuffer.baseAddress, let s = sBuffer.baseAddress else { return }
                    var i = 0
                    while i + 1 < words.count {
                        var left = words[i]
                        var right = words[i + 1]
                        Blowfish.encipher(p, s, &left, &right)
                        words[i] = left
                        words[i + 1] = right
                        i += 2
                    }
                }
            }
        }
    }

    private static func sha512(_ bytes: [UInt8]) -> [UInt8] {
        Array(SHA512.hash(data: Data(bytes)))
    }

    /// bcrypt_hash of bcrypt_pbkdf.c: 32 octets from two SHA-512 values.
    private static func hash(sha2pass: [UInt8], sha2salt: [UInt8]) -> [UInt8] {
        var state = Blowfish()
        state.expand(data: sha2salt, key: sha2pass)
        for _ in 0..<64 {
            state.expand(data: nil, key: sha2salt)
            state.expand(data: nil, key: sha2pass)
        }
        let text = Array("OxychromaticBlowfishSwatDynamite".utf8)
        var words = [UInt32](repeating: 0, count: 8)
        for i in 0..<8 {
            var word: UInt32 = 0
            for j in 0..<4 {
                word = (word << 8) | UInt32(text[4 * i + j])
            }
            words[i] = word
        }
        for _ in 0..<64 { state.encrypt(&words) }
        var out: [UInt8] = []
        out.reserveCapacity(32)
        for word in words {
            out.append(UInt8(truncatingIfNeeded: word))
            out.append(UInt8(truncatingIfNeeded: word >> 8))
            out.append(UInt8(truncatingIfNeeded: word >> 16))
            out.append(UInt8(truncatingIfNeeded: word >> 24))
        }
        return out
    }

    /// `keyLength` octets from `password` and `salt`, or nil for an empty
    /// password or salt, no rounds, or a length outside 1 to 1024 (the
    /// limits bcrypt_pbkdf.c sets). Slow on purpose: call it off the main thread.
    static func derive(password: [UInt8], salt: [UInt8], keyLength: Int, rounds: Int) -> [UInt8]? {
        guard rounds >= 1, !password.isEmpty, !salt.isEmpty, (1...1_024).contains(keyLength) else { return nil }
        let sha2pass = sha512(password)
        var key = [UInt8](repeating: 0, count: keyLength)
        let stride = (keyLength + 31) / 32
        var amount = (keyLength + stride - 1) / stride
        var remaining = keyLength
        var count: UInt32 = 1
        while remaining > 0 {
            let counter: [UInt8] = [UInt8(truncatingIfNeeded: count >> 24), UInt8(truncatingIfNeeded: count >> 16),
                                    UInt8(truncatingIfNeeded: count >> 8), UInt8(truncatingIfNeeded: count)]
            var sha2salt = sha512(salt + counter)
            var block = hash(sha2pass: sha2pass, sha2salt: sha2salt)
            var out = block
            if rounds > 1 {
                for _ in 1..<rounds {
                    sha2salt = sha512(block)
                    block = hash(sha2pass: sha2pass, sha2salt: sha2salt)
                    for i in 0..<32 { out[i] ^= block[i] }
                }
            }
            amount = Swift.min(amount, remaining)
            var taken = 0
            while taken < amount {
                let destination = taken * stride + Int(count - 1)
                if destination >= keyLength { break }
                key[destination] = out[taken]
                taken += 1
            }
            remaining -= taken
            count += 1
        }
        return key
    }
}

// MARK: - SSH wire encoding (RFC 4251)

struct SshWriter {
    private(set) var bytes: [UInt8] = []

    mutating func uint32(_ value: UInt32) {
        let octets: [UInt8] = [UInt8(truncatingIfNeeded: value >> 24), UInt8(truncatingIfNeeded: value >> 16),
                               UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)]
        bytes += octets
    }

    mutating func string(_ value: [UInt8]) {
        uint32(UInt32(value.count))
        bytes += value
    }

    mutating func string(_ value: String) {
        string(Array(value.utf8))
    }

    mutating func raw(_ value: [UInt8]) {
        bytes += value
    }
}

struct SshReader {
    private let bytes: [UInt8]
    private var position = 0

    init(_ bytes: [UInt8]) { self.bytes = bytes }

    var remaining: Int { bytes.count - position }

    mutating func uint8() -> UInt8? {
        guard remaining >= 1 else { return nil }
        defer { position += 1 }
        return bytes[position]
    }

    mutating func uint32() -> UInt32? {
        guard remaining >= 4 else { return nil }
        defer { position += 4 }
        var value: UInt32 = 0
        for offset in 0..<4 {
            value = (value << 8) | UInt32(bytes[position + offset])
        }
        return value
    }

    mutating func string() -> [UInt8]? {
        guard let length = uint32(), Int(length) <= remaining else { return nil }
        defer { position += Int(length) }
        return Array(bytes[position..<(position + Int(length))])
    }

    mutating func text() -> String? {
        guard let raw = string() else { return nil }
        return String(bytes: raw, encoding: .utf8)
    }

    mutating func rest() -> [UInt8] {
        defer { position = bytes.count }
        return Array(bytes[position...])
    }
}

// MARK: - The key type

enum MlDsaEd25519Ssh {
    /// The name OpenSSH 10.6 and the draft use, the only one PGPony writes.
    static let keyType = "ssh-mldsa44-ed25519"
    /// The vendor name of OpenSSH 10.4 and 10.5. Read, never written.
    static let legacyKeyType = "ssh-mldsa44-ed25519@openssh.com"

    static let ed25519PublicLength = 32
    static let publicLength = MLDSA44.publicKeyLength + ed25519PublicLength   // 1344
    static let seedLength = 32
    static let privateLength = 2 * seedLength                                 // 64

    static func isKeyType(_ name: String) -> Bool {
        name == keyType || name == legacyKeyType
    }

    /// The 1344 octet composite public key for 64 octets of seeds
    /// (ML-DSA-44 seed, then Ed25519 seed).
    static func publicKey(seeds: [UInt8]) -> [UInt8]? {
        guard seeds.count == privateLength,
              let mldsa = MLDSA44.publicKey(seed: Array(seeds[0..<seedLength])),
              let ed = try? Curve25519.Signing.PrivateKey(rawRepresentation: Data(seeds[seedLength...])) else { return nil }
        return mldsa + Array(ed.publicKey.rawRepresentation)
    }

    /// 64 fresh octets of seeds, or nil if the system has no randomness to give.
    static func generateSeeds() -> [UInt8]? {
        var seeds = [UInt8](repeating: 0, count: privateLength)
        guard SecRandomCopyBytes(kSecRandomDefault, seeds.count, &seeds) == errSecSuccess else { return nil }
        return seeds
    }

    /// The SSH public key blob (the base64 part of a .pub line).
    static func publicBlob(_ publicKey: [UInt8]) -> [UInt8] {
        var writer = SshWriter()
        writer.string(keyType)
        writer.string(publicKey)
        return writer.bytes
    }

    /// The public key and the type name from a blob under either name.
    static func parsePublicBlob(_ blob: [UInt8]) -> (publicKey: [UInt8], type: String)? {
        var reader = SshReader(blob)
        guard let type = reader.text(), isKeyType(type),
              let publicKey = reader.string(), publicKey.count == publicLength,
              reader.remaining == 0 else { return nil }
        return (publicKey, type)
    }

    /// An authorized_keys or .pub line: "type base64 comment".
    static func publicKeyLine(_ publicKey: [UInt8], comment: String = "") -> String {
        let base64 = Data(publicBlob(publicKey)).base64EncodedString()
        let cleaned = comment.replacingOccurrences(of: "\r", with: " ").replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespaces)
        return cleaned.isEmpty ? "\(keyType) \(base64)" : "\(keyType) \(base64) \(cleaned)"
    }

    /// The public key and comment of a .pub line under either type name.
    /// The line's name and the blob's have to agree.
    static func parsePublicKeyLine(_ line: String) -> (publicKey: [UInt8], comment: String)? {
        let parts = line.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: { $0 == " " || $0 == "\t" })
        guard parts.count >= 2, isKeyType(String(parts[0])),
              let blob = Data(base64Encoded: String(parts[1])),
              let parsed = parsePublicBlob(Array(blob)), parsed.type == String(parts[0]) else { return nil }
        return (parsed.publicKey, parts.count > 2 ? String(parts[2]).trimmingCharacters(in: .whitespaces) : "")
    }

    /// OpenSSH's SHA256 fingerprint, as ssh-keygen -l prints it.
    static func fingerprint(_ publicKey: [UInt8]) -> String {
        let digest = SHA256.hash(data: Data(publicBlob(publicKey)))
        return "SHA256:" + Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }
}

// MARK: - OpenSSH private key files ("openssh-key-v1")

/// Reads and writes the key file ssh-keygen makes:
///   "openssh-key-v1\0", string cipher, string kdf, string kdf options,
///   uint32 1, string public blob, string private section
/// The private section is two equal check words, the key (type, public key,
/// seeds, comment) and padding 1, 2, 3 to the cipher's block size, encrypted
/// when the file has a passphrase. Written with aes256-ctr and bcrypt_pbkdf,
/// as ssh-keygen does; read with the AES CTR and CBC ciphers OpenSSH offers.
enum OpenSshKeyFile {
    static let defaultRounds = 32
    /// The most bcrypt rounds taken from a file, so a hostile one cannot
    /// hold the phone for minutes.
    static let maxRounds = 256
    static let saltLength = 16

    private static let begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
    private static let end = "-----END OPENSSH PRIVATE KEY-----"
    private static let magic = Array("openssh-key-v1".utf8) + [0]

    enum ReadError: Error, Equatable {
        case notAKeyFile
        case malformed
        /// A key file of another type (ssh-ed25519, ssh-rsa and so on).
        case unsupportedKeyType(String)
        /// A cipher or KDF PGPony does not read, or too many rounds.
        case unsupportedEncryption(String)
        case passphraseRequired
        case wrongPassphrase
    }

    struct Info: Equatable {
        let keyType: String
        let isEncrypted: Bool
        /// The composite public key, when the file is of this key type.
        let publicKey: [UInt8]?
    }

    struct Decoded: Equatable {
        let seeds: [UInt8]
        let publicKey: [UInt8]
        let comment: String
    }

    private struct Cipher {
        let keyLength: Int
        let isCTR: Bool
    }

    private static let ciphers: [String: Cipher] = [
        "aes128-ctr": Cipher(keyLength: 16, isCTR: true),
        "aes192-ctr": Cipher(keyLength: 24, isCTR: true),
        "aes256-ctr": Cipher(keyLength: 32, isCTR: true),
        "aes128-cbc": Cipher(keyLength: 16, isCTR: false),
        "aes192-cbc": Cipher(keyLength: 24, isCTR: false),
        "aes256-cbc": Cipher(keyLength: 32, isCTR: false),
    ]

    private struct Envelope {
        let cipher: String
        let kdf: String
        let kdfOptions: [UInt8]
        let publicBlob: [UInt8]
        let publicType: String
        let section: [UInt8]
    }

    static func looksLikeKeyFile(_ text: String) -> Bool {
        text.contains(begin)
    }

    private static func envelope(_ text: String) throws -> Envelope {
        guard let start = text.range(of: begin),
              let finish = text.range(of: end, range: start.upperBound..<text.endIndex) else { throw ReadError.notAKeyFile }
        let base64 = text[start.upperBound..<finish.lowerBound].filter { !$0.isWhitespace }
        guard let data = Data(base64Encoded: String(base64)) else { throw ReadError.malformed }
        let bytes = Array(data)
        guard bytes.count > magic.count, Array(bytes[0..<magic.count]) == magic else { throw ReadError.malformed }
        var reader = SshReader(Array(bytes[magic.count...]))
        guard let cipher = reader.text(), let kdf = reader.text(), let options = reader.string(),
              let count = reader.uint32(), count == 1,
              let publicBlob = reader.string(), let section = reader.string(),
              reader.remaining == 0 else { throw ReadError.malformed }
        var blobReader = SshReader(publicBlob)
        guard let publicType = blobReader.text() else { throw ReadError.malformed }
        return Envelope(cipher: cipher, kdf: kdf, kdfOptions: options, publicBlob: publicBlob,
                        publicType: publicType, section: section)
    }

    /// What the file holds, without a passphrase.
    static func inspect(_ text: String) throws -> Info {
        let env = try envelope(text)
        return Info(keyType: env.publicType, isEncrypted: env.cipher != "none",
                    publicKey: MlDsaEd25519Ssh.parsePublicBlob(env.publicBlob)?.publicKey)
    }

    /// The key in the file. Slow for an encrypted file (bcrypt_pbkdf): call
    /// it off the main thread.
    static func read(_ text: String, passphrase: String?) throws -> Decoded {
        let env = try envelope(text)
        guard MlDsaEd25519Ssh.isKeyType(env.publicType) else { throw ReadError.unsupportedKeyType(env.publicType) }
        guard let envelopeKey = MlDsaEd25519Ssh.parsePublicBlob(env.publicBlob)?.publicKey else { throw ReadError.malformed }

        let plain: [UInt8]
        let encrypted = !(env.cipher == "none" && env.kdf == "none")
        if encrypted {
            guard env.kdf != "none" else { throw ReadError.malformed }
            guard env.kdf == "bcrypt" else { throw ReadError.unsupportedEncryption(env.kdf) }
            guard let cipher = ciphers[env.cipher] else { throw ReadError.unsupportedEncryption(env.cipher) }
            var options = SshReader(env.kdfOptions)
            guard let salt = options.string(), !salt.isEmpty, let rounds = options.uint32(), rounds >= 1,
                  options.remaining == 0 else { throw ReadError.malformed }
            guard rounds <= UInt32(maxRounds) else { throw ReadError.unsupportedEncryption("bcrypt, \(rounds) rounds") }
            guard !env.section.isEmpty, env.section.count % 16 == 0 else { throw ReadError.malformed }
            guard let passphrase, !passphrase.isEmpty else { throw ReadError.passphraseRequired }
            guard let material = BcryptPBKDF.derive(password: Array(passphrase.utf8), salt: salt,
                                                    keyLength: cipher.keyLength + 16, rounds: Int(rounds)),
                  let opened = aes(env.section, key: Array(material[0..<cipher.keyLength]),
                                   iv: Array(material[cipher.keyLength...]), ctr: cipher.isCTR, encrypt: false) else {
                throw ReadError.malformed
            }
            plain = opened
        } else {
            plain = env.section
        }

        var reader = SshReader(plain)
        guard let check1 = reader.uint32(), let check2 = reader.uint32() else { throw ReadError.malformed }
        guard check1 == check2 else { throw encrypted ? ReadError.wrongPassphrase : ReadError.malformed }
        guard let type = reader.text() else { throw ReadError.malformed }
        guard MlDsaEd25519Ssh.isKeyType(type) else { throw ReadError.unsupportedKeyType(type) }
        guard let publicKey = reader.string(), let seeds = reader.string(), let commentBytes = reader.string() else {
            throw ReadError.malformed
        }
        var expected: UInt8 = 0
        while let pad = reader.uint8() {
            expected &+= 1
            guard pad == expected else { throw ReadError.malformed }
        }
        guard publicKey.count == MlDsaEd25519Ssh.publicLength, seeds.count == MlDsaEd25519Ssh.privateLength,
              publicKey == envelopeKey else { throw ReadError.malformed }
        // As OpenSSH's own check: the seeds have to give the stored public key.
        guard MlDsaEd25519Ssh.publicKey(seeds: seeds) == publicKey else { throw ReadError.malformed }
        return Decoded(seeds: seeds, publicKey: publicKey, comment: String(decoding: commentBytes, as: UTF8.self))
    }

    /// The key file for `seeds`, encrypted when `passphrase` is not empty.
    /// Nil when the seeds are not a key or the system has no randomness.
    /// Slow with a passphrase: call it off the main thread.
    static func write(seeds: [UInt8], comment: String, passphrase: String?, rounds: Int = defaultRounds) -> String? {
        guard (1...maxRounds).contains(rounds), let publicKey = MlDsaEd25519Ssh.publicKey(seeds: seeds) else { return nil }
        let encrypt = passphrase?.isEmpty == false
        let blockSize = encrypt ? 16 : 8
        var random = [UInt8](repeating: 0, count: 4 + saltLength)
        guard SecRandomCopyBytes(kSecRandomDefault, random.count, &random) == errSecSuccess else { return nil }
        let check = Array(random[0..<4])
        let salt = Array(random[4...])

        var section = SshWriter()
        section.raw(check)
        section.raw(check)
        section.string(MlDsaEd25519Ssh.keyType)
        section.string(publicKey)
        section.string(seeds)
        section.string(comment.replacingOccurrences(of: "\u{0}", with: ""))
        var pad: UInt8 = 0
        while section.bytes.count % blockSize != 0 {
            pad += 1
            section.raw([pad])
        }

        var options = SshWriter()
        var body = section.bytes
        if encrypt, let passphrase {
            options.string(salt)
            options.uint32(UInt32(rounds))
            guard let material = BcryptPBKDF.derive(password: Array(passphrase.utf8), salt: salt, keyLength: 48, rounds: rounds),
                  let sealed = aes(body, key: Array(material[0..<32]), iv: Array(material[32...]), ctr: true, encrypt: true) else {
                return nil
            }
            body = sealed
        }

        var file = SshWriter()
        file.raw(magic)
        file.string(encrypt ? "aes256-ctr" : "none")
        file.string(encrypt ? "bcrypt" : "none")
        file.string(options.bytes)
        file.uint32(1)
        file.string(MlDsaEd25519Ssh.publicBlob(publicKey))
        file.string(body)

        let base64 = Data(file.bytes).base64EncodedString()
        var lines = [begin]
        var index = base64.startIndex
        while index < base64.endIndex {
            let next = base64.index(index, offsetBy: 70, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index..<next]))
            index = next
        }
        lines.append(end)
        return lines.joined(separator: "\n") + "\n"
    }

    /// AES without padding, CTR (big endian counter, as SSH) or CBC.
    private static func aes(_ input: [UInt8], key: [UInt8], iv: [UInt8], ctr: Bool, encrypt: Bool) -> [UInt8]? {
        guard iv.count == kCCBlockSizeAES128, !input.isEmpty else { return nil }
        var cryptor: CCCryptorRef?
        let created = CCCryptorCreateWithMode(
            CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
            CCMode(ctr ? kCCModeCTR : kCCModeCBC),
            CCAlgorithm(kCCAlgorithmAES),
            CCPadding(ccNoPadding),
            iv, key, key.count, nil, 0, 0,
            CCModeOptions(ctr ? kCCModeOptionCTR_BE : 0),
            &cryptor)
        guard created == kCCSuccess, let cryptor else { return nil }
        defer { CCCryptorRelease(cryptor) }
        var output = [UInt8](repeating: 0, count: input.count + kCCBlockSizeAES128)
        var moved = 0
        guard CCCryptorUpdate(cryptor, input, input.count, &output, output.count, &moved) == kCCSuccess else { return nil }
        var total = moved
        var tail = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
        guard CCCryptorFinal(cryptor, &tail, tail.count, &moved) == kCCSuccess else { return nil }
        output.replaceSubrange(total..<(total + moved), with: tail[0..<moved])
        total += moved
        return total == input.count ? Array(output[0..<total]) : nil
    }
}

// CORE NOTE: the app's SshMlDsaKey.swift goes on with the key store
// (SshKeyEntry, SshKeyStore: the label and public key in UserDefaults, the
// seeds in the Keychain) and the backup items. Storage is application logic,
// so it stays in the app.
