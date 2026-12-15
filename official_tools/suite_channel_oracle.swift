// SPDX-License-Identifier: AGPL-3.0-only
//
// CryptoKit cross-check for the Service Suite 2.0 channel key layering.
//
// The Python side lives in gateway/suite/channel.py (`hkdf_sha256`,
// `_identity_key`, `_session_key`, `_epoch_key`). This script recomputes
// RFC 5869 Test Case 1 and the three derivation fingerprints with Apple
// CryptoKit on identical inputs, then asserts the exact values the Python
// implementation produces (pinned in channel.self_test and the E2E gate).
//
// Run: swift official_tools/suite_channel_oracle.swift
// Exit 0 means both stacks agree byte-for-byte on this vector set; it does
// not by itself prove an iOS app build ships the same derivation inputs.

import CryptoKit
import Foundation

func hkdf(_ ikm: Data, _ salt: Data, _ info: Data, _ length: Int) -> Data {
    let key = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: ikm),
        salt: salt, info: info, outputByteCount: length
    )
    return key.withUnsafeBytes { Data($0) }
}

func fingerprint(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

var failures: [String] = []

func expect(_ name: String, _ actual: String, _ wanted: String) {
    if actual == wanted {
        print("PASS \(name) \(actual)")
    } else {
        failures.append(name)
        print("FAIL \(name) got \(actual) wanted \(wanted)")
    }
}

let rfc = hkdf(
    Data(repeating: 0x0b, count: 22),
    Data([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c]),
    Data([0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9]),
    42
)
expect("rfc5869.case1", hex(rfc),
       "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
     + "34007208d5b887185865")

let master = Data("popopx-suite-channel-test-master-key".utf8)
let identity = hkdf(master, Data("popopx.suite.channel.identity.v1".utf8), Data("alice".utf8), 32)
let session = hkdf(identity, Data("scs_deadbeefdeadbeef".utf8), Data("session".utf8), 32)
let epoch = hkdf(session, Data("1".utf8), Data("epoch".utf8), 32)
expect("channel.identity_fingerprint", fingerprint(identity),
       "597bba543b97bcfcb85126e355953205c5df38133cadf666ce65146fecf5f118")
expect("channel.session_fingerprint", fingerprint(session),
       "44c37033292719936e47001d4c45864260eb331dc864468edf2db154463aa2ac")
expect("channel.epoch_fingerprint", fingerprint(epoch),
       "92ea2413412fad563a17649a1415ef90c8f5108a2a74c3ed53fe0105654c3558")

if failures.isEmpty {
    print("PASS suite_channel_oracle 4/4 (CryptoKit == Python pinned vectors)")
    exit(0)
}
print("FAIL suite_channel_oracle \(failures.joined(separator: ","))")
exit(1)
