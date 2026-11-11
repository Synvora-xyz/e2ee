import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/contact_safety_code.dart';

/// Contact security code conformance: mobile side of
/// test-vectors/contact-safety-code-vectors.json (the web checks the same vectors in
/// web/test/contact-safety-code.test.mjs).
void main() {
  final file = File('../test-vectors/contact-safety-code-vectors.json');
  final vectors =
      (jsonDecode(file.readAsStringSync()) as Map)['vectors'] as List;

  for (var index = 0; index < vectors.length; index += 1) {
    final v = Map<String, dynamic>.from(vectors[index] as Map);
    final selfId = v['self_user_id'] as String;
    final contactId = v['contact_user_id'] as String;
    List<CodeDevice> devices(Object? list) => [
          for (final d in list as List)
            CodeDevice(
              deviceId: (d as Map)['device_id'] as String,
              identityKey: d['identity_key'] as String,
              publicKey: d['public_key'] as String,
            ),
        ];
    final selfKeys = devices(v['self_devices']);
    final contactKeys = devices(v['contact_devices']);

    test('vector $index: same code from both sides', () async {
      final mine =
          await contactSafetyCode(selfId, selfKeys, contactId, contactKeys);
      final theirs = await contactSafetyCode(contactId,
          contactKeys.reversed.toList(), selfId, selfKeys.reversed.toList());
      expect(mine.digits, List<String>.from(v['digits'] as List));
      expect(mine.qrPayload, v['qr_payload']);
      expect(theirs.digits, mine.digits);
      expect(theirs.qrPayload, mine.qrPayload);
    });

    test('vector $index: QR checks', () async {
      final mine =
          await contactSafetyCode(selfId, selfKeys, contactId, contactKeys);
      expect(
        checkScannedContactCode(
            v['qr_payload'] as String, selfId, contactId, mine),
        QrCheck.match,
      );
      final extra = await contactSafetyCode(selfId, selfKeys, contactId, [
        ...contactKeys,
        const CodeDevice(
            deviceId: '1', identityKey: 'R0hPU1Q=', publicKey: 'R0hPU1Q='),
      ]);
      expect(checkScannedContactCode(extra.qrPayload, selfId, contactId, mine),
          QrCheck.mismatch);
      // Same identity key, swapped message key: must not match either.
      final swapped = await contactSafetyCode(selfId, selfKeys, contactId, [
        for (final d in contactKeys)
          CodeDevice(
              deviceId: d.deviceId,
              identityKey: d.identityKey,
              publicKey: 'QVRUQUNLRVI='),
      ]);
      expect(
          checkScannedContactCode(swapped.qrPayload, selfId, contactId, mine),
          QrCheck.mismatch);
      expect(
        checkScannedContactCode(v['qr_payload'] as String, selfId, '1', mine),
        QrCheck.otherContact,
      );
      expect(
        checkScannedContactCode('https://example.com', selfId, contactId, mine),
        QrCheck.invalid,
      );
    });
  }
  test('identity QR codes over device lists are recognised', () {
    const expected = ContactSafetyCode(
        digits: [], qrPayload: 'synvora-verify:3:1:2:abcdef');
    expect(checkScannedIdentityCode('synvora-verify:3:1:2:abcdef', '1', '2', expected),
        QrCheck.match);
    // Another digest, or the code without device lists: a mismatch, not junk.
    expect(checkScannedIdentityCode('synvora-verify:3:1:2:other', '1', '2', expected),
        QrCheck.mismatch);
    expect(checkScannedIdentityCode('synvora-verify:2:1:2:abcdef', '1', '2', expected),
        QrCheck.mismatch);
    expect(checkScannedIdentityCode('synvora-verify:3:1:9:abcdef', '1', '2', expected),
        QrCheck.otherContact);
  });
}
