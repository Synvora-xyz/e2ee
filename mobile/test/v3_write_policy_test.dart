// Which format a new encrypted write uses (lib/core/crypto/e2ee_v3/
// v3_write_policy.dart), against the cases shared with
// web/test/v3-write-policy.test.mjs.
//
//   flutter test test/v3_write_policy_test.dart

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/e2ee_v3/v3_write_policy.dart';

void main() {
  final vectors = jsonDecode(
          File('../test-vectors/v3-write-policy-vectors.json').readAsStringSync())
      as Map<String, dynamic>;

  for (final vector in (vectors['downgrades'] as List).cast<Map>()) {
    test('downgrades: ${vector['name']}', () {
      final out = v3Downgrades(
        [
          for (final d in (vector['devices'] as List).cast<Map>())
            PlannedDevice(slot: d['slot'] as String, usable: d['usable'] == true),
        ],
        (vector['known'] as List).cast<String>().toSet(),
      );
      expect(out.capable, vector['capable']);
      expect(out.downgraded, vector['downgraded']);
    });
  }

  for (final vector in (vectors['decisions'] as List).cast<Map>()) {
    test('decision: ${vector['name']}', () {
      final plan = vector['plan'] as Map?;
      final out = writeDecision(
        plan: plan == null
            ? null
            : (
                writeV3: plan['writeV3'] == true,
                downgraded: plan['downgraded'] as int,
              ),
        knownV3: vector['knownV3'] == true,
        v2Allowed: vector['v2Allowed'] == true,
      );
      final label = switch (out.blocked) {
        null => out.v3 ? 'v3' : 'v2',
        WriteBlocked.unchecked => 'blocked:unchecked',
        WriteBlocked.downgraded => 'blocked:downgraded',
        WriteBlocked.v2Only => 'blocked:v2_only',
      };
      expect(label, vector['decision']);
    });
  }
}
