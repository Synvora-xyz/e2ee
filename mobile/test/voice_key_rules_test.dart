// Room keys of encrypted server calls (lib/core/crypto/voice_key_rules.dart):
// which ones a device decrypts and installs, against the shared cases the
// web client checks too (web/test/voice-key-rules.test.mjs).

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/voice_key_rules.dart';

void main() {
  final vectors = jsonDecode(
          File('../test-vectors/voice-key-vectors.json').readAsStringSync())
      as Map<String, dynamic>;

  VoiceRoom room(Map r) =>
      VoiceRoom(r['server_id'] as String, r['channel_id'] as String,
          r['version'] as int);
  CallDevice device(Map d) =>
      CallDevice(d['user_id'] as String, d['device_id'] as String);
  ActiveCall? call(Map? c) => c == null
      ? null
      : ActiveCall(c['server_id'] as String, c['channel_id'] as String,
          c['installed_version'] as int?);

  test('v2 plaintext is byte for byte the shared one', () {
    for (final v in (vectors['encode'] as List).cast<Map>()) {
      expect(encodeVoiceKeyV2(room(v['room'] as Map), v['key'] as String),
          v['plaintext']);
    }
  });

  for (final v in (vectors['decode'] as List).cast<Map>()) {
    test('v2 decode: ${v['name']}', () {
      final r = room(v['room'] as Map);
      if (v['key'] == null) {
        expect(() => decodeVoiceKeyV2(v['plaintext'] as String, r),
            throwsStateError);
      } else {
        expect(decodeVoiceKeyV2(v['plaintext'] as String, r), v['key']);
      }
    });
  }

  for (final v in (vectors['signal'] as List).cast<Map>()) {
    test('signal: ${v['name']}', () {
      VoiceRoom run() => roomForKeySignal(call(v['call'] as Map?), room(v['room'] as Map));
      if (v['ok'] == true) {
        expect(run().id, room(v['room'] as Map).id);
      } else {
        expect(run, throwsStateError);
      }
    });
  }

  for (final v in (vectors['accept'] as List).cast<Map>()) {
    test('install: ${v['name']}', () {
      final received = v['received'] as Map;
      final expected = v['expected'] as Map;
      expect(
        acceptsRoomKey(
          receivedRoom: room(received['room'] as Map),
          from: device(received['from'] as Map),
          expectedRoom: room(expected['room'] as Map),
          leader: device(expected['leader'] as Map),
          installedVersion: v['installed_version'] as int?,
        ),
        v['ok'],
      );
    });
  }

  for (final v in (vectors['setup'] as List).cast<Map>()) {
    test('setup: ${v['name']}', () {
      final leader = v['leader'] as Map?;
      expect(
        callSetupRefusal(
          scope: v['scope'] as String,
          provider: v['provider'] as String,
          e2eeEnabled: v['e2ee_enabled'],
          leader: leader == null ? null : device(leader),
        ),
        v['refusal'],
      );
    });
  }

  for (final v in (vectors['sdp'] as List).cast<Map>()) {
    test('sdp: ${v['name']}', () {
      final sdp = v['sdp'] as String;
      if (v['fingerprints'] == null) {
        expect(() => sdpFingerprints(sdp), throwsStateError);
        return;
      }
      expect(sdpFingerprints(sdp), v['fingerprints']);
      final input = v['statement_input'] as Map;
      final from = input['from'] as Map;
      expect(
        callSdpStatement(
          scope: input['scope'] as String,
          serverId: input['server_id'] as String,
          channelId: input['channel_id'] as String,
          kind: input['kind'] as String,
          fromUserId: from['user_id'] as String,
          fromDeviceId: from['device_id'] as String,
          fromIdentityKey: from['identity_key'] as String,
          toUserId: input['to_user_id'] as String,
          sdp: sdp,
        ),
        v['statement'],
      );
    });
  }
}
