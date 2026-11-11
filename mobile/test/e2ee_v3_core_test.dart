// E2EE v3 — Dart side of the shared Rust core, through the real dart:ffi
// bridge (lib/core/crypto/e2ee_v3/core_ffi.dart). Needs a host build of the
// core; skipped otherwise:
//   (cd backend && cargo build -p synvora-e2ee --release)
//   SYNVORA_E2EE_LIB=$PWD/backend/target/release/libsynvora_e2ee.dylib flutter test test/e2ee_v3_core_test.dart

import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/e2ee_v3/core_ffi.dart';
import 'package:synvora_mobile/core/crypto/e2ee_v3/v3_engine.dart';

void main() {
  final available = (Platform.environment['SYNVORA_E2EE_LIB'] ?? '').isNotEmpty;
  final pk = base64Encode(List<int>.filled(32, 7));

  test('a count of 0 lists the keys a failed upload left unpublished', () {
    // V3Engine.ensureReady re-sends these instead of generating more:
    // piling up keys would exceed the server's 100-key limit for good.
    final core = E2eeCore.instance!;
    final account = core.call('device_new', {'user_id': 'carol', 'device_id': 'C1', 'pickle_key': pk})['account'];
    final first = core.call('device_generate_one_time_keys', {'account': account, 'count': 50, 'pickle_key': pk});
    final again = core.call('device_generate_one_time_keys', {'account': first['account'], 'count': 0, 'pickle_key': pk});
    expect(again['one_time_keys'], first['one_time_keys']);
    final published = core.call('device_mark_published', {'account': again['account'], 'pickle_key': pk})['account'];
    final after = core.call('device_generate_one_time_keys', {'account': published, 'count': 0, 'pickle_key': pk});
    expect(after['one_time_keys'], isEmpty);
  }, skip: available ? false : 'set SYNVORA_E2EE_LIB to a host build of synvora-e2ee');

  test('room key over Olm then a Megolm message, via dart:ffi', () {
    final core = E2eeCore.instance!;
    final alice = core.call('device_new', {'user_id': 'alice', 'device_id': 'A1', 'pickle_key': pk})['account'];
    var bob = core.call('device_new', {'user_id': 'bob', 'device_id': 'B1', 'pickle_key': pk})['account'];
    final aliceKeys = core.call('device_keys', {'account': alice, 'pickle_key': pk})['device_keys'];
    final bobKeys = core.call('device_keys', {'account': bob, 'pickle_key': pk})['device_keys'];
    final generated = core.call('device_generate_one_time_keys', {'account': bob, 'count': 1, 'pickle_key': pk});
    bob = core.call('device_mark_published', {'account': generated['account'], 'pickle_key': pk})['account'];

    final outbound = core.call('outbound_new', {'account': alice, 'channel_id': 'c1', 'now_ms': 1, 'pickle_key': pk});
    final status = core.call('outbound_status', {
      'outbound': outbound['outbound'],
      'members': [['alice', 'A1'], ['bob', 'B1']],
      'now_ms': 1,
      'pickle_key': pk,
    });
    final channel = core.call('channel_open', {
      'account': alice,
      'recipient': bobKeys,
      'one_time_key': (generated['one_time_keys'] as List).first,
      'pickle_key': pk,
    })['channel'];
    final sent = core.call('channel_encrypt', {
      'account': alice,
      'channel': channel,
      'kind': 'room_key',
      'content': status['room_key'],
      'pickle_key': pk,
    });
    final ct = sent['ciphertext'];
    final accepted = core.call('channel_accept', {
      'account': bob,
      'sender': aliceKeys,
      'message_type': ct['message_type'],
      'body': ct['body'],
      'pickle_key': pk,
    });
    final inbound = core.call('inbound_from_room_key', {
      'message': accepted['message'],
      'sender': aliceKeys,
      'pickle_key': pk,
    });

    final encrypted = core.call('outbound_encrypt', {
      'account': alice,
      'outbound': outbound['outbound'],
      'body': 'ciao dal Dart',
      'nonce': 'n1',
      'now_ms': 2,
      'pickle_key': pk,
    });
    final wire = encrypted['wire'] as String;
    expect(isV3Ciphertext(wire), isTrue);

    final read = core.call('inbound_decrypt', {
      'inbound': inbound['inbound'],
      'wire': wire,
      'channel_id': 'c1',
      'author_id': 'alice',
      'message_id': 'm1',
      'guard': null,
      'pickle_key': pk,
    });
    expect(read['message']['body'], 'ciao dal Dart');

    // Refusals surface as Dart exceptions, never crashes.
    expect(
      () => core.call('inbound_decrypt', {
        'inbound': inbound['inbound'],
        'wire': wire,
        'channel_id': 'another-chat',
        'author_id': 'alice',
        'message_id': 'm1',
        'guard': null,
        'pickle_key': pk,
      }),
      throwsA(isA<E2eeCoreException>()),
    );
  }, skip: available ? false : 'set SYNVORA_E2EE_LIB to a host build of synvora-e2ee');

  test('v2 ciphertexts are not routed to the v3 engine', () {
    final v2 = base64Encode(utf8.encode(jsonEncode({'v': 2, 'alg': 'RSA-OAEP-256/AES-GCM-256'})));
    expect(isV3Ciphertext(v2), isFalse);
    expect(isV3Ciphertext(null), isFalse);
    expect(isV3Ciphertext('not base64'), isFalse);
  });

  // Vouching as the mobile engine does it (cryptography's Ed25519 over the
  // core's signing input), checked by the core's directory/plan rules.
  test('shared policy: vouched bundle, strict plan, payload formats', () async {
    final core = E2eeCore.instance!;
    final bob = core.call('device_new', {'user_id': 'bob', 'device_id': 'B1', 'pickle_key': pk})['account'];
    final bobKeys = core.call('device_keys', {'account': bob, 'pickle_key': pk})['device_keys'];
    final input = core.call('identity_signing_input', {'device_keys': bobKeys}) as String;
    expect(input, startsWith('hearth-e2ee/v3-device-keys/1\nbob\nB1\n'));

    final ed = Ed25519();
    final identity = await ed.newKeyPair();
    final identityKey = base64Encode((await identity.extractPublicKey()).bytes);
    final signature = base64Encode((await ed.sign(utf8.encode(input), keyPair: identity)).bytes);
    final listing = {
      'device_id': 'B1',
      'device_keys': bobKeys,
      'identity_key': identityKey,
      'identity_signature': signature,
    };
    final checked = core.call('check_device', {'user_id': 'bob', 'entry': listing});
    expect(checked['vouched_by'], identityKey);

    Map<String, dynamic> plan(Map<String, String> pins) =>
        Map<String, dynamic>.from(core.call('plan_conversation', {
          'input': {
            'self_user_id': 'me',
            'self_device_id': 'M1',
            'directory': {'bob': [listing]},
            'strict': true,
            'pins': pins,
          },
        }) as Map);
    expect(plan({})['blocker'], 'unverified_device');
    expect(plan({'bob:B1': identityKey})['write_v3'], true);

    final key = base64Encode(List<int>.filled(32, 1));
    final text = core.call('encode_attachment_payload', {'key': key, 'meta': {'filename': 'a'}});
    expect(core.call('decode_attachment_payload', {'text': text})['key'], key);
  }, skip: available ? false : 'set SYNVORA_E2EE_LIB to a host build of synvora-e2ee');
  test('approval codes cover the device list; manifest versions their author',
      () async {
    final core = E2eeCore.instance!;
    final generated = Map<String, dynamic>.from(
        core.call('xsign_generate', {'user_id': '1'}) as Map);
    final master = (generated['public'] as Map)['master_key'] as String;
    final device = {
      'device_id': '7',
      'identity_key': base64Encode(List<int>.filled(32, 7)),
      'message_key': '',
    };
    final approver = {
      'device_id': '3',
      'identity_key': base64Encode(List<int>.filled(32, 3)),
    };
    Map code(String? list, [Map? by]) => core.call('xsign_device_code', {
          'user_id': '1',
          'master': master,
          'device': device,
          'device_list': list,
          'approver': list == null ? null : (by ?? approver),
        }) as Map;
    expect((code(null)['qr_payload'] as String).startsWith('synvora-device:1:'), true);
    final now = code('a' * 64);
    expect((now['qr_payload'] as String).startsWith('synvora-device:2:'), true);
    // A list from before a removal (another version) gives another code.
    expect(jsonEncode(code('b' * 64)['digits']) == jsonEncode(now['digits']), false);
    // Another device current in that version: another code.
    final stolen = {
      'device_id': '4',
      'identity_key': base64Encode(List<int>.filled(32, 4)),
    };
    expect(jsonEncode(code('a' * 64, stolen)['digits']) == jsonEncode(now['digits']), false);

    // Contact codes: over both device lists, the same on both sides.
    final bob = (Map<String, dynamic>.from(
            core.call('xsign_generate', {'user_id': '2'}) as Map)['public']
        as Map)['master_key'] as String;
    Map contact(String self, String selfMaster, String? selfList, String other,
            String otherMaster, String? otherList) =>
        core.call('xsign_contact_code', {
          'self_user_id': self,
          'self_master': selfMaster,
          'self_list': selfList,
          'contact_user_id': other,
          'contact_master': otherMaster,
          'contact_list': otherList,
        }) as Map;
    final mine = contact('1', master, 'a' * 64, '2', bob, 'b' * 64);
    expect(jsonEncode(contact('2', bob, 'b' * 64, '1', master, 'a' * 64)),
        jsonEncode(mine));
    expect((mine['qr_payload'] as String).startsWith('synvora-verify:3:'), true);
    expect(
        jsonEncode(contact('1', master, 'a' * 64, '2', bob, 'c' * 64)) ==
            jsonEncode(mine),
        false);

    final sealed = core.call('manifest_seal', {
      'secrets': generated['secrets'],
      'manifest': {'v': 1, 'user_id': '1', 'version': 1, 'parent': null, 'entries': {}},
    }) as String;
    final input = core.call('manifest_upload_input', {
      'user_id': '1',
      'device_id': '7',
      'version': 1,
      'expected_version': 0,
      'parent': '',
      'sealed': sealed,
    }) as String;
    final ed = Ed25519();
    final author = await ed.newKeyPair();
    final removed = await ed.newKeyPair();
    String raw(SimplePublicKey key) => base64Encode(key.bytes);
    final signature = base64Encode(
        (await ed.sign(utf8.encode(input), keyPair: author)).bytes);
    bool valid(String key) => core.call('manifest_upload_valid', {
          'identity_key': key,
          'user_id': '1',
          'device_id': '7',
          'version': 1,
          'expected_version': 0,
          'parent': '',
          'sealed': sealed,
          'signature': signature,
        }) == true;
    expect(valid(raw(await author.extractPublicKey())), true);
    // A removed device holds the sealing key, not the author's identity.
    expect(valid(raw(await removed.extractPublicKey())), false);
  }, skip: available ? false : 'set SYNVORA_E2EE_LIB to a host build of synvora-e2ee');
}
