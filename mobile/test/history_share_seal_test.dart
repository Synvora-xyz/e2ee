// History shares with later members (lib/core/crypto/history_share_seal.dart):
// the wire format against the vector the web client checks too
// (web/test/history-share.test.mjs), and the receiver's checks.
//
// Requires the webcrypto native lib for host tests:
//   dart run webcrypto:setup
//
//   flutter test test/history_share_seal_test.dart

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/history_share_seal.dart';

void main() {
  final vector = jsonDecode(
          File('../test-vectors/history-share-vectors.json').readAsStringSync())
      as Map<String, dynamic>;
  final c = vector['context'] as Map<String, dynamic>;
  final context = ShareContext(
    channelId: c['channelId'] as String,
    senderUserId: c['senderUserId'] as String,
    senderDeviceId: c['senderDeviceId'] as String,
    recipientUserId: c['recipientUserId'] as String,
  );
  final bundle = vector['bundle'] as String;
  ShareKeyMessage message({String? channelId, String? key, String? sha256}) =>
      ShareKeyMessage(
        channelId: channelId ?? context.channelId,
        key: key ?? vector['key'] as String,
        sha256: sha256 ?? vector['sha256'] as String,
        itemCount: 2,
      );

  test('vector: sealing the inputs gives the exact blob and hash', () async {
    final sealed = await sealShareWith(
      Uint8List.fromList(base64Decode(vector['key'] as String)),
      Uint8List.fromList(base64Decode(vector['iv'] as String)),
      bundle,
      context,
    );
    expect(sealed.blob, vector['blob']);
    expect(sealed.sha256, vector['sha256']);
    expect(await shareBlobHash(vector['blob'] as String), vector['sha256']);
    expect(utf8.decode(shareAdditionalData(context)), vector['additionalData']);
  });

  test('vector: the recipient opens it', () async {
    expect(await openShare(vector['blob'] as String, message(), context), bundle);
  });

  test('sealed shares are told apart from v2 envelopes', () {
    expect(isSealedShare(vector['blob'] as String), isTrue);
    final v2 = base64Encode(
        utf8.encode(jsonEncode({'v': 2, 'recipients': [], 'signature': 'x'})));
    expect(isSealedShare(v2), isFalse);
    expect(isSealedShare('not base64 json'), isFalse);
  });

  test('the blob must match the hash that came over Olm', () async {
    // A blob the server sealed itself, under its own key, with its own hash.
    final forged = await sealShare(bundle, context);
    await expectLater(
        openShare(forged.blob, message(), context), throwsFormatException);
    expect(
      await openShare(
          forged.blob, message(key: forged.key, sha256: forged.sha256), context),
      bundle,
    );
  });

  test('the share is bound to its chat, the sharing device and the recipient',
      () async {
    final others = [
      ShareContext(
          channelId: '${context.channelId}9',
          senderUserId: context.senderUserId,
          senderDeviceId: context.senderDeviceId,
          recipientUserId: context.recipientUserId),
      ShareContext(
          channelId: context.channelId,
          senderUserId: '${context.senderUserId}9',
          senderDeviceId: context.senderDeviceId,
          recipientUserId: context.recipientUserId),
      ShareContext(
          channelId: context.channelId,
          senderUserId: context.senderUserId,
          senderDeviceId: '${context.senderDeviceId}9',
          recipientUserId: context.recipientUserId),
      ShareContext(
          channelId: context.channelId,
          senderUserId: context.senderUserId,
          senderDeviceId: context.senderDeviceId,
          recipientUserId: '${context.recipientUserId}9'),
    ];
    for (final other in others) {
      await expectLater(
        openShare(vector['blob'] as String,
            message(channelId: other.channelId), other),
        throwsA(anything),
      );
    }
    // A key sent for another chat does not open this one.
    await expectLater(
      openShare(vector['blob'] as String, message(channelId: '1'), context),
      throwsFormatException,
    );
  });

  test('only well-formed key payloads are accepted', () {
    final good = message().toJson();
    final parsed = parseShareKeyMessage(good);
    expect(parsed?.toJson(), good);
    final bad = <Object?>[
      null,
      'text',
      {...good, 'channel_id': ''},
      {...good, 'channel_id': 'x' * 65},
      {...good, 'key': base64Encode(List.filled(16, 0))},
      {...good, 'sha256': 'not base64!'},
      {...good, 'item_count': 101},
      {...good, 'item_count': 1.5},
      {...good, 'item_count': '2'},
    ];
    for (final content in bad) {
      expect(parseShareKeyMessage(content), isNull, reason: '$content');
    }
  });
}
