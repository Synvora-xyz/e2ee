// History transfer between own devices (lib/core/crypto/history_transfer.dart):
// the wire format against the vector the web client checks too
// (web/test/history-transfer.test.mjs), and the receiver's checks.
//
// Requires the webcrypto native lib for host tests:
//   dart run webcrypto:setup
//
//   flutter test test/history_transfer_test.dart

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/history_transfer.dart';

void main() {
  final vector = jsonDecode(
          File('../test-vectors/history-transfer-vectors.json').readAsStringSync())
      as Map<String, dynamic>;
  final c = vector['context'] as Map<String, dynamic>;
  final context = TransferContext(
    userId: c['userId'] as String,
    transferId: c['transferId'] as String,
    senderDeviceId: c['senderDeviceId'] as String,
    receiverDeviceId: c['receiverDeviceId'] as String,
  );
  final items = (vector['items'] as List)
      .map((e) => Map<String, dynamic>.from(e as Map))
      .toList();
  TransferKeyMessage message({String? key, String? sha256}) => TransferKeyMessage(
        transferId: context.transferId,
        key: key ?? vector['key'] as String,
        sha256: sha256 ?? vector['sha256'] as String,
        itemCount: items.length,
      );

  test('vector: sealing the inputs gives the exact blob and hash', () async {
    final sealed = await sealWith(
      Uint8List.fromList(base64Decode(vector['key'] as String)),
      Uint8List.fromList(base64Decode(vector['iv'] as String)),
      items,
      context,
    );
    expect(sealed.blob, vector['blob']);
    expect(sealed.sha256, vector['sha256']);
    expect(utf8.decode(transferAdditionalData(context)), vector['additionalData']);
  });

  test('vector: the receiver opens it', () async {
    expect(await openHistory(vector['blob'] as String, message(), context), items);
  });

  test('the blob must match the hash that came over Olm', () async {
    final sealed = await sealHistory(items, context);
    await expectLater(
        openHistory(sealed.blob, message(), context), throwsFormatException);
    expect(
      await openHistory(
          sealed.blob, message(key: sealed.key, sha256: sealed.sha256), context),
      items,
    );
  });

  test('the transfer is bound to both devices', () async {
    final other = TransferContext(
      userId: context.userId,
      transferId: context.transferId,
      senderDeviceId: context.senderDeviceId,
      receiverDeviceId: '${context.receiverDeviceId}9',
    );
    await expectLater(
        openHistory(vector['blob'] as String, message(), other), throwsA(anything));
  });

  final session = <String, dynamic>{
    'v': 1,
    'channel_id': items.first['channelId'],
    'session_id': 'S' * 43,
    'session_key': 'k' * 300,
    'first_index': 0,
    'sender_user_id': items.first['authorId'],
    'sender_device_id': '1',
    'sender_ed25519': 'e' * 43,
  };

  test('sessions travel with the items; without them the bundle is unchanged',
      () async {
    final sealed = await sealHistory(items, context, sessions: [session]);
    final keyed = message(key: sealed.key, sha256: sealed.sha256);
    final opened = await openHistoryBundle(sealed.blob, keyed, context);
    expect(opened.items, items);
    expect(opened.sessions, [session]);
    // Older receivers read only the items.
    expect(await openHistory(sealed.blob, keyed, context), items);
    final plain = await sealWith(
      Uint8List.fromList(base64Decode(vector['key'] as String)),
      Uint8List.fromList(base64Decode(vector['iv'] as String)),
      items,
      context,
      sessions: const [],
    );
    expect(plain.blob, vector['blob']);
    expect(
        (await openHistoryBundle(vector['blob'] as String, message(), context))
            .sessions,
        isEmpty);
  });

  test('malformed or too many sessions are rejected', () async {
    for (final sessions in <List<Map<String, dynamic>>>[
      [
        {...session, 'session_id': ''}
      ],
      [
        {...session, 'channel_id': 7}
      ],
      [
        {...session, 'session_key': 'k' * 9000}
      ],
      List.filled(maxTransferSessions + 1, session),
    ]) {
      await expectLater(
          sealHistory(items, context, sessions: sessions), throwsFormatException);
    }
  });

  test('Olm payload validation', () {
    expect(parseTransferKeyMessage(message().toJson())?.transferId, context.transferId);
    expect(parseTransferKeyMessage(null), isNull);
    expect(parseTransferKeyMessage({...message().toJson(), 'key': 'c2hvcnQ='}), isNull);
    expect(parseTransferKeyMessage({...message().toJson(), 'item_count': -1}), isNull);
    expect(() => validateItems([{...items.first, 'messageId': ''}]),
        throwsFormatException);
  });
}
