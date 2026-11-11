import 'dart:convert';
import 'dart:typed_data';

import 'package:webcrypto/webcrypto.dart';

import '../../storage/e2ee_storage.dart';
import '../message_e2ee.dart';
import 'core_ffi.dart';
import 'v3_engine.dart';

/// Encrypted attachments, v2 and v3 — the counterpart of
/// web/src/lib/e2ee/attachments.ts.
///
/// v3 (ADR 0002): the file is still encrypted with a fresh AES-GCM-256 key,
/// but that key and the metadata travel inside a Megolm message of the
/// conversation (`e2ee_key_ciphertext`) instead of per-device RSA wraps — so
/// an attachment is bound to its conversation and author and readable by
/// exactly the devices holding the session, like a text message.
/// v2 envelopes stay readable forever through the frozen reader.

/// Replay-guard id of an attachment (distinct from message ids).
String _guardId(String attachmentId) => 'attachment:$attachmentId';

Map<String, dynamic> _metadataJson({
  required String filename,
  required String contentType,
  required int size,
  String? title,
  String? description,
  Uint8List? thumbnail,
  int? width,
  int? height,
  int? durationMs,
}) =>
    {
      'filename': filename,
      'contentType': contentType,
      'size': size,
      if (title?.trim().isNotEmpty == true) 'title': title!.trim(),
      if (description?.trim().isNotEmpty == true)
        'description': description!.trim(),
      if (thumbnail != null && thumbnail.isNotEmpty)
        'thumbnail': base64Encode(thumbnail),
      if (width != null && width > 0) 'width': width,
      if (height != null && height > 0) 'height': height,
      if (durationMs != null && durationMs > 0) 'durationMs': durationMs,
    };

/// Encrypt [bytes] for a v3 conversation (only after `canWrite`).
Future<EncryptedAttachmentUpload> encryptAttachmentV3(
  E2eeV3Engine engine,
  Uint8List bytes, {
  required String channelId,
  required List<String> memberUserIds,
  required String filename,
  required String contentType,
  String? title,
  String? description,
  Uint8List? thumbnail,
  int? width,
  int? height,
  int? durationMs,
  required String nonce,
}) async {
  final key = await AesGcmSecretKey.generateKey(256);
  final iv = Uint8List(12);
  fillRandomBytes(iv);
  final ciphertext = await key.encryptBytes(bytes, iv);
  final meta = _metadataJson(
    filename: filename,
    contentType: contentType,
    size: bytes.length,
    title: title,
    description: description,
    thumbnail: thumbnail,
    width: width,
    height: height,
    durationMs: durationMs,
  );
  // Payload format lives in the shared core (synvora-e2ee `policy`).
  final body = E2eeCore.instance!.call('encode_attachment_payload', {
    'key': base64Encode(await key.exportRawKey()),
    'meta': meta,
  }) as String;
  final wire = await engine.encrypt(
    channelId: channelId,
    memberUserIds: memberUserIds,
    body: body,
    nonce: nonce,
  );
  return EncryptedAttachmentUpload(
    ciphertext: Uint8List.fromList(ciphertext),
    e2eeKeyCiphertext: wire,
    e2eeIv: base64Encode(iv),
    metadata: EncryptedAttachmentMetadata.fromJson(meta),
  );
}

Future<({Uint8List key, EncryptedAttachmentMetadata metadata})> _openV3(
  E2eeV3Engine? engine,
  String attachmentId,
  String keyCiphertext,
  String? channelId,
  String? authorId,
) async {
  if (engine == null || channelId == null || authorId == null) {
    throw StateError('Encrypted attachment unavailable on this device');
  }
  final text = await engine.decryptSettled(
    channelId: channelId,
    authorId: authorId,
    messageId: _guardId(attachmentId),
    ciphertext: keyCiphertext,
  );
  // Throws on anything but a well-formed payload with a 32-byte key.
  final payload = Map<String, dynamic>.from(E2eeCore.instance!
      .call('decode_attachment_payload', {'text': text}) as Map);
  final key = base64Decode(payload['key'] as String);
  final meta = payload['meta'];
  return (
    key: key,
    metadata: EncryptedAttachmentMetadata.fromJson(
      meta is Map ? Map<String, dynamic>.from(meta) : const {},
    ),
  );
}

/// Metadata of an encrypted attachment, either version. v3 needs the
/// conversation and author (it is bound to both) and the v3 [engine].
Future<EncryptedAttachmentMetadata> decryptAttachmentMetadataAny(
  MessageE2eeStorage storage,
  String userId,
  String keyCiphertext, {
  required String attachmentId,
  String? channelId,
  String? authorId,
  E2eeV3Engine? engine,
  RsaOaepPrivateKey? privateKey,
}) async {
  if (!isV3Ciphertext(keyCiphertext)) {
    return decryptAttachmentMetadata(storage, userId, keyCiphertext,
        privateKey: privateKey,
        attachmentId: attachmentId,
        messageAuthorId: authorId);
  }
  return (await _openV3(engine, attachmentId, keyCiphertext, channelId, authorId))
      .metadata;
}

/// The decrypted file of an encrypted attachment, either version.
Future<DecryptedAttachmentPayload> decryptAttachmentBytesAny(
  MessageE2eeStorage storage,
  String userId,
  String keyCiphertext,
  String iv,
  Uint8List ciphertext, {
  required String attachmentId,
  String? channelId,
  String? authorId,
  E2eeV3Engine? engine,
  RsaOaepPrivateKey? privateKey,
}) async {
  if (!isV3Ciphertext(keyCiphertext)) {
    return decryptAttachmentBytes(storage, userId, keyCiphertext, iv, ciphertext,
        privateKey: privateKey,
        attachmentId: attachmentId,
        messageAuthorId: authorId);
  }
  final opened =
      await _openV3(engine, attachmentId, keyCiphertext, channelId, authorId);
  final aes = await AesGcmSecretKey.importRawKey(opened.key);
  final plaintext = await aes.decryptBytes(ciphertext, base64Decode(iv));
  return DecryptedAttachmentPayload(
    bytes: Uint8List.fromList(plaintext),
    metadata: opened.metadata,
  );
}
