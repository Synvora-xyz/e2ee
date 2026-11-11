// Envelope decrypt candidate handling (K-2) — exercises the REAL
// decryptMessageCiphertext path in lib/core/crypto/message_e2ee.dart, not a
// reimplementation: an envelope can carry several copies addressed to the
// same user (device-bound and legacy device-less slots), and only the copy
// actually wrapped to this device's RSA key unwraps. The decrypt path must
// try every copy addressed to us — a regression to "device match only" makes
// messages silently unreadable when the key is recorded under another slot.
//
// Requires the webcrypto native lib for host tests:
//   dart run webcrypto:setup
//
//   flutter test test/message_e2ee_candidates_test.dart

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/e2ee_viewer.dart';
import 'package:synvora_mobile/core/crypto/message_device_pins.dart'
    show
        bumpTrustGeneration,
        CrossSignedDevice,
        IdentityView,
        SenderPendingException,
        isStrictModeEnabled,
        registerIdentityView,
        registerListedDeviceLookup,
        setStrictModeEnabled;
import 'package:synvora_mobile/core/crypto/recipient_policy.dart'
    show IdentityStatus;
import 'package:synvora_mobile/core/crypto/message_e2ee.dart';
import 'package:synvora_mobile/core/storage/accepted_content_store.dart';
import 'package:synvora_mobile/core/storage/e2ee_storage.dart';
import 'package:webcrypto/webcrypto.dart';

class _InMemoryStorage extends MessageE2eeStorage {
  const _InMemoryStorage(this.identity);

  final StoredMessageIdentity identity;

  @override
  Future<StoredMessageIdentity?> readMessageIdentity(String userId) async =>
      identity;
}

class _Identity {
  const _Identity(this.storage, this.publicKeyBase64);

  final _InMemoryStorage storage;
  final String publicKeyBase64;
}

Future<_Identity> _generateIdentity() async {
  final keyPair = await RsaOaepPrivateKey.generateKey(
    2048,
    BigInt.from(65537),
    Hash.sha256,
  );
  final publicKeyBase64 =
      base64Encode(await keyPair.publicKey.exportSpkiKey());
  final privateKeyPkcs8Base64 =
      base64Encode(await keyPair.privateKey.exportPkcs8Key());
  return _Identity(
    _InMemoryStorage(StoredMessageIdentity(
      publicKeyBase64: publicKeyBase64,
      privateKeyPkcs8Base64: privateKeyPkcs8Base64,
    )),
    publicKeyBase64,
  );
}

void main() {
  const userId = 'user-1';
  const deviceId = 'device-1';
  const plaintext = 'candidate ordering probe';

  const senderUserId = 'sender-1';

  late _Identity ours;
  late _Identity foreign;
  late MessageSigningContext signer;
  late MessageSigningContext injected;

  Future<MessageSigningContext> signingDevice(String id) async {
    final random = Random.secure();
    final seed = List<int>.generate(32, (_) => random.nextInt(256));
    final keyPair = await c.Ed25519().newKeyPairFromSeed(seed);
    final publicKey = await keyPair.extractPublicKey();
    return MessageSigningContext(
      deviceId: id,
      identityPublicKeyBase64: base64Encode(publicKey.bytes),
      identityPrivateKeyBase64: base64Encode(seed),
    );
  }

  // The sender's identity approved `sender-device` only; the server also
  // lists `injected-device` under that user (its own key, unsigned).
  void trustSenderDevice({IdentityStatus status = IdentityStatus.tofu}) {
    registerIdentityView((viewer, user) async => IdentityView(status, {
          if (user == senderUserId)
            signer.deviceId: CrossSignedDevice(
                identityKey: signer.identityPublicKeyBase64, publicKey: ''),
        }));
    registerListedDeviceLookup((user, device) async => user != senderUserId
        ? null
        : device == signer.deviceId
            ? signer.identityPublicKeyBase64
            : device == injected.deviceId
                ? injected.identityPublicKeyBase64
                : null);
  }

  setUpAll(() async {
    // Accepted content is recorded on disk (what a removed device keeps).
    AcceptedContentStore.instance.directoryOverride =
        Directory.systemTemp.createTempSync('accepted_content_test');
    // The decrypt path pins the sender's identity key in secure storage.
    FlutterSecureStorage.setMockInitialValues({});
    E2eeViewer.set(userId);
    ours = await _generateIdentity();
    foreign = await _generateIdentity();
    signer = await signingDevice('sender-device');
    injected = await signingDevice('injected-device');
    trustSenderDevice();
  });

  setUp(trustSenderDevice);

  // Signed v2 envelopes, as the app writes them: the candidate logic runs
  // after the signature check.
  Future<String> encrypt(List<MessageRecipientPublicKey> recipients) =>
      encryptMessageForRecipients(plaintext, recipients,
          senderUserId: senderUserId, signing: signer);

  test('decrypts the copy bound to the expected device id', () async {
    final envelope = await encrypt([
      MessageRecipientPublicKey(
        userId: userId,
        deviceId: deviceId,
        publicKeyBase64: ours.publicKeyBase64,
      ),
    ]);

    expect(
      await decryptMessageCiphertext(
        ours.storage,
        userId,
        envelope,
        deviceId: deviceId,
      ),
      plaintext,
    );
  });

  test('decrypts the legacy device-less copy', () async {
    final envelope = await encrypt([
      MessageRecipientPublicKey(
        userId: userId,
        publicKeyBase64: ours.publicKeyBase64,
      ),
    ]);

    expect(
      await decryptMessageCiphertext(
        ours.storage,
        userId,
        envelope,
        deviceId: deviceId,
      ),
      plaintext,
    );
  });

  test(
      'falls through wrong-key copies until the one wrapped to our key unwraps',
      () async {
    // Our RSA key is recorded under a DIFFERENT device slot; the entries
    // matching our device id and the legacy slot are wrapped to a foreign
    // key. The first two candidates fail to unwrap and the third must win.
    final envelope = await encrypt([
      MessageRecipientPublicKey(
        userId: userId,
        deviceId: deviceId,
        publicKeyBase64: foreign.publicKeyBase64,
      ),
      MessageRecipientPublicKey(
        userId: userId,
        publicKeyBase64: foreign.publicKeyBase64,
      ),
      MessageRecipientPublicKey(
        userId: userId,
        deviceId: 'some-other-device',
        publicKeyBase64: ours.publicKeyBase64,
      ),
    ]);

    expect(
      await decryptMessageCiphertext(
        ours.storage,
        userId,
        envelope,
        deviceId: deviceId,
      ),
      plaintext,
    );
  });

  test('rejects an envelope addressed only to other users', () async {
    final envelope = await encrypt([
      MessageRecipientPublicKey(
        userId: 'someone-else',
        deviceId: 'their-device',
        publicKeyBase64: foreign.publicKeyBase64,
      ),
    ]);

    await expectLater(
      decryptMessageCiphertext(
        ours.storage,
        userId,
        envelope,
        deviceId: deviceId,
      ),
      throwsA(isA<Exception>()),
    );
  });

  test('rejects when every copy for us is wrapped to a foreign key', () async {
    final envelope = await encrypt([
      MessageRecipientPublicKey(
        userId: userId,
        deviceId: deviceId,
        publicKeyBase64: foreign.publicKeyBase64,
      ),
      MessageRecipientPublicKey(
        userId: userId,
        publicKeyBase64: foreign.publicKeyBase64,
      ),
    ]);

    await expectLater(
      decryptMessageCiphertext(
        ours.storage,
        userId,
        envelope,
        deviceId: deviceId,
      ),
      throwsA(isA<Exception>()),
    );
  });

  // K-17: an unsigned (v1) envelope proves no author, and the message id
  // that would date it is the server's to choose (a forging server could
  // back-date one), so it is never accepted.
  String snowflakeAt(DateTime time) =>
      (BigInt.from(time.millisecondsSinceEpoch - 1767225600000) << 22)
          .toString();

  test('unsigned envelope: rejected whatever its message id', () async {
    final envelope = await encryptLegacyUnsignedMessageForTesting(plaintext, [
      MessageRecipientPublicKey(
        userId: userId,
        deviceId: deviceId,
        publicKeyBase64: ours.publicKeyBase64,
      ),
    ]);
    for (final messageId in [
      null,
      snowflakeAt(DateTime.utc(2026, 1, 2)),
      snowflakeAt(DateTime.now().toUtc()),
    ]) {
      await expectLater(
        decryptMessageCiphertext(ours.storage, userId, envelope,
            deviceId: deviceId, messageId: messageId),
        throwsA(isA<Exception>()),
      );
    }
  });

  test('attachment: readable only inside a message by its signer', () async {
    final upload = await encryptAttachmentBytesForRecipients(
      Uint8List.fromList(utf8.encode('file body')),
      filename: 'a.txt',
      contentType: 'text/plain',
      recipients: [
        MessageRecipientPublicKey(
          userId: userId,
          deviceId: deviceId,
          publicKeyBase64: ours.publicKeyBase64,
        ),
      ],
      senderUserId: senderUserId,
      signing: signer,
    );
    // The server moves the attachment into a message attributed to another
    // user: the envelope's signer no longer matches the author.
    await expectLater(
      decryptAttachmentMetadata(ours.storage, userId, upload.e2eeKeyCiphertext,
          messageAuthorId: 'someone-else'),
      throwsA(isA<Exception>()),
    );
    final metadata = await decryptAttachmentMetadata(
        ours.storage, userId, upload.e2eeKeyCiphertext,
        messageAuthorId: senderUserId);
    expect(metadata.filename, 'a.txt');
  });

  test('signed envelope: rejected when the message author is someone else',
      () async {
    final envelope = await encrypt([
      MessageRecipientPublicKey(
        userId: userId,
        deviceId: deviceId,
        publicKeyBase64: ours.publicKeyBase64,
      ),
    ]);
    await expectLater(
      decryptMessageCiphertext(ours.storage, userId, envelope,
          deviceId: deviceId, senderUserId: 'someone-else'),
      throwsA(isA<Exception>()),
    );
    expect(
      await decryptMessageCiphertext(ours.storage, userId, envelope,
          deviceId: deviceId, senderUserId: senderUserId),
      plaintext,
    );
  });

  test('trust records belong to the signed-in account', () async {
    final envelope = await encrypt([
      MessageRecipientPublicKey(
        userId: userId,
        deviceId: deviceId,
        publicKeyBase64: ours.publicKeyBase64,
      ),
    ]);
    // Reading it pins the sender's identity key for this account.
    await decryptMessageCiphertext(ours.storage, userId, envelope,
        deviceId: deviceId, senderUserId: senderUserId);
    await setStrictModeEnabled(true);
    final pins = (await const FlutterSecureStorage().readAll()).keys;
    expect(
        pins.where((key) => key.contains('sender_identity_pin')),
        everyElement(contains(':v2:$userId:$senderUserId:')));

    // Another account on the same phone starts from its own records.
    E2eeViewer.set('user-2');
    expect(await isStrictModeEnabled(), isFalse);
    E2eeViewer.set(userId);
    expect(await isStrictModeEnabled(), isTrue);
    await setStrictModeEnabled(false);
  });

  test('a device the server added under the sender is refused', () async {
    final envelope = await encryptMessageForRecipients(
      plaintext,
      [
        MessageRecipientPublicKey(
          userId: userId,
          deviceId: deviceId,
          publicKeyBase64: ours.publicKeyBase64,
        ),
      ],
      senderUserId: senderUserId,
      signing: injected,
    );
    // A valid signature by a device the sender's identity never approved.
    await expectLater(
      decryptMessageCiphertext(ours.storage, userId, envelope,
          deviceId: deviceId, senderUserId: senderUserId),
      throwsA(isA<Exception>().having((e) => '$e', 'message',
          contains('not a device approved by its owner'))),
    );
  });

  test('a sender that cannot be judged yet waits, it is not shown', () async {
    trustSenderDevice(status: IdentityStatus.unknown);
    final envelope = await encryptMessageForRecipients(
      plaintext,
      [
        MessageRecipientPublicKey(
          userId: userId,
          deviceId: deviceId,
          publicKeyBase64: ours.publicKeyBase64,
        ),
      ],
      senderUserId: senderUserId,
      signing: injected,
    );
    await expectLater(
      decryptMessageCiphertext(ours.storage, userId, envelope,
          deviceId: deviceId, senderUserId: senderUserId),
      throwsA(isA<SenderPendingException>()),
    );
  });

  test('unscoped records go only to the one account that wrote them', () async {
    const unscopedStrict = 'synvora_e2ee_strict_mode';
    FlutterSecureStorage.setMockInitialValues({
      unscopedStrict: '1',
      'synvora_mobile_device_id:owner': 'device-a',
      'synvora_mobile_device_id:other': 'device-b',
    });
    // Two accounts registered a device here: nobody adopts the old flag.
    E2eeViewer.set('owner');
    expect(await isStrictModeEnabled(), isFalse);

    FlutterSecureStorage.setMockInitialValues({
      unscopedStrict: '1',
      'synvora_mobile_device_id:owner': 'device-a',
    });
    E2eeViewer.set('stranger');
    expect(await isStrictModeEnabled(), isFalse);
    E2eeViewer.set('owner2');
    FlutterSecureStorage.setMockInitialValues({
      unscopedStrict: '1',
      'synvora_mobile_device_id:owner2': 'device-a',
    });
    expect(await isStrictModeEnabled(), isTrue);
    final storage = await const FlutterSecureStorage().readAll();
    expect(storage.containsKey(unscopedStrict), isFalse);
    E2eeViewer.set(userId);
  });

  group('sender rule', () {
    Future<String> sealFrom(MessageSigningContext device, String from,
            [String text = plaintext]) =>
        encryptMessageForRecipients(
          text,
          [
            MessageRecipientPublicKey(
              userId: userId,
              deviceId: deviceId,
              publicKeyBase64: ours.publicKeyBase64,
            ),
          ],
          senderUserId: from,
          signing: device,
        );

    Future<String> open(String envelope, String from) =>
        decryptMessageCiphertext(ours.storage, userId, envelope,
            deviceId: deviceId, senderUserId: from);

    test('this device: only with its own key, never judged as another',
        () async {
      final own = await signingDevice(deviceId);
      final impostor = await signingDevice(deviceId);
      FlutterSecureStorage.setMockInitialValues({
        'synvora_mobile_device_id:$userId': deviceId,
        'synvora_mobile_device_identity_public': own.identityPublicKeyBase64,
        'synvora_mobile_device_identity_private': own.identityPrivateKeyBase64,
      });
      expect(await open(await sealFrom(own, userId), userId), plaintext);
      // Same user and device ids, the server's own key: refused, even
      // while first-use trust is open (no identity anywhere).
      registerIdentityView(
          (viewer, user) async => const IdentityView(IdentityStatus.none, {}));
      registerListedDeviceLookup(
          (user, device) async => impostor.identityPublicKeyBase64);
      await expectLater(
        open(await sealFrom(impostor, userId), userId),
        throwsA(isA<Exception>().having((e) => '$e', 'message',
            contains('claims this device with another key'))),
      );
    });

    test(
        'a removed device trusted only on first use keeps what was read, nothing new',
        () async {
      FlutterSecureStorage.setMockInitialValues({});
      final ghost = await signingDevice('ghost-device');
      // Trust still open: the sender has no identity, the server lists a
      // device of its own under them.
      registerIdentityView(
          (viewer, user) async => const IdentityView(IdentityStatus.none, {}));
      registerListedDeviceLookup((user, device) async =>
          device == ghost.deviceId ? ghost.identityPublicKeyBase64 : null);
      final seen = await sealFrom(ghost, senderUserId);
      expect(await open(seen, senderUserId), plaintext);

      // The sender sets up cross-signing (their real device only) and the
      // server stops listing the ghost.
      trustSenderDevice();
      expect(await open(seen, senderUserId), plaintext,
          reason: 'content accepted before stays readable');
      await expectLater(
        open(await sealFrom(ghost, senderUserId, 'new'), senderUserId),
        throwsA(isA<Exception>().having(
            (e) => '$e', 'message', contains('no longer listed'))),
      );
    });

    test(
        'a removed device its owner approved: what was read stays readable, its keys sign nothing new',
        () async {
      FlutterSecureStorage.setMockInitialValues({});
      trustSenderDevice();
      final before = await sealFrom(signer, senderUserId);
      expect(await open(before, senderUserId), plaintext);
      // Removed from the account (a stolen laptop): whoever holds its keys
      // cannot speak for the user any more.
      registerListedDeviceLookup((user, device) async => null);
      registerIdentityView(
          (viewer, user) async => const IdentityView(IdentityStatus.tofu, {}));
      expect(await open(before, senderUserId), plaintext);
      await expectLater(
        open(await sealFrom(signer, senderUserId, 'new'), senderUserId),
        throwsA(isA<Exception>().having(
            (e) => '$e', 'message', contains('no longer listed'))),
      );
    });

    test(
        'trust revoked while the decision is suspended: refused, nothing written',
        () async {
      FlutterSecureStorage.setMockInitialValues({});
      trustSenderDevice();
      final envelope = await sealFrom(signer, senderUserId);
      final suspended = Completer<void>();
      final reached = Completer<void>();
      var calls = 0;
      // The first identity read answers "approved", but only after the
      // test revoked the device; later reads see the revocation.
      registerIdentityView((viewer, user) async {
        calls++;
        if (calls == 1) {
          reached.complete();
          await suspended.future;
          return IdentityView(IdentityStatus.tofu, {
            signer.deviceId: CrossSignedDevice(
                identityKey: signer.identityPublicKeyBase64, publicKey: ''),
          });
        }
        return const IdentityView(IdentityStatus.tofu, {});
      });
      final opening = open(envelope, senderUserId);
      await reached.future;
      bumpTrustGeneration(); // the owner revoked the device meanwhile
      suspended.complete();
      await expectLater(
        opening,
        throwsA(isA<Exception>().having((e) => '$e', 'message',
            contains('not a device approved by its owner'))),
      );
      final stored = await const FlutterSecureStorage().readAll();
      expect(stored.keys.where((k) => k.contains('sender_identity')), isEmpty,
          reason: 'neither the pin nor the approval of the stale verdict');
    });
  });
}
