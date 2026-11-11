import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/recipient_policy.dart';

// Same cases as web/test/recipient-policy.test.mjs.
void main() {
  const phone = PolicyDevice(deviceId: '1', identityKey: 'I1', publicKey: 'P1');
  const laptop =
      PolicyDevice(deviceId: '2', identityKey: 'I2', publicKey: 'P2');
  const ghost = PolicyDevice(deviceId: '9', identityKey: 'I9', publicKey: 'P9');
  PolicyKeys keys(PolicyDevice d) =>
      PolicyKeys(identityKey: d.identityKey, publicKey: d.publicKey!);

  List<String>? ids(Map<String, String>? result) =>
      result == null ? null : (result.keys.toList()..sort());

  Map<String, String>? run({
    bool strict = false,
    IdentityStatus identity = IdentityStatus.none,
    List<PolicyDevice> devices = const [phone, laptop, ghost],
    Map<String, PolicyKeys> verifiedPins = const {},
    Map<String, PolicyKeys> crossSigned = const {},
    bool everVerified = false,
    bool legacyAllowed = true,
  }) =>
      allowedDevices(
        strict: strict,
        identity: identity,
        devices: devices,
        verifiedPins: verifiedPins,
        crossSigned: crossSigned,
        everVerified: everVerified,
        legacyAllowed: legacyAllowed,
      );

  test(
      'a never-verified user without cross-signing stays trust-on-first-use '
      'while older apps are admitted', () {
    expect(run(), isNull);
    expect(ids(run(legacyAllowed: false)), isEmpty);
  });

  test('anything uncertain fails closed', () {
    expect(
      ids(run(
        identity: IdentityStatus.unknown,
        crossSigned: {'1': keys(phone), '9': keys(ghost)},
      )),
      isEmpty,
    );
  });

  test('strict mode never trusts unverified (auto-pinned) devices', () {
    expect(ids(run(strict: true)), isEmpty);
    expect(ids(run(strict: true, verifiedPins: {'1': keys(phone)})), ['1']);
  });

  test('first-use identity: only devices its owner approved', () {
    final signed = {'1': keys(phone), '2': keys(laptop)};
    expect(ids(run(identity: IdentityStatus.tofu, crossSigned: signed)),
        ['1', '2']);
    expect(
        ids(run(
            identity: IdentityStatus.tofu, crossSigned: signed, strict: true)),
        isEmpty);
  });

  test('a changed or unreadable identity stops everything but code-verified',
      () {
    final signed = {'1': keys(phone), '9': keys(ghost)};
    for (final identity in [
      IdentityStatus.tofuChanged,
      IdentityStatus.previouslyVerified,
      IdentityStatus.unknown,
    ]) {
      expect(ids(run(identity: identity, crossSigned: signed)), isEmpty);
    }
    expect(
      ids(run(
        identity: IdentityStatus.previouslyVerified,
        crossSigned: signed,
        verifiedPins: {'2': keys(laptop)},
      )),
      ['2'],
    );
  });

  test('a verified identity trusts what it signs, with the exact keys signed',
      () {
    const swapped =
        PolicyDevice(deviceId: '2', identityKey: 'I2', publicKey: 'OTHER');
    final result = run(
      identity: IdentityStatus.verified,
      devices: const [phone, swapped],
      crossSigned: {'1': keys(phone), '2': keys(laptop)},
    );
    expect(ids(result), ['1']);
    expect(result!['1'], 'I1');
  });

  test('once anything was verified, a user without cross-signing is restricted',
      () {
    expect(
        ids(run(everVerified: true, verifiedPins: {'1': keys(phone)})), ['1']);
  });

  // Senders: the same rule decides whose content is accepted.
  SenderVerdict sender({
    Map<String, String>? allowed = const {'1': 'I1'},
    bool legacyOpen = false,
    IdentityStatus identity = IdentityStatus.tofu,
    String deviceId = '1',
    String? identityKey = 'I1',
    bool listed = true,
    SenderPin pin = SenderPin.none,
  }) =>
      senderVerdict(
        allowed: legacyOpen ? null : allowed,
        identity: identity,
        deviceId: deviceId,
        identityKey: identityKey,
        listed: listed,
        pin: pin,
      );

  test('sender: a device its owner approved, with the approved key', () {
    expect(sender(), SenderVerdict.accept);
    expect(sender(pin: SenderPin.same), SenderVerdict.accept);
  });

  test(
      'sender: a device the server added is refused, or waits while trust is unknown',
      () {
    expect(sender(deviceId: '9', identityKey: 'I9'), SenderVerdict.reject);
    expect(
        sender(
            deviceId: '9',
            identityKey: 'I9',
            identity: IdentityStatus.unknown,
            allowed: const {}),
        SenderVerdict.wait);
    expect(
        sender(
            deviceId: '9',
            identityKey: 'I9',
            identity: IdentityStatus.tofuChanged,
            allowed: const {}),
        SenderVerdict.reject);
  });

  test('sender: content bound to another key than the approved one is refused',
      () {
    expect(sender(identityKey: 'I9'), SenderVerdict.reject);
    expect(sender(identityKey: null), SenderVerdict.reject);
  });

  test(
      'sender: a changed pinned key blocks unless the identity vouches for the new one',
      () {
    expect(sender(deviceId: '9', identityKey: 'I9', pin: SenderPin.different),
        SenderVerdict.reject);
    expect(sender(legacyOpen: true, pin: SenderPin.different),
        SenderVerdict.reject);
    expect(sender(pin: SenderPin.different), SenderVerdict.accept);
  });

  test(
      'sender: first-use trust only for listed devices, without cross-signing, while older apps are admitted',
      () {
    expect(sender(legacyOpen: true, deviceId: '9', identityKey: 'I9'),
        SenderVerdict.accept);
    expect(
        sender(
            legacyOpen: true,
            deviceId: '9',
            identityKey: 'I9',
            listed: false,
            pin: SenderPin.same),
        SenderVerdict.history);
    expect(
        sender(
            legacyOpen: true,
            deviceId: '9',
            identityKey: 'I9',
            listed: false,
            pin: SenderPin.none),
        SenderVerdict.reject);
  });

  test(
      'sender: a removed device keeps recorded content only, even one its owner approved',
      () {
    // A stolen laptop removed from the account: its keys sign nothing new.
    SenderVerdict removed({
      IdentityStatus identity = IdentityStatus.tofu,
      SenderPin pin = SenderPin.same,
    }) =>
        sender(
            allowed: const {},
            identity: identity,
            deviceId: '9',
            identityKey: 'I9',
            listed: false,
            pin: pin);
    expect(removed(), SenderVerdict.history);
    expect(removed(identity: IdentityStatus.verified), SenderVerdict.history);
    expect(removed(identity: IdentityStatus.unknown), SenderVerdict.history);
    expect(removed(pin: SenderPin.none), SenderVerdict.reject);
    expect(removed(pin: SenderPin.none, identity: IdentityStatus.unknown),
        SenderVerdict.wait);
  });
}
