/// Which devices of one user may receive a key (message, attachment,
/// reaction, call room key). Pure: same rules and same test cases as
/// web/src/lib/recipientPolicy.ts (web/test/recipient-policy.test.mjs);
/// keep the two identical.
///
/// The server lists devices but is not trusted to: a device it adds (or one
/// added with a stolen session) must never receive a readable copy unless
/// the user, or the device's owner, vouched for it.
library;

/// The user's identity as this device knows it.
enum IdentityStatus {
  /// The user compared codes over this identity.
  verified,

  /// They verified an earlier identity: it changed.
  previouslyVerified,

  /// Seen before, never verified, unchanged since first seen.
  tofu,

  /// Never verified and different from the one first seen.
  tofuChanged,

  /// Anything uncertain (identity unreadable, this device not approved or
  /// its records not synced, cross-signing not running): fail closed.
  unknown,

  /// The server lists the user without a cross-signing identity (older app)
  /// and this account has no record of one. Open only while the server
  /// still admits older apps.
  none,
}

class PolicyDevice {
  const PolicyDevice({
    required this.deviceId,
    required this.identityKey,
    this.publicKey,
  });

  final String deviceId;

  /// v2 identity key (Ed25519, base64): also signs the device's v3 bundle.
  final String identityKey;

  /// RSA message key; null for v3 directory entries (matched on the
  /// identity key alone).
  final String? publicKey;
}

class PolicyKeys {
  const PolicyKeys({required this.identityKey, required this.publicKey});

  final String identityKey;
  final String publicKey;
}

/// Allowed devices (device id → identity key), or null when every listed
/// device may receive (a never-verified user without cross-signing: trust
/// on first use with warnings, the only fail-open case left).
Map<String, String>? allowedDevices({
  required bool strict,
  required IdentityStatus identity,
  required List<PolicyDevice> devices,
  required Map<String, PolicyKeys> verifiedPins,
  required Map<String, PolicyKeys> crossSigned,
  required bool everVerified,
  required bool legacyAllowed,
}) {
  bool sameKeys(PolicyKeys? keys, PolicyDevice device) =>
      keys != null &&
      keys.identityKey == device.identityKey &&
      (device.publicKey == null || keys.publicKey == device.publicKey);

  final ownerApproved = identity == IdentityStatus.verified ||
      (identity == IdentityStatus.tofu && !strict);
  if (identity == IdentityStatus.none &&
      legacyAllowed &&
      !strict &&
      !everVerified) {
    return null;
  }

  final allowed = <String, String>{};
  for (final device in devices) {
    if (device.deviceId.isEmpty || device.identityKey.isEmpty) continue;
    if (sameKeys(verifiedPins[device.deviceId], device) ||
        (ownerApproved && sameKeys(crossSigned[device.deviceId], device))) {
      allowed[device.deviceId] = device.identityKey;
    }
  }
  return allowed;
}

/* ───────────────────────── senders ───────────────────────── */

/// Whether content authenticated as coming from one device (v2 envelope
/// signature, Olm channel, Megolm session, call room key, call offer) is
/// accepted as its user's: the recipient rule applied to the sender, so a
/// device the server adds can neither receive keys nor speak for the user.
/// Same rule as `senderVerdict` in web/src/lib/recipientPolicy.ts.
///
/// - accept: the device is one the user may receive keys on, with the
///   identity key the content is bound to, or (only while trust on first
///   use is open) a listed device; the caller records the content;
/// - history: no longer listed (removed, or revoked by the identity's device
///   list) and this device accepted exactly that key before: only content
///   recorded as accepted back then stays readable; nothing new and no live
///   signal is accepted from it;
/// - wait: not decidable yet (identity unknown): keep it, decide later;
/// - reject: anything else, including a key different from the pinned one
///   that the user's identity does not vouch for.
enum SenderVerdict { accept, history, wait, reject }

/// This device's pin for a sender device: none, the same key, or another.
enum SenderPin { none, same, different }

SenderVerdict senderVerdict({
  required Map<String, String>? allowed,
  required IdentityStatus identity,
  required String deviceId,
  required String? identityKey,
  required bool listed,
  required SenderPin pin,
}) {
  if (allowed != null &&
      identityKey != null &&
      identityKey.isNotEmpty &&
      allowed[deviceId] == identityKey) {
    return SenderVerdict.accept;
  }
  if (pin == SenderPin.different) return SenderVerdict.reject;
  // No longer listed: what was accepted from it before, nothing new.
  if (!listed) {
    if (pin == SenderPin.same) return SenderVerdict.history;
    return identity == IdentityStatus.unknown
        ? SenderVerdict.wait
        : SenderVerdict.reject;
  }
  // No cross-signing anywhere, while older apps are admitted: first use.
  if (allowed == null) return SenderVerdict.accept;
  return identity == IdentityStatus.unknown
      ? SenderVerdict.wait
      : SenderVerdict.reject;
}
