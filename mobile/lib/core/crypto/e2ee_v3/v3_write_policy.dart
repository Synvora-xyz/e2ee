/// Which format a new encrypted write uses: v3 (ADR 0002), v2, or none.
/// Pure: same rules and same cases as web/src/lib/e2ee/v3WritePolicy.ts
/// (shared vectors in test-vectors/v3-write-policy-vectors.json); keep the two
/// identical.
///
/// The server decides which devices publish a v3 bundle. Hiding bundles must
/// not push a conversation back to v2, which binds no conversation or
/// message id: a device this account once saw with a valid bundle is
/// remembered for good ([v3Downgrades]), and a conversation where one of
/// them is listed without it is not written at all.
library;

/// One device of the conversation, after the recipient policy.
class PlannedDevice {
  const PlannedDevice({required this.slot, required this.usable});

  /// `user:device`.
  final String slot;

  /// It lists a valid v3 bundle right now.
  final bool usable;
}

/// Devices to remember as v3-capable from now on, and those remembered that
/// now list no bundle.
({List<String> capable, List<String> downgraded}) v3Downgrades(
  List<PlannedDevice> devices,
  Set<String> known,
) {
  final capable = <String>[];
  final downgraded = <String>[];
  for (final device in devices) {
    if (device.usable) {
      if (!known.contains(device.slot)) capable.add(device.slot);
    } else if (known.contains(device.slot)) {
      downgraded.add(device.slot);
    }
  }
  return (capable: capable, downgraded: downgraded);
}

/// Why a write is refused: the devices could not be checked while v3 was
/// seen in the conversation before (or v2 is not written at all); a device
/// that had v3 lists no bundle; a device never had v3 and this build writes
/// no v2.
enum WriteBlocked { unchecked, downgraded, v2Only }

/// v3, v2 (null blocked), or the reason it is refused.
({bool v3, WriteBlocked? blocked}) writeDecision({
  /// The core's plan, or null when it could not be made (offline, no engine).
  required ({bool writeV3, int downgraded})? plan,

  /// Some member device was seen with a v3 bundle before.
  required bool knownV3,

  /// This build still writes v2 (`ApiClient.v2WriteBuildAllowed`).
  required bool v2Allowed,
}) {
  if (plan == null) {
    return !v2Allowed || knownV3
        ? (v3: false, blocked: WriteBlocked.unchecked)
        : (v3: false, blocked: null);
  }
  if (plan.downgraded > 0) return (v3: false, blocked: WriteBlocked.downgraded);
  if (plan.writeV3) return (v3: true, blocked: null);
  return v2Allowed
      ? (v3: false, blocked: null)
      : (v3: false, blocked: WriteBlocked.v2Only);
}
