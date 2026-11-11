/// Pure pieces of the identity-records sync (cross_signing.dart): freshness
/// and the checkpoint exchange between the account's devices. Same rules as
/// web/src/lib/e2ee/identitySync.ts (tests: test/identity_sync_test.dart,
/// web/test/identity-sync.test.mjs).
library;

import 'dart:math';

/// Whether the records were synced since the last event that may have
/// changed them. Each sync takes a token when it starts; one started before
/// an invalidation cannot mark the records fresh (nor report success) when
/// it finishes after it.
class RecordsFreshness {
  int _epoch = 0;
  bool _synced = false;

  int begin() => _epoch;

  void invalidate() {
    _epoch++;
    _synced = false;
  }

  /// False when the records were invalidated since [token] was taken.
  bool complete(int token) {
    if (token != _epoch) return false;
    _synced = true;
    return true;
  }

  bool get isFresh => _synced;
}

typedef Checkpoint = ({int version, String hash});

String checkpointTag(Checkpoint checkpoint) =>
    '${checkpoint.version}:${checkpoint.hash}';

/// Whether a checkpoint another device sent can be held against this
/// device's history: a version this device still has to verify (the chain
/// check will meet it), or one whose hash it remembers.
bool checkpointComparable(int version, int verifiedVersion, String? knownHash) =>
    version > verifiedVersion || knownHash != null;

/// The checkpoint to keep as "vouched for by another device" after a sender
/// sent [checkpoint]. A device still restored from a backup (web) knows
/// nothing past it, so it vouches for nothing.
Checkpoint? vouchedPeer(
    Checkpoint? current, Checkpoint checkpoint, bool senderRestored) {
  if (senderRestored) return current;
  return current != null && current.version >= checkpoint.version
      ? current
      : checkpoint;
}

/// Revision of a new decision about a contact: one past the one synced.
int nextRecordRev(Map? existing) =>
    ((existing?['rev'] as num?)?.toInt() ?? 0) + 1;

/// Whether the decision this device wrote survived the merge (a concurrent
/// decision on the same revision may win: the more restrictive one).
bool decisionKept(Map written, Map? merged) =>
    merged != null &&
    merged['master'] == written['master'] &&
    merged['state'] == written['state'] &&
    ((merged['rev'] as num?)?.toInt() ?? 0) ==
        ((written['rev'] as num?)?.toInt() ?? 0);

/// Longest chain a device follows in one sync (the server keeps no more).
const maxChainDistance = 2000;

bool _chainReachable(int from, int remoteVersion, int? oldest) =>
    remoteVersion - from <= maxChainDistance &&
    (from == remoteVersion || (oldest != null && oldest <= from + 1));

/// How to reach [remoteVersion]: continue this device's own history; if
/// the server no longer keeps the link from it, [ChainPlan.stale] (stay
/// restricted until the user realigns — adopting another device's
/// checkpoint silently could hide a fork). Only a device with no history
/// yet starts from version 1 or a vouched checkpoint.
enum ChainFrom { verified, genesis, peer }

sealed class ChainPlan {
  const ChainPlan();
  static const stale = StaleChain();
}

class FollowChain extends ChainPlan {
  const FollowChain(this.from, this.version);
  final ChainFrom from;
  final int version;

  @override
  bool operator ==(Object other) =>
      other is FollowChain && other.from == from && other.version == version;

  @override
  int get hashCode => Object.hash(from, version);
}

class StaleChain extends ChainPlan {
  const StaleChain();
}

/// Null: refuse.
ChainPlan? planChain({
  required Checkpoint? verified,
  required int remoteVersion,
  required int? oldest,
  required Checkpoint? peer,
}) {
  if (verified != null) {
    if (remoteVersion < verified.version) return null;
    return _chainReachable(verified.version, remoteVersion, oldest)
        ? FollowChain(ChainFrom.verified, verified.version)
        : ChainPlan.stale;
  }
  if (_chainReachable(0, remoteVersion, oldest)) {
    return const FollowChain(ChainFrom.genesis, 0);
  }
  if (peer != null &&
      peer.version <= remoteVersion &&
      _chainReachable(peer.version, remoteVersion, oldest)) {
    return FollowChain(ChainFrom.peer, peer.version);
  }
  return null;
}

/// The explicit "realign with my other devices" action for a stale device:
/// a vouched checkpoint newer than its own, and reachable.
Checkpoint? realignTarget({
  required Checkpoint? verified,
  required int remoteVersion,
  required int? oldest,
  required Checkpoint? peer,
}) {
  if (peer == null ||
      peer.version <= (verified?.version ?? 0) ||
      peer.version > remoteVersion) {
    return null;
  }
  return _chainReachable(peer.version, remoteVersion, oldest) ? peer : null;
}

const gossipFirstRetry = Duration(seconds: 30);
const gossipMaxRetry = Duration(minutes: 30);

class _Delivery {
  bool acked = false;
  int attempts = 0;
  DateTime lastSent = DateTime.fromMillisecondsSinceEpoch(0);
}

/// Which of the account's devices still need this device's checkpoint. A
/// checkpoint counts as delivered only once the other device acknowledges it
/// (over Olm); until then it is sent again with backoff, so a server that
/// drops the first copies cannot keep two devices from comparing histories.
class CheckpointGossip {
  CheckpointGossip({DateTime Function()? now}) : _now = now ?? DateTime.now;

  final DateTime Function() _now;
  String? _tag;
  final Map<String, _Delivery> _devices = {};

  /// The checkpoint to deliver; a new one restarts delivery to everyone.
  void setCheckpoint(String tag) {
    if (tag == _tag) return;
    _tag = tag;
    _devices.clear();
  }

  Duration _retryDelay(int attempts) {
    final ms = gossipFirstRetry.inMilliseconds * pow(2, max(0, attempts - 1));
    return Duration(
        milliseconds: min(ms.toInt(), gossipMaxRetry.inMilliseconds));
  }

  /// Devices to send to now: not acknowledged, and their backoff elapsed.
  List<String> due(List<String> deviceIds) {
    if (_tag == null) return const [];
    final now = _now();
    return [
      for (final id in deviceIds)
        if (_devices[id] == null ||
            (!_devices[id]!.acked &&
                now.difference(_devices[id]!.lastSent) >=
                    _retryDelay(_devices[id]!.attempts)))
          id,
    ];
  }

  /// A send was attempted (whether or not it went through).
  void noteSent(String deviceId) {
    final state = _devices.putIfAbsent(deviceId, _Delivery.new);
    state.attempts++;
    state.lastSent = _now();
  }

  /// The device acknowledged [tag]; an acknowledgement of an older one is
  /// ignored.
  void noteAck(String deviceId, String tag) {
    if (tag != _tag) return;
    _devices.putIfAbsent(deviceId, _Delivery.new).acked = true;
  }

  /// Time until the next retry is due, or null when nothing is pending.
  Duration? nextRetryIn(List<String> deviceIds) {
    if (_tag == null) return null;
    final now = _now();
    Duration? next;
    for (final id in deviceIds) {
      final state = _devices[id];
      if (state == null) return Duration.zero;
      if (state.acked) continue;
      var wait = state.lastSent.add(_retryDelay(state.attempts)).difference(now);
      if (wait.isNegative) wait = Duration.zero;
      if (next == null || wait < next) next = wait;
    }
    return next;
  }

  void reset() {
    _tag = null;
    _devices.clear();
  }
}
