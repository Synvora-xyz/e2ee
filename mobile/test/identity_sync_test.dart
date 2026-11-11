// Identity-records sync rules (mobile side): same cases as
// web/test/identity-sync.test.mjs. Chain verification (grafts, gaps) lives
// in synvora-e2ee (identity_records.rs tests).
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/identity_sync.dart';

void main() {
  test('a sync that started before an invalidation does not count as fresh',
      () async {
    final freshness = RecordsFreshness();
    final pendingGet = Completer<void>();
    final run = () async {
      final token = freshness.begin();
      await pendingGet.future; // GET /manifest in flight
      return freshness.complete(token);
    }();
    freshness.invalidate(); // RESUMED / account event meanwhile
    pendingGet.complete();
    expect(await run, isFalse);
    expect(freshness.isFresh, isFalse);
    expect(freshness.complete(freshness.begin()), isTrue);
    expect(freshness.isFresh, isTrue);
    freshness.invalidate();
    expect(freshness.isFresh, isFalse);
  });

  test('only checkpoints the device can hold against its history count', () {
    expect(checkpointComparable(8, 5, null), isTrue);
    expect(checkpointComparable(3, 5, 'f' * 64), isTrue);
    expect(checkpointComparable(3, 5, null), isFalse);
  });

  test('a checkpoint whose first sends are dropped is sent again until acked',
      () {
    var now = DateTime(2026);
    final gossip = CheckpointGossip(now: () => now);
    const devices = ['A', 'B'];
    final tag = checkpointTag((version: 4, hash: 'd' * 64));
    gossip.setCheckpoint(tag);
    expect(gossip.due(devices), devices);
    for (final id in devices) {
      gossip.noteSent(id);
    }
    expect(gossip.due(devices), isEmpty);
    expect(gossip.nextRetryIn(devices), gossipFirstRetry);
    now = now.add(gossipFirstRetry);
    expect(gossip.due(devices), devices);
    for (final id in devices) {
      gossip.noteSent(id);
    }
    gossip.noteAck('A', tag);
    gossip.noteAck('B', checkpointTag((version: 3, hash: 'e' * 64)));
    now = now.add(gossipFirstRetry * 2);
    expect(gossip.due(devices), ['B']);
    for (var i = 0; i < 20; i++) {
      gossip.noteSent('B');
      now = now.add(gossipMaxRetry);
    }
    expect(gossip.due(devices), ['B'], reason: 'capped backoff, still retried');
    gossip.noteAck('B', tag);
    expect(gossip.due(devices), isEmpty);
    expect(gossip.nextRetryIn(devices), isNull);
    gossip.setCheckpoint(checkpointTag((version: 5, hash: 'd' * 64)));
    expect(gossip.due(devices), devices);
  });

  test('a restored sender vouches for nothing', () {
    final fromRestored = (version: 12, hash: 'a' * 64);
    expect(vouchedPeer(null, fromRestored, true), isNull);
    final fromEstablished = (version: 11, hash: 'b' * 64);
    expect(vouchedPeer(null, fromEstablished, false), fromEstablished);
    expect(vouchedPeer(fromEstablished, (version: 9, hash: 'c' * 64), false),
        fromEstablished);
  });

  test('decisions carry the next revision; a concurrent winner is reported',
      () {
    expect(nextRecordRev(null), 1);
    expect(nextRecordRev({'rev': 4}), 5);
    final written = {'master': 'M', 'state': 'removed', 'rev': 5};
    expect(decisionKept(written, {...written}), isTrue);
    expect(decisionKept({...written, 'state': 'verified'}, written), isFalse);
    expect(decisionKept(written, null), isFalse);
  });

  test('a device never swaps its own history for another checkpoint itself',
      () {
    final mine = (version: 5, hash: 'a' * 64);
    final peerOnB = (version: 4990, hash: 'b' * 64);
    expect(planChain(verified: mine, remoteVersion: 9, oldest: 1, peer: null),
        const FollowChain(ChainFrom.verified, 5));
    expect(
        planChain(
            verified: mine,
            remoteVersion: 9007199254740991,
            oldest: 1,
            peer: peerOnB),
        isA<StaleChain>());
    expect(
        planChain(
            verified: mine, remoteVersion: 5000, oldest: 3001, peer: peerOnB),
        isA<StaleChain>(),
        reason: 'divergence pruned, then the other branch let through');
    expect(planChain(verified: mine, remoteVersion: 4, oldest: 1, peer: null),
        isNull);
    expect(
        realignTarget(
            verified: mine, remoteVersion: 5000, oldest: 3001, peer: peerOnB),
        peerOnB);
    expect(
        realignTarget(
            verified: mine, remoteVersion: 5000, oldest: 4995, peer: peerOnB),
        isNull);
  });

  test('a device with no history starts from version 1 or a vouched one', () {
    final peer = (version: 4990, hash: 'd' * 64);
    expect(planChain(verified: null, remoteVersion: 3, oldest: 1, peer: null),
        const FollowChain(ChainFrom.genesis, 0));
    expect(
        planChain(verified: null, remoteVersion: 5000, oldest: 3001, peer: peer),
        const FollowChain(ChainFrom.peer, 4990));
    expect(
        planChain(verified: null, remoteVersion: 5000, oldest: 3001, peer: null),
        isNull);
  });
}
