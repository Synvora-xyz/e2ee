// Trust decisions against a stable state (lib/core/crypto/stable_trust.dart);
// the same cases run in web/test/stable-trust.test.mjs.
//
//   flutter test test/stable_trust_test.dart

import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/stable_trust.dart';

/// A trust state a test can change while a decision is suspended. [revoke]
/// is what another writer does: it changes the pin and bumps the generation.
class _World {
  int generation = 0;
  bool revoked = false;
  String pin = 'old';

  void revoke() {
    revoked = true;
    pin = 'revoked';
    generation++;
  }
}

Future<String> _decide(
  _World w, {
  Future<void> Function()? duringEvaluation,
  Future<void> Function()? duringCommit,
}) =>
    decideAtStableTrust<String>(() => w.generation, () async {
      final accepted = !w.revoked;
      final read = w.pin;
      // The query is suspended here; the test changes trust meanwhile.
      await duringEvaluation?.call();
      if (!accepted) return const TrustAttempt('reject');
      return TrustAttempt(
        'accept',
        commit: () async {
          if (w.pin != read) return false; // compare-and-set
          w.pin = 'approved';
          await duringCommit?.call();
          return true;
        },
        rollback: () async {
          // Only our own write.
          if (w.pin == 'approved') w.pin = read;
        },
      );
    }, 'wait', lock: TrustCommitLock.run);

void main() {
  test('a stable state: the decision and its writes stand', () async {
    final w = _World();
    expect(await _decide(w), 'accept');
    expect(w.pin, 'approved');
  });

  test(
      'trust revoked while the query is suspended: decided again, refused, nothing written',
      () async {
    final w = _World();
    var once = false;
    final verdict = await _decide(w, duringEvaluation: () async {
      if (!once) {
        once = true;
        w.revoke();
      }
    });
    expect(verdict, 'reject');
    expect(w.pin, 'revoked');
  });

  test(
      'trust revoked while writing: the revocation stands, the old pin is not brought back',
      () async {
    final w = _World();
    var once = false;
    final verdict = await _decide(w, duringCommit: () async {
      if (!once) {
        once = true;
        w.revoke();
      }
    });
    expect(verdict, 'reject');
    expect(w.pin, 'revoked');
  });

  test(
      'the state changed between reading and writing: nothing is written, decided again',
      () async {
    final w = _World();
    var once = false;
    final verdict = await decideAtStableTrust<String>(() => w.generation,
        () async {
      final read = w.pin;
      if (!once) {
        once = true;
        w.pin = 'someone-else'; // a write without a generation bump
      }
      return TrustAttempt('accept', commit: () async {
        if (w.pin != read) return false;
        w.pin = 'approved';
        return true;
      });
    }, 'wait');
    expect(verdict, 'accept');
    expect(w.pin, 'approved');
  });

  test('a state that never settles: wait, nothing written', () async {
    final w = _World();
    final verdict =
        await _decide(w, duringEvaluation: () async => w.generation++);
    expect(verdict, 'wait');
    expect(w.pin, 'old');
  });

  test('commits run one at a time under the lock', () async {
    var running = 0;
    var overlapped = false;
    await Future.wait(List.generate(
        3,
        (_) => TrustCommitLock.run(() async {
              running++;
              if (running > 1) overlapped = true;
              await Future<void>.delayed(const Duration(milliseconds: 5));
              running--;
              return true;
            })));
    expect(overlapped, isFalse);
  });
}
