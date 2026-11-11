/// Take a trust decision (is this sender accepted?) against one stable
/// state. Pure: same helper and same cases as web/src/lib/e2ee/stableTrust.ts
/// (web/test/stable-trust.test.mjs, test/stable_trust_test.dart).
///
/// A decision reads the trust state asynchronously (directory, identity,
/// pins), then may write (pin a key, record content, remember the verdict).
/// If anything it depends on changes meanwhile (a reset, a revocation, a pin
/// or policy change, a lost sync: all bump the trust generation), the old
/// verdict must neither be returned nor persisted. So: evaluate, check the
/// generation; commit under [lock] as a compare-and-set ([TrustAttempt.commit]
/// writes only if what it read is still there, false otherwise); check
/// again, and if it moved, [TrustAttempt.rollback] undoes only this
/// attempt's own writes; then start over. After [maxAttempts] unsettled
/// tries the answer is [unsettled] (callers pass their "wait").
library;

class TrustAttempt<T> {
  const TrustAttempt(this.result, {this.commit, this.rollback});

  final T result;

  /// Writes that make the decision durable, as a compare-and-set against
  /// what the attempt read: false (nothing written) when that changed.
  final Future<bool> Function()? commit;

  /// Undo this attempt's own writes, leaving any newer value alone.
  final Future<void> Function()? rollback;
}

Future<T> decideAtStableTrust<T>(
  int Function() generation,
  Future<TrustAttempt<T>> Function() attempt,
  T unsettled, {
  int maxAttempts = 3,
  Future<bool> Function(Future<bool> Function() body)? lock,
}) async {
  final run = lock ?? (Future<bool> Function() body) => body();
  for (var tries = 0; tries < maxAttempts; tries++) {
    final before = generation();
    final outcome = await attempt();
    if (generation() != before) continue;
    final commit = outcome.commit;
    if (commit == null) return outcome.result;
    final settled = await run(() async {
      if (generation() != before) return false;
      if (!await commit()) return false;
      if (generation() != before) {
        await outcome.rollback?.call();
        return false;
      }
      return true;
    });
    if (settled) return outcome.result;
  }
  return unsettled;
}

/// One trust commit at a time (the app's single isolate).
class TrustCommitLock {
  TrustCommitLock._();

  static Future<void> _tail = Future.value();

  static Future<bool> run(Future<bool> Function() body) {
    final result = _tail.then((_) => body());
    _tail = result.then((_) {}, onError: (_) {});
    return result;
  }
}
