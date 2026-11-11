/**
 * Take a trust decision (is this sender accepted?) against one stable state.
 * Pure, with no app imports, so it is tested on its own
 * (web/test/stable-trust.test.mjs); the same helper is
 * mobile/lib/core/crypto/stable_trust.dart.
 *
 * A decision reads the trust state asynchronously (directory, identity,
 * pins), then may write (pin a key, record content, remember the verdict).
 * If anything it depends on changes meanwhile — a reset, a revocation, a
 * pin or policy change, a lost sync, another tab's change: all bump the
 * trust generation — the old verdict must neither be returned nor
 * persisted. So:
 *
 * - evaluate, then check the generation;
 * - commit under `lock` (one writer at a time, across tabs), as a
 *   compare-and-set: `commit` writes only if what it read is still there,
 *   and returns false otherwise;
 * - check the generation again; if it moved, `rollback` undoes only the
 *   values this attempt wrote (never one written since by someone else);
 * - then start over. After `maxAttempts` unsettled tries the answer is
 *   `unsettled` (callers pass their "wait": the content is read again
 *   later).
 */

export interface TrustAttempt<T> {
  result: T
  /**
   * Writes that make the decision durable, as a compare-and-set against what
   * the attempt read: false (nothing written) when that changed.
   */
  commit?: () => Promise<boolean>
  /** Undo this attempt's own writes, leaving any newer value alone. */
  rollback?: () => Promise<void>
}

export async function decideAtStableTrust<T>(
  generation: () => number,
  attempt: () => Promise<TrustAttempt<T>>,
  unsettled: T,
  options: {
    maxAttempts?: number
    lock?: <R>(body: () => Promise<R>) => Promise<R>
  } = {},
): Promise<T> {
  const maxAttempts = options.maxAttempts ?? 3
  const lock = options.lock ?? (<R>(body: () => Promise<R>) => body())
  for (let tries = 0; tries < maxAttempts; tries += 1) {
    const before = generation()
    const outcome = await attempt()
    if (generation() !== before) continue
    const commit = outcome.commit
    if (!commit) return outcome.result
    const settled = await lock(async () => {
      if (generation() !== before) return false
      if (!(await commit())) return false
      if (generation() !== before) {
        await outcome.rollback?.()
        return false
      }
      return true
    })
    if (settled) return outcome.result
  }
  return unsettled
}
