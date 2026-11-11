/**
 * The trust generation: bumped whenever anything a sender or recipient
 * decision depends on may have changed — this device's identity state, a
 * contact's identity, devices or device list, a pin, a verification, strict
 * mode, the signed-in account, the server's minimum app level, a
 * reconnection. Decisions taken under an older generation are taken again
 * (stableTrust.ts), and remembered verdicts are dropped.
 *
 * Shared by the browser's tabs: a bump in one (a pin changed there) reaches
 * the others over a BroadcastChannel, whose decisions in flight start over.
 */

let generation = 0

const channel: BroadcastChannel | null = (() => {
  try {
    return typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel('synvora-trust-generation')
  } catch {
    return null
  }
})()

if (channel) {
  channel.onmessage = () => {
    generation += 1
  }
}

export function currentTrustGeneration(): number {
  return generation
}

export function bumpTrustGeneration(): void {
  generation += 1
  try {
    channel?.postMessage(1)
  } catch {
    // Other tabs re-read on their own next change.
  }
}

/** Trust writes made by sender decisions, one at a time across tabs. */
export function withTrustCommitLock<R>(body: () => Promise<R>): Promise<R> {
  if (typeof navigator !== 'undefined' && 'locks' in navigator) {
    return navigator.locks.request('synvora-trust-commit', body) as Promise<R>
  }
  return body()
}
