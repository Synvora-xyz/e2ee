/**
 * Which format a new encrypted write uses: v3 (ADR 0002), v2, or none.
 * Pure and dependency-free so the same rules are tested here
 * (web/test/v3-write-policy.test.mjs) and in
 * mobile/lib/core/crypto/e2ee_v3/v3_write_policy.dart; keep the two
 * identical.
 *
 * The server decides which devices publish a v3 bundle. Hiding bundles must
 * not push a conversation back to v2, which binds no conversation or
 * message id: a device this account once saw with a valid bundle is
 * remembered for good (`v3Downgrades`), and a conversation where one of
 * them is listed without it is not written at all.
 */

/** One device of the conversation, after the recipient policy: `user:device`. */
export interface PlannedDevice {
  slot: string
  /** It lists a valid v3 bundle right now. */
  usable: boolean
}

/**
 * Devices to remember as v3-capable from now on, and those remembered that
 * now list no bundle.
 */
export function v3Downgrades(
  devices: PlannedDevice[],
  known: ReadonlySet<string>,
): { capable: string[]; downgraded: string[] } {
  const capable: string[] = []
  const downgraded: string[] = []
  for (const device of devices) {
    if (device.usable) {
      if (!known.has(device.slot)) capable.push(device.slot)
    } else if (known.has(device.slot)) {
      downgraded.push(device.slot)
    }
  }
  return { capable, downgraded }
}

export type WriteDecision =
  | { write: 'v3' }
  | { write: 'v2' }
  /**
   * `unchecked`: the devices could not be checked while v3 was seen in the
   * conversation before (or v2 is not written at all); `downgraded`: a
   * device that had v3 lists no bundle; `v2_only`: a device has never had
   * v3 and this build writes no v2.
   */
  | { blocked: 'unchecked' | 'downgraded' | 'v2_only' }

export function writeDecision(input: {
  /** The core's plan, or null when it could not be made (offline, no engine). */
  plan: { writeV3: boolean; downgraded: number } | null
  /** Some member device was seen with a v3 bundle before. */
  knownV3: boolean
  /** This build still writes v2 (V2_WRITE_BUILD_ALLOWED). */
  v2Allowed: boolean
}): WriteDecision {
  const { plan, knownV3, v2Allowed } = input
  if (!plan) return !v2Allowed || knownV3 ? { blocked: 'unchecked' } : { write: 'v2' }
  if (plan.downgraded > 0) return { blocked: 'downgraded' }
  if (plan.writeV3) return { write: 'v3' }
  return v2Allowed ? { write: 'v2' } : { blocked: 'v2_only' }
}
