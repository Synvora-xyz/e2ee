/// The trust generation: bumped whenever anything a sender or recipient
/// decision depends on may have changed (this device's identity state, a
/// contact's identity, devices or device list, a pin, a verification, strict
/// mode, the signed-in account, the server's minimum app level, a
/// reconnection). Decisions taken under an older generation are taken again
/// (stable_trust.dart), and remembered verdicts are dropped. Same rule as
/// web/src/lib/e2ee/trustGeneration.ts.
library;

int _generation = 0;

int currentTrustGeneration() => _generation;

void bumpTrustGeneration() => _generation++;
