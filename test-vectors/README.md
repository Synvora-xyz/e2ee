# Test vectors

Shared expectations that both clients must reproduce byte for byte.

| File | Used by |
|---|---|
| `e2ee-test-vectors.json` | v2 envelope: canonical signing input, signature and decryption (`web/test/e2ee-vectors.test.mjs`, `mobile/test/e2ee_vectors_test.dart`). Regenerate with `node scripts/generate-e2ee-test-vectors.mjs`. |
| `contact-safety-code-vectors.json` | Contact safety code (`web/test/contact-safety-code.test.mjs`, `mobile/test/contact_safety_code_test.dart`). |
| `history-transfer-vectors.json` | History transfer between own devices: exact blob from fixed inputs, and its opening (`web/test/history-transfer.test.mjs`, `mobile/test/history_transfer_test.dart`). |
| `history-share-vectors.json` | History shared with a later member: exact sealed blob from fixed inputs, and its opening (`web/test/history-share.test.mjs`, `mobile/test/history_share_seal_test.dart`). |

Changing the envelope field order or the signing input changes these
vectors and breaks both tests by design.
