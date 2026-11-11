import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/crypto/encrypted_reactions.dart';

void main() {
  test('ids are random and well formed', () {
    final a = newEncryptedReactionId();
    final b = newEncryptedReactionId();
    expect(isEncryptedReactionId(a), isTrue);
    expect(a, isNot(b));
    expect(isEncryptedReactionId('👍'), isFalse);
    expect(isEncryptedReactionId('e2ee:ABCDEF0123456789abcdef0123456789'),
        isFalse);
  });

  test('payload round-trips and is bound to message and id', () {
    final id = newEncryptedReactionId();
    final text = encodeReactionPayload('42', id, '🎉');
    expect(parseReactionPayload(text, '42', id), '🎉');
    expect(parseReactionPayload(text, '43', id), isNull);
    expect(parseReactionPayload(text, '42', newEncryptedReactionId()), isNull);
    expect(parseReactionPayload('not json', '42', id), isNull);
    expect(
      parseReactionPayload(encodeReactionPayload('42', id, id), '42', id),
      isNull,
    );
  });
}
