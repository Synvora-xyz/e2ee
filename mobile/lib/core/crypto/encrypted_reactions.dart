import 'dart:convert';
import 'dart:math';

/// Reactions in end-to-end encrypted conversations travel encrypted: the
/// server stores an opaque random id ("e2ee:<32 hex>") and a ciphertext of
/// `{type, message_id, reaction_id, emoji}`, encrypted like a message. The
/// payload names the message and the id, so the server cannot move a
/// reaction to another message or replay it. Same format as
/// web/src/lib/reactions.ts.
const encryptedReactionPrefix = 'e2ee:';

final _idPattern = RegExp(r'^e2ee:[0-9a-f]{32}$');

bool isEncryptedReactionId(String value) => _idPattern.hasMatch(value);

String newEncryptedReactionId([Random? random]) {
  final source = random ?? Random.secure();
  final hex = List.generate(
    16,
    (_) => source.nextInt(256).toRadixString(16).padLeft(2, '0'),
  ).join();
  return '$encryptedReactionPrefix$hex';
}

String encodeReactionPayload(
  String messageId,
  String reactionId,
  String emoji,
) =>
    jsonEncode({
      'type': 'reaction',
      'message_id': messageId,
      'reaction_id': reactionId,
      'emoji': emoji,
    });

/// The emoji in a decrypted payload, or null when it is malformed or names
/// another message or id.
String? parseReactionPayload(
  String text,
  String messageId,
  String reactionId,
) {
  try {
    final payload = jsonDecode(text);
    if (payload is! Map) return null;
    if (payload['type'] != 'reaction' ||
        payload['message_id'] != messageId ||
        payload['reaction_id'] != reactionId) {
      return null;
    }
    final emoji = payload['emoji'];
    if (emoji is! String || emoji.isEmpty) return null;
    // Same limit as the web (JavaScript string length = UTF-16 units).
    if (emoji.length > 64 || emoji.startsWith(encryptedReactionPrefix)) {
      return null;
    }
    return emoji;
  } catch (_) {
    return null;
  }
}

/// A decrypted encrypted reaction.
class EncryptedReaction {
  const EncryptedReaction({
    required this.messageId,
    required this.userId,
    required this.emoji,
  });

  final String messageId;
  final String userId;
  final String emoji;
}
