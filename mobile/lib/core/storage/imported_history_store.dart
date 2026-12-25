import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';

import '../platform/device_lock.dart' show excludeFromBackup;

/// Where an imported plaintext belongs: it is shown only for this exact
/// message, in this chat, by this author.
class ImportedMessageRef {
  const ImportedMessageRef({
    required this.channelId,
    required this.messageId,
    required this.authorId,
  });

  final String channelId;
  final String messageId;
  final String authorId;

  String get key => '$channelId|$messageId|$authorId';
}

final _id = RegExp(r'^[0-9]{1,24}$');

/// Local store for message history explicitly transferred to this device
/// (from another of the account's devices, or shared by a chat member).
/// These messages were never encrypted to this device's key, so their
/// verified plaintext is kept here and used as a fallback when a chat cannot
/// otherwise be decrypted.
///
/// Every entry belongs to the account that imported it (one file per
/// account) and to the chat, message and author it was imported for: the
/// server cannot have it shown under another chat or author by reusing the
/// message id, and another account signing in on this phone sees nothing of
/// it. Same rules as web/src/lib/importedHistoryStore.ts.
///
/// The files stay on this device: they are kept out of the iCloud backup, and
/// the Android app allows no backup at all.
class ImportedHistoryStore {
  ImportedHistoryStore._();
  static final ImportedHistoryStore instance = ImportedHistoryStore._();

  /// Tests point the store at a temporary directory.
  @visibleForTesting
  Directory? directoryOverride;

  /// Tests pause an import here, between reading and writing its file.
  @visibleForTesting
  Future<void> Function()? beforeWrite;

  /// The signed-in account's entries, and which load filled them: bumped on
  /// every account switch, so a load or import that finishes late can tell
  /// it no longer owns the cache.
  final Map<String, String> _cache = {};
  String? _viewer;
  int _generation = 0;
  Future<void>? _loading;

  /// File writes, one at a time.
  Future<void> _writes = Future.value();

  /// Bumped after every import or account switch, so open chats can fill in
  /// newly readable messages without reopening.
  final ValueNotifier<int> revision = ValueNotifier<int>(0);

  Future<Directory> _directory() async =>
      directoryOverride ?? await getApplicationDocumentsDirectory();

  Future<File> _file(String viewer) async {
    final dir = await _directory();
    final safe = viewer.replaceAll(RegExp(r'[^A-Za-z0-9]'), '');
    return File('${dir.path}/imported_history_v2_$safe.json');
  }

  /// Serve [viewer]'s imported history (null: signed out, nothing). Called
  /// whenever the signed-in account changes.
  Future<void> load(String? viewer) {
    if (viewer == _viewer && _loading != null) return _loading!;
    _viewer = viewer;
    _generation++;
    _cache.clear();
    revision.value++;
    return _loading = _read(viewer, _generation);
  }

  Future<void> _read(String? viewer, int generation) async {
    if (viewer == null) return;
    await _dropUnscopedFile();
    final entries = await _readFile(viewer);
    // Another account signed in meanwhile: this load no longer owns the cache.
    if (generation != _generation) return;
    entries.forEach((key, value) => _cache.putIfAbsent(key, () => value));
    revision.value++;
  }

  Future<Map<String, String>> _readFile(String viewer) async {
    try {
      final file = await _file(viewer);
      if (!await file.exists()) return {};
      // Files written by earlier versions carry no mark yet.
      await excludeFromBackup(file.path);
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is! Map) return {};
      return {
        for (final entry in decoded.entries)
          if (entry.key is String && entry.value is String)
            entry.key as String: entry.value as String,
      };
    } catch (_) {
      // Missing or corrupt store: start empty.
      return {};
    }
  }

  /// The store before it was scoped: plaintext by message id alone, with no
  /// account, chat or author to check it against. It cannot be used safely,
  /// so it is deleted; history shares are imported again (see
  /// [processedShareIds]) and device transfers can be repeated.
  Future<void> _dropUnscopedFile() async {
    try {
      final legacy = File('${(await _directory()).path}/imported_history.json');
      if (await legacy.exists()) await legacy.delete();
    } catch (_) {}
  }

  /// Merge verified items (`channelId`, `messageId`, `authorId`, `content`)
  /// into [viewer]'s history and persist. Writes [viewer]'s own file and
  /// never switches the signed-in account; the in-memory copy is updated only
  /// if [viewer] is still the signed-in account when the import finishes.
  Future<int> importItems(String viewer, List<Map<String, dynamic>> items) async {
    final entries = <String, String>{};
    for (final item in items) {
      final channelId = item['channelId'];
      final messageId = item['messageId'];
      final authorId = item['authorId'];
      final content = item['content'];
      if (channelId is! String ||
          messageId is! String ||
          authorId is! String ||
          content is! String ||
          !_id.hasMatch(channelId) ||
          !_id.hasMatch(messageId) ||
          !_id.hasMatch(authorId) ||
          content.isEmpty) {
        continue;
      }
      entries[ImportedMessageRef(
        channelId: channelId,
        messageId: messageId,
        authorId: authorId,
      ).key] = content;
    }
    if (entries.isEmpty) return 0;
    final done = _writes.then((_) async {
      try {
        final stored = await _readFile(viewer);
        await beforeWrite?.call();
        stored.addAll(entries);
        final file = await _file(viewer);
        // Before any of it is on disk: a backup is not end-to-end encrypted.
        if (!await file.exists()) await file.create();
        await excludeFromBackup(file.path);
        await file.writeAsString(jsonEncode(stored));
      } catch (_) {
        // Best-effort persistence; the in-memory copy still serves this session.
      }
    });
    _writes = done;
    await done;
    // Checked after the last await, with nothing in between: an account that
    // signed in meanwhile never receives these entries.
    if (_viewer == viewer) {
      _cache.addAll(entries);
      revision.value++;
    }
    return entries.length;
  }

  /// History shares (see HomeController.importPendingHistoryShares) this device
  /// has already processed, per user. Kept apart from the plaintext.
  Future<Set<String>> processedShareIds(String userId) async {
    try {
      final file = await _processedFile(userId);
      if (!await file.exists()) return {};
      final decoded = jsonDecode(await file.readAsString());
      return decoded is List ? decoded.whereType<String>().toSet() : {};
    } catch (_) {
      return {};
    }
  }

  Future<void> saveProcessedShareIds(String userId, Set<String> ids) async {
    try {
      final file = await _processedFile(userId);
      final list = ids.toList();
      await file.writeAsString(
        jsonEncode(list.length > 500 ? list.sublist(list.length - 500) : list),
      );
    } catch (_) {
      // Worst case a share is re-imported (idempotent).
    }
  }

  /// Keys of sealed history shares as they came over Olm
  /// (history_share.dart), by the SHA-256 of the share each opens, until
  /// that share is imported. Kept apart from the plaintext.
  Future<Map<String, Map<String, dynamic>>> shareKeys(String userId) async {
    try {
      final file = await _shareKeysFile(userId);
      if (!await file.exists()) return {};
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is! Map) return {};
      return {
        for (final entry in decoded.entries)
          if (entry.key is String && entry.value is Map)
            entry.key as String: Map<String, dynamic>.from(entry.value as Map),
      };
    } catch (_) {
      return {};
    }
  }

  /// Change [userId]'s held share keys, one change at a time.
  Future<void> updateShareKeys(
    String userId,
    void Function(Map<String, Map<String, dynamic>> keys) change,
  ) {
    final run = _shareKeyWrites.then((_) async {
      final keys = await shareKeys(userId);
      change(keys);
      final file = await _shareKeysFile(userId);
      final temp = File('${file.path}.tmp');
      if (!await temp.exists()) await temp.create();
      // The mark stays with the file when it takes its final name.
      await excludeFromBackup(temp.path);
      await temp.writeAsString(jsonEncode(keys), flush: true);
      await temp.rename(file.path);
    });
    _shareKeyWrites = run.catchError((Object _) {});
    return run;
  }

  Future<void> _shareKeyWrites = Future.value();

  Future<File> _shareKeysFile(String userId) async {
    final dir = await _directory();
    final safe = userId.replaceAll(RegExp(r'[^A-Za-z0-9]'), '');
    return File('${dir.path}/history_share_keys_$safe.json');
  }

  Future<File> _processedFile(String userId) async {
    final dir = await _directory();
    final safe = userId.replaceAll(RegExp(r'[^A-Za-z0-9]'), '');
    // v3: every share is processed once more after the store became scoped
    // to account, chat and author (the unscoped one is deleted; re-import is
    // idempotent).
    return File('${dir.path}/history_shares_processed_v3_$safe.json');
  }

  /// Synchronous lookup (after [load]) of the plaintext imported by
  /// [viewer] for exactly [ref]; null for any other account, chat or author.
  String? getContent(String? viewer, ImportedMessageRef ref) {
    if (viewer == null || viewer != _viewer) return null;
    return _cache[ref.key];
  }
}
