import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';

/// Signed v2 content (by envelope signature) this account accepted.
///
/// It is all a device keeps once it is no longer listed (removed, or
/// revoked by its identity's device list): content recorded here stays
/// readable and nothing new is accepted from it (`SenderVerdict.history`). Same rule as the
/// `synvora_message_sender_accepted` records in web/src/lib/messageE2ee.ts.
///
/// An append-only log per account of `digest<TAB>.` lines (the end marker
/// drops a line torn by a crash), and `digest<TAB>-` when a record is undone
/// (a decision rolled back, stable_trust.dart); never compacted. Digests of
/// signatures only: nothing secret.
class AcceptedContentStore {
  AcceptedContentStore._();
  static final AcceptedContentStore instance = AcceptedContentStore._();

  /// Tests point the store at a temporary directory.
  @visibleForTesting
  Directory? directoryOverride;

  final Map<String, Future<Set<String>>> _loaded = {};
  Future<void> _writes = Future.value();

  Future<File> _file(String viewer) async {
    final dir = directoryOverride ?? await getApplicationSupportDirectory();
    final safe = viewer.replaceAll(RegExp(r'[^A-Za-z0-9]'), '');
    return File('${dir.path}/e2ee_accepted_content_$safe.log');
  }

  Future<Set<String>> _load(String viewer) => _loaded[viewer] ??= () async {
        final file = await _file(viewer);
        final records = <String>{};
        if (await file.exists()) {
          for (final line in await file.readAsLines()) {
            final parts = line.split('\t');
            if (parts.length != 2 || parts[0].isEmpty) continue;
            if (parts[1] == '.') records.add(parts[0]);
            if (parts[1] == '-') records.remove(parts[0]);
          }
        }
        return records;
      }();

  static Future<String> _digest(String signature) async {
    final hash = await Sha256().hash(utf8.encode(signature));
    return base64Encode(hash.bytes);
  }

  /// Whether [viewer] accepted the content signed with [signature] before.
  Future<bool> contains(String viewer, String signature) async =>
      (await _load(viewer)).contains(await _digest(signature));

  /// Record that [viewer] accepted the content signed with [signature].
  Future<void> add(String viewer, String signature) async {
    final digest = await _digest(signature);
    final records = await _load(viewer);
    if (!records.add(digest)) return;
    final file = await _file(viewer);
    _writes = _writes.then((_) => file.writeAsString(
          '$digest\t.\n',
          mode: FileMode.append,
          flush: true,
        ));
    await _writes;
  }

  /// Undo [add] (the decision that recorded it was rolled back).
  Future<void> remove(String viewer, String signature) async {
    final digest = await _digest(signature);
    final records = await _load(viewer);
    if (!records.remove(digest)) return;
    final file = await _file(viewer);
    _writes = _writes.then((_) => file.writeAsString(
          '$digest\t-\n',
          mode: FileMode.append,
          flush: true,
        ));
    await _writes;
  }

  /// Forget what was loaded (tests).
  @visibleForTesting
  void resetForTest() => _loaded.clear();
}
