// Imported history (lib/core/storage/imported_history_store.dart): plaintext
// transferred or shared to this phone is shown only to the account that
// imported it, in the chat and under the author it was imported for. The web
// store is checked the same way in web/test/imported-history.test.mjs.

import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:synvora_mobile/core/storage/imported_history_store.dart';

void main() {
  const alice = '1001';
  const mallory = '1002';
  final item = <String, dynamic>{
    'channelId': '500',
    'messageId': '9000',
    'authorId': '2001',
    'content': 'secret',
  };
  const ref =
      ImportedMessageRef(channelId: '500', messageId: '9000', authorId: '2001');
  final store = ImportedHistoryStore.instance;
  late Directory dir;

  setUp(() async {
    dir = await Directory.systemTemp.createTemp('imported_history');
    store.directoryOverride = dir;
    await store.load(null);
  });

  tearDown(() async {
    store.beforeWrite = null;
    await dir.delete(recursive: true);
  });

  test('shown for the exact chat, message and author it was imported for',
      () async {
    await store.load(alice);
    expect(await store.importItems(alice, [item]), 1);
    expect(store.getContent(alice, ref), 'secret');
  });

  test('the same message id under another chat or author shows nothing',
      () async {
    await store.load(alice);
    await store.importItems(alice, [item]);
    expect(
        store.getContent(
            alice,
            const ImportedMessageRef(
                channelId: '501', messageId: '9000', authorId: '2001')),
        isNull);
    expect(
        store.getContent(
            alice,
            const ImportedMessageRef(
                channelId: '500', messageId: '9000', authorId: '2002')),
        isNull);
  });

  test('another account sees nothing; the history comes back for its owner',
      () async {
    await store.importItems(alice, [item]);
    await store.load(mallory);
    expect(store.getContent(mallory, ref), isNull);
    expect(store.getContent(alice, ref), isNull);
    await store.load(null);
    expect(store.getContent(alice, ref), isNull);
    await store.load(alice);
    expect(store.getContent(alice, ref), 'secret');
  });

  test('items without a valid chat, message or author are not stored',
      () async {
    final bad = [
      {...item, 'channelId': ''},
      {...item}..remove('authorId'),
      {...item, 'messageId': '9000|x'},
      {...item, 'content': ''},
    ];
    expect(await store.importItems(alice, bad), 0);
  });

  test('the unscoped store from older versions is deleted, never used',
      () async {
    final legacy = File('${dir.path}/imported_history.json');
    await legacy.writeAsString('{"9000":"secret"}');
    await store.load(alice);
    expect(store.getContent(alice, ref), isNull);
    expect(await legacy.exists(), isFalse);
  });

  test('an import of account A that resumes after B signed in stays with A',
      () async {
    await store.load(alice);
    final paused = Completer<void>();
    final resume = Completer<void>();
    store.beforeWrite = () async {
      paused.complete();
      await resume.future;
    };
    final importing = store.importItems(alice, [item]);
    await paused.future;
    // Alice signs out, Mallory signs in while the import is suspended.
    await store.load(mallory);
    resume.complete();
    expect(await importing, 1);
    store.beforeWrite = null;
    expect(store.getContent(mallory, ref), isNull);
    expect(store.getContent(alice, ref), isNull);
    // Mallory's file got nothing; Alice's has it.
    await store.load(null);
    await store.load(mallory);
    expect(store.getContent(mallory, ref), isNull);
    await store.load(alice);
    expect(store.getContent(alice, ref), 'secret');
  });

  test('an import for an account that is not signed in does not switch to it',
      () async {
    await store.load(mallory);
    await store.importItems(alice, [item]);
    expect(store.getContent(mallory, ref), isNull);
    await store.load(alice);
    expect(store.getContent(alice, ref), 'secret');
  });
}
