// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Fixture for web/test/roster.test.js: a roster built by the Dart code that the JavaScript port must accept identically.
// Usage: dart run tool/roster_fixture.dart > ../../web/test/roster-fixture.json
import 'dart:convert';
import 'dart:io';

import 'package:kring_core/kring_core.dart';

Future<void> main() async {
  const c = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
  final a = await SignKeyPair.fromSeed(List.filled(32, 1));
  final b = await SignKeyPair.fromSeed(List.filled(32, 2));
  final w = await SignKeyPair.fromSeed(List.filled(32, 3));
  final inv = await SignKeyPair.fromSeed(List.filled(32, 4));
  final k = List<int>.filled(32, 9);
  final box = b64urlEncode(List.filled(32, 5));
  var st = await verifyRoster(c, const []);
  final log = <RosterEntry>[];
  Future<void> push(RosterEntry e) async {
    log.add(e);
    st = await verifyRoster(c, log, keys: {3: k});
  }

  await push(await rosterEntry(st, 'enroll', 'A', await enrollFields(c, 'A', box, a.pk, 3, k), signer: a));
  await push(await rosterEntry(st, 'invite', 'A', {'ipk': inv.pk, 'uses': 2}, signer: a));
  await push(await rosterEntry(st, 'add', 'B', {'dev': 'B', 'box': box, 'sig': b.pk, 'role': 'member', 'inv': inv.pk}, signer: b, self: b, invite: inv));
  await push(await rosterEntry(st, 'add', 'A', {'dev': 'W', 'box': box, 'sig': w.pk, 'role': 'viewer'}, signer: a));
  await push(await rosterEntry(st, 'keys', 'B', {'e': 4, 'to': ['A', 'B', 'W']}, signer: b));
  final kb = await signKeyBox(b, c, 4, 'W', 'BOX');
  final key = List<int>.filled(32, 7);
  final signedEnv = await CircleCipher(key, signer: a).seal(circle: c, sender: 'A', seq: 5, type: 'status', payload: {'t': 1, 'b': 77.5, 'naam': 'Zoë'});
  final forgedEnv = await CircleCipher(key, signer: b).seal(circle: c, sender: 'A', seq: 6, type: 'status', payload: {'t': 2});
  final plainEnv = await CircleCipher(key).seal(circle: c, sender: 'A', seq: 7, type: 'status', payload: {'t': 3});
  stdout.write(jsonEncode({
    'circle': c,
    'key3': b64urlEncode(k),
    'entries': [for (final e in log) e.toJson()],
    'ok': st.ok,
    'members': st.members.keys.toList(),
    'head': st.head,
    'code': await st.code(),
    'fp': await keyFingerprint(box, w.pk),
    'keybox': {'by': 'B', 'sig': kb},
    'env': {'key': b64urlEncode(key), 'pk': a.pk, 'signed': signedEnv.toJson(), 'forged': forgedEnv.toJson(), 'plain': plainEnv.toJson()},
    'invite': {'ipk': inv.pk, 'short': entryShortHash(st.hashes[1])},
  }));
}
