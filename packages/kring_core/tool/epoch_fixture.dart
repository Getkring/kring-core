// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Fixture for web/test/keys.test.js: rosters and held keys with the epoch decisions of keybox.dart, which the
// JavaScript port (web/js/keys.js) must reproduce exactly. test/key_epoch_test.dart checks the file against Dart.
// Usage: dart run tool/epoch_fixture.dart > ../../web/test/epoch-fixture.json
import 'dart:convert';
import 'dart:io';

import 'package:kring_core/kring_core.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c';

Future<void> main() async {
  stdout.write(const JsonEncoder.withIndent(' ').convert(await epochFixture()));
}

/// The cases; the expectations come from the Dart functions themselves.
Future<Map<String, Object?>> epochFixture() async {
  final a = await SignKeyPair.fromSeed(List.filled(32, 1));
  final b = await SignKeyPair.fromSeed(List.filled(32, 2));
  final me = await SignKeyPair.fromSeed(List.filled(32, 3));
  final inv = await SignKeyPair.fromSeed(List.filled(32, 4));
  final box = b64urlEncode(List.filled(32, 5));
  List<int> key(int n) => List<int>.filled(32, n);
  final t0 = DateTime.utc(2026, 12, 15, 12);
  final cases = <Map<String, Object?>>[];

  Future<void> add(String name, List<(String, String, SignKeyPair, Map<String, Object?>, SignKeyPair?, SignKeyPair?)> ops, Map<int, List<int>> held,
      {List<int> link = const [], Map<int, List<int>> verify = const {}}) async {
    var st = await verifyRoster(circle, const []);
    final log = <RosterEntry>[];
    var i = 0;
    for (final (op, by, signer, fields, self, invite) in ops) {
      log.add(await rosterEntry(st, op, by, fields, signer: signer, self: self, invite: invite, now: t0.add(Duration(minutes: i++))));
      st = await verifyRoster(circle, log, keys: verify);
    }
    cases.add({
      'name': name,
      'entries': [for (final e in log) e.toJson()],
      'keys': {for (final k in held.entries) '${k.key}': b64urlEncode(k.value)},
      'link': link,
      if (verify.isNotEmpty) 'verify': {for (final k in verify.entries) '${k.key}': b64urlEncode(k.value)},
      'proven': {for (final k in held.entries) '${k.key}': await provenEpoch(st, k.value)},
      'relabels': {for (final m in (await epochRelabels(st, held, fromLink: link)).entries) '${m.key}': m.value},
    });
  }

  Map<String, Object?> dev(String id, SignKeyPair k) => {'dev': id, 'box': box, 'sig': k.pk};
  final base = [
    ('create', 'A', a, {...dev('A', a), 'role': 'admin'}, null, null),
    ('add', 'A', a, {...dev('ME', me), 'role': 'member'}, null, null),
    ('add', 'A', a, {...dev('B', b), 'role': 'member'}, null, null),
  ];

  // the invite key (epoch 2) was stored under the server's label 1,000,000; the roster proves epoch 2
  await add('server label above a recorded rotation', [
    ...base,
    ('keys', 'A', a, {'e': 2, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 2, key(2))}, null, null),
    ('remove', 'A', a, {'dev': 'B'}, null, null),
    ('keys', 'A', a, {'e': 3, 'to': ['A', 'ME'], 'kc': await keyCommitment(circle, 3, key(3))}, null, null),
  ], {1000000: key(2)});
  // a signed invite entry names the epoch of the link key (new inviters)
  await add('invite entry with epoch and commitment', [
    ...base,
    ('invite', 'A', a, {'ipk': inv.pk, 'uses': 1, 'role': 'member', 'e': 1, 'kc': await keyCommitment(circle, 1, key(1))}, null, null),
  ], {1000000: key(1)});
  // a commitment for another key proves nothing for this one; an old invite without `e` neither
  await add('no proof: other key or old invite', [
    ...base,
    ('invite', 'A', a, {'ipk': inv.pk, 'uses': 1, 'role': 'member', 'e': 1, 'kc': await keyCommitment(circle, 1, key(9))}, null, null),
    ('invite', 'A', a, {'ipk': b.pk, 'uses': 5}, null, null),
  ], {7: key(1)});
  // an epoch beyond int4 in an invite entry is no proof
  await add('invite epoch out of range', [
    ...base,
    ('invite', 'A', a, {'ipk': inv.pk, 'uses': 1, 'e': 0x80000000, 'kc': await keyCommitment(circle, 0x80000000, key(1))}, null, null),
  ], {5: key(1)});
  // keys under their own recorded epoch stay; history without a `keys` entry stays too
  await add('labels the roster backs stay', [
    ...base,
    ('keys', 'A', a, {'e': 2, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 2, key(2))}, null, null),
  ], {1: key(1), 2: key(2)});
  // a key under the label of another rotation: moved only into a free slot by the app, but the decision is the same
  await add('key under the label of a different rotation', [
    ...base,
    ('keys', 'A', a, {'e': 2, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 2, key(2))}, null, null),
    ('keys', 'A', a, {'e': 3, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 3, key(3))}, null, null),
  ], {3: key(2)});

  // `e` in an invite entry is capped by the epochs earlier entries name (at least 1)
  await add('invite epoch far above the roster is no proof', [
    ...base,
    ('invite', 'B', b, {'ipk': inv.pk, 'uses': 1, 'role': 'member', 'e': 2000000, 'kc': await keyCommitment(circle, 2000000, key(1))}, null, null),
  ], {1: key(1)});
  await add('invite epoch one above a new circle is no proof', [
    ...base,
    ('invite', 'B', b, {'ipk': inv.pk, 'uses': 1, 'role': 'member', 'e': 2, 'kc': await keyCommitment(circle, 2, key(1))}, null, null),
  ], {1: key(1)});
  await add('a later rotation does not lift the cap of an earlier invite', [
    ...base,
    ('invite', 'B', b, {'ipk': inv.pk, 'uses': 1, 'role': 'member', 'e': 9, 'kc': await keyCommitment(circle, 9, key(1))}, null, null),
    ('keys', 'A', a, {'e': 9, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 9, key(9))}, null, null),
  ], {1: key(1), 9: key(9)});
  await add('invite epoch within the cap but committed to another key is no proof', [
    ...base,
    ('keys', 'A', a, {'e': 2, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 2, key(2))}, null, null),
    ('invite', 'B', b, {'ipk': inv.pk, 'uses': 1, 'role': 'member', 'e': 2, 'kc': await keyCommitment(circle, 2, key(1))}, null, null),
  ], {2: key(1)});
  await add('invite epoch within the cap proves an older key', [
    ...base,
    ('keys', 'A', a, {'e': 3, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 3, key(3))}, null, null),
    ('invite', 'B', b, {'ipk': inv.pk, 'uses': 1, 'role': 'member', 'e': 1, 'kc': await keyCommitment(circle, 1, key(1))}, null, null),
  ], {7: key(1), 3: key(3)});
  await add('a rotation without commitment (older app) raises the cap', [
    ...base,
    ('keys', 'A', a, {'e': 4, 'to': ['A', 'ME', 'B']}, null, null),
    ('invite', 'B', b, {'ipk': inv.pk, 'uses': 1, 'role': 'member', 'e': 4, 'kc': await keyCommitment(circle, 4, key(4))}, null, null),
  ], {1000000: key(4)}, link: [1000000]);
  // an old circle starts with enrolments under its legacy epoch: they raise the cap (`verify`: keys the verifier holds)
  final enrolled = [
    ('enroll', 'A', a, await enrollFields(circle, 'A', box, a.pk, 5, key(5)), null, null),
    ('enroll', 'ME', me, await enrollFields(circle, 'ME', box, me.pk, 5, key(5)), null, null),
  ];
  await add('old circle: an invite at the enrolled epoch proves the key', [
    ...enrolled,
    ('invite', 'A', a, {'ipk': inv.pk, 'uses': 1, 'role': 'member', 'e': 5, 'kc': await keyCommitment(circle, 5, key(5))}, null, null),
  ], {1000000: key(5)}, link: [1000000], verify: {5: key(5)});
  // an invite of an older app names no epoch; the link key's server label is corrected down
  final oldInvite = ('invite', 'A', a, <String, Object?>{'ipk': inv.pk, 'uses': 1, 'exp': 1797400000000}, null, null);
  await add('old invite: server label far above the roster moves to the lowest free epoch', [
    ...base,
    oldInvite,
    ('keys', 'A', a, {'e': 2, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 2, key(2))}, null, null),
  ], {1000000: key(1)}, link: [1000000]);
  await add('old invite: an honest server label stays', [...base, oldInvite], {1: key(1)}, link: [1]);
  await add('old invite: a label one above the roster stays (rotation on its way)', [
    ...base,
    oldInvite,
    ('keys', 'A', a, {'e': 2, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 2, key(2))}, null, null),
  ], {3: key(3)}, link: [3]);
  await add('old invite: a key that did not come from a link is never moved by its label alone', [...base, oldInvite], {1000000: key(1)});
  await add('old invite: no free epoch, the key stays', [
    ...base,
    oldInvite,
    ('keys', 'A', a, {'e': 2, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 2, key(2))}, null, null),
  ], {1: key(8), 1000000: key(1)}, link: [1000000]);
  await add('old invite: onto the same key held under the right epoch', [...base, oldInvite], {1: key(1), 1000000: key(1)}, link: [1000000]);
  await add('old invite: lowest free epoch, never one committed to another key', [
    ...base,
    oldInvite,
    ('keys', 'A', a, {'e': 2, 'to': ['A', 'ME', 'B'], 'kc': await keyCommitment(circle, 2, key(2))}, null, null),
    ('keys', 'A', a, {'e': 3, 'to': ['A', 'ME', 'B']}, null, null),
  ], {1: key(8), 1000000: key(1)}, link: [1000000]);
  return {'circle': circle, 'cases': cases};
}
