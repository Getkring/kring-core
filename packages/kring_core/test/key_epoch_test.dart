// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Epoch labels of circle keys: the epoch of a key comes from the roster, never from the server.
import 'dart:convert';
import 'dart:io';

import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5d';

void main() {
  late SignKeyPair a, me;
  final box = b64urlEncode(List.filled(32, 5));
  List<int> key(int n) => List<int>.filled(32, n);

  setUpAll(() async {
    a = await SignKeyPair.fromSeed(List.filled(32, 1));
    me = await SignKeyPair.fromSeed(List.filled(32, 3));
  });

  Future<RosterState> roster(List<(String, Map<String, Object?>)> ops, {String? trustedHead}) async {
    var st = await verifyRoster(circle, const []);
    final log = <RosterEntry>[];
    for (final (op, fields) in ops) {
      log.add(await rosterEntry(st, op, 'A', fields, signer: a));
      st = await verifyRoster(circle, log);
    }
    expect(st.ok, isTrue);
    return trustedHead == null ? st : verifyRoster(circle, log, trustedHead: trustedHead);
  }

  List<(String, Map<String, Object?>)> base() => [
        ('create', {'dev': 'A', 'box': box, 'sig': a.pk, 'role': 'admin'}),
      ];

  group('provenEpoch / epochRelabels', () {
    test('a server label of 1,000,000 moves to the epoch the keys entry proves', () async {
      final st = await roster([
        ...base(),
        ('add', {'dev': 'ME', 'box': box, 'sig': me.pk, 'role': 'member'}),
        ('keys', {'e': 2, 'to': ['A', 'ME'], 'kc': await keyCommitment(circle, 2, key(2))}),
        ('keys', {'e': 3, 'to': ['A', 'ME'], 'kc': await keyCommitment(circle, 3, key(3))}),
      ]);
      expect(await provenEpoch(st, key(2)), 2);
      expect(await epochRelabels(st, {1000000: key(2)}), {1000000: 2});
      expect(await epochRelabels(st, {2: key(2), 3: key(3)}), isEmpty);
    });

    test('the signed invite entry names the epoch of the link key', () async {
      final st = await roster([
        ...base(),
        ('invite', {'ipk': me.pk, 'uses': 1, 'role': 'member', 'e': 1, 'kc': await keyCommitment(circle, 1, key(1))}),
      ]);
      expect(await provenEpoch(st, key(1)), 1);
      expect(await provenEpoch(st, key(4)), isNull, reason: 'commitment of another key');
      expect(await epochRelabels(st, {1000000: key(1)}), {1000000: 1});
    });

    test('no proof: the label stays (old circles, old invites)', () async {
      final st = await roster([...base(), ('invite', {'ipk': me.pk, 'uses': 5})]);
      expect(await epochRelabels(st, {7: key(1)}), isEmpty);
    });

    test('a keys entry wins over an invite entry that claims another epoch for the same key', () async {
      final st = await roster([
        ...base(),
        ('add', {'dev': 'ME', 'box': box, 'sig': me.pk, 'role': 'member'}),
        ('keys', {'e': 2, 'to': ['A', 'ME'], 'kc': await keyCommitment(circle, 2, key(2))}),
        ('invite', {'ipk': me.pk, 'uses': 1, 'e': 9, 'kc': await keyCommitment(circle, 9, key(2))}),
      ]);
      expect(await provenEpoch(st, key(2)), 2);
    });

    test('a roster without our anchor proves nothing', () async {
      final st = await roster([
        ...base(),
        ('keys', {'e': 2, 'to': ['A'], 'kc': await keyCommitment(circle, 2, key(2))}),
      ], trustedHead: 'not-in-this-chain');
      expect(st.anchorMissing, isTrue);
      expect(await provenEpoch(st, key(2)), isNull);
      expect(await epochRelabels(st, {1000000: key(2)}), isEmpty);
    });
  });

  group('nextEpoch ', () {
    test('above the server, the vouched roster epoch and every held key', () async {
      final st = await roster([
        ...base(),
        ('keys', {'e': 2, 'to': ['A'], 'kc': await keyCommitment(circle, 2, key(2))}),
      ]);
      expect(nextEpoch(server: 1, roster: st, local: const [1, 2]), 3, reason: 'a server naming epoch 1 cannot make us redo epoch 2');
      expect(nextEpoch(server: 5, roster: st, local: const [2]), 6);
      expect(nextEpoch(server: 1, local: const [4]), 5);
    });

    test('a claimed but unverified enrolment epoch does not count', () async {
      var st = await verifyRoster(circle, const []);
      final e = await rosterEntry(st, 'enroll', 'X', await enrollFields(circle, 'X', box, a.pk, 1000000, key(8)), signer: a);
      st = await verifyRoster(circle, [e]);
      expect(st.claimedEpoch, 1000000);
      expect(nextEpoch(server: 2, roster: st, local: const [2]), 3);
    });
  });

  test('web/test/epoch-fixture.json holds the decisions of this code (the JS port is tested against it, also via core-vector.json)', () async {
    final f = File('../../web/test/epoch-fixture.json');
    final fx = jsonDecode(await f.readAsString()) as Map<String, dynamic>;
    for (final c in (fx['cases'] as List).cast<Map<String, dynamic>>()) {
      final verify = {for (final k in (c['verify'] as Map? ?? const {}).entries) int.parse(k.key as String): b64urlDecode(k.value as String)};
      final st = await verifyRoster(fx['circle'] as String, [for (final e in c['entries'] as List) RosterEntry.fromJson((e as Map).cast<String, Object?>())], keys: verify);
      expect(st.ok, isTrue, reason: c['name'] as String);
      final held = {for (final k in (c['keys'] as Map).entries) int.parse(k.key as String): b64urlDecode(k.value as String)};
      expect({for (final k in held.entries) '${k.key}': await provenEpoch(st, k.value)}, c['proven'], reason: c['name'] as String);
      final link = [for (final l in c['link'] as List? ?? const []) l as int];
      expect({for (final m in (await epochRelabels(st, held, fromLink: link)).entries) '${m.key}': m.value}, c['relabels'], reason: c['name'] as String);
    }
  });
}
