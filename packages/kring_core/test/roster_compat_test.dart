// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Existing rosters stay valid after the phone-join, strict-encoding and watch-management fixes: a book written by
// the code from before those fixes
// (test/fixtures/roster_book_v0.json, with a watch that another member confirmed and linked, phone joins with
// confirmations, a removal and a seal) verifies to the same chain, circle code and members. The only intended
// difference: a `confirm` no longer makes the confirmer the manager (addedBy), and the old confirmer's `link` is kept
// without effect. web/test/roster-vector.test.js checks the same book in the browser.
import 'dart:convert';
import 'dart:io';

import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

void main() {
  final f = jsonDecode(File('test/fixtures/roster_book_v0.json').readAsStringSync()) as Map<String, dynamic>;
  final circle = f['circle'] as String;
  final entries = [for (final e in f['entries'] as List) RosterEntry.fromJson((e as Map).cast<String, Object?>())];
  const m = '0190a1b2-0000-7000-8000-000000000001', a = '0190a1b2-0000-7000-8000-000000000002', w = '0190a1b2-0000-7000-8000-000000000003';
  const p = '0190a1b2-0000-7000-8000-000000000004';

  test('every entry stays in the chain: same head, circle code, epoch and seal', () async {
    final st = await verifyRoster(circle, entries);
    expect(st.ok, isTrue, reason: st.problems.join());
    expect(st.entries.length, entries.length);
    expect(st.head, f['head']);
    expect(await st.code(), f['code']);
    expect(st.epoch, f['epoch']);
    expect(st.enrollOpen, f['enrollOpen']);
    expect(st.removed.toList()..sort(), f['removed']);
    // and for a member who joined via an invite link to the latest entry
    final viaLink = await verifyRoster(circle, entries, trustedHead: f['head'] as String);
    expect(viaLink.ok, isTrue, reason: viaLink.problems.join());
  });

  test('the same members, roles, entry numbers and verification; nobody lost or doubled', () async {
    final st = await verifyRoster(circle, entries);
    final old = (f['members'] as Map).cast<String, Map<String, dynamic>>();
    expect(st.members.keys.toSet(), old.keys.toSet());
    for (final e in old.entries) {
      final mm = st.members[e.key]!;
      expect([mm.role, mm.n, mm.verified, mm.of], [e.value['role'], e.value['n'], e.value['verified'], e.value['of']], reason: e.key);
    }
  });

  test('management is where it was before any confirmation; the confirmer\'s link had no effect', () async {
    final st = await verifyRoster(circle, entries);
    // the phone was added by m and confirmed by a: the old code named a as its manager
    expect((f['members'] as Map)[p]['addedBy'], a);
    expect(st.members[p]!.addedBy, m);
    expect(st.ignored.map((r) => r.reason), [RosterReject.linkedByConfirmer]);
    // a's removal still took the watch along (as before), and m added it again
    expect(st.members[w]!.addedBy, m);
    expect(st.members[w]!.n, (f['members'] as Map)[w]['n']);
  });

  test('phone joins confirmed in the old book stay confirmed', () async {
    final st = await verifyRoster(circle, entries);
    for (final e in (f['phoneJoins'] as Map).entries) {
      expect(phoneJoinOf(st, e.key as String)?.confirmed, e.value, reason: e.key as String);
    }
  });
}
