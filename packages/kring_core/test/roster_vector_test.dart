// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// a rejected entry changes nothing. For every case of the shared vector (tool/roster_cases.dart, also checked
// in the browser by web/test/roster-vector.test.js), verifying without the rejected entries gives the same state.
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

import '../tool/roster_cases.dart';

void main() {
  late Map<String, dynamic> cases;
  late String circle;
  setUpAll(() async {
    final v = await rosterVector();
    cases = (v['cases'] as Map).cast<String, dynamic>();
    circle = v['circle'] as String;
  });

  test('every rejected entry is without effect', () async {
    var checked = 0;
    for (final c in cases.entries) {
      final v = c.value as Map;
      final entries = [for (final e in v['entries'] as List) RosterEntry.fromJson((e as Map).cast<String, Object?>())];
      final keys = {for (final k in (v['keys'] as Map).entries) int.parse(k.key as String): b64urlDecode(k.value as String)};
      final full = await verifyRoster(circle, entries, keys: keys, trustedHead: v['trustedHead'] as String?);
      if (full.rejected.isEmpty || full.anchorMissing) continue;
      // a body with a lone surrogate shares its hash with the body that was really signed: drop it by its text
      final bad = {for (final r in full.rejected) r.hash};
      final kept = [for (final e in entries) if (!hasLoneSurrogate(e.body) && (!bad.contains(await e.hash()) || full.hashes.contains(await e.hash()))) e];
      final clean = await verifyRoster(circle, kept, keys: keys, trustedHead: v['trustedHead'] as String?);
      final a = await summary(full), b = await summary(clean);
      a.remove('rejected');
      b.remove('rejected');
      expect(b, a, reason: c.key);
      checked++;
    }
    expect(checked, greaterThan(15));
  });

  test('key anchors: the expected verdict per case (the browser must reach the same, see roster-vector.test.js)', () async {
    final cases = ((await anchorVector())['cases'] as Map).cast<String, Map>();
    final anchored = {for (final c in cases.entries) if (c.value['anchor'] != null) c.key};
    // the two forks anchor here because this verdict has no limit on the newest key held (the app passes one)
    expect(anchored, {'newKey', 'previousKey', 'latestOfTwo', 'onlyFirst', 'kaDuplicateLastValid', 'removedMemberForkPlain', 'forkAnchoredUnderOldKey'});
    String hashAt(String name, int n) => (cases[name]!['entries'] as List).length > n ? cases[name]!['anchor'] as String : '';
    expect(cases['latestOfTwo']!['anchor'], isNot(cases['onlyFirst']!['anchor']), reason: 'the latest entry a held key vouches for');
    expect(hashAt('newKey', 2), cases['previousKey']!['anchor']);
  });

  test('a rejected enrolment does not move the epoch, and a rejected create does not close enrolment', () async {
    Map expect0(String name) => ((cases[name] as Map)['expect'] as Map);
    for (final n in ['enrollNumberBox', 'enrollHugeT', 'enrollTAboveSafe', 'enrollFloatT', 'enrollExpT', 'enrollFloatEpoch', 'enrollZip215']) {
      expect(expect0(n)['claimedEpoch'], 1, reason: n);
      expect((expect0(n)['members'] as Map).length, 1, reason: n);
    }
    expect(expect0('oldCircleFakeCreate')['enrollOpen'], isTrue);
    expect((expect0('keysBigEpoch')['keyEntries'] as Map), isEmpty);
    expect((expect0('addNestedFloat')['members'] as Map).length, 3, reason: 'a nested 1.5 means nothing');
  });
}
