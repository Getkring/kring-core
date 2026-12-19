// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Regression tests for the circle roster at protocol level. Each test pins a fixed attack; it fails if the attack works
// again. Same input as the browser test suite, so Dart and JS must
// decide the same.
import 'dart:convert';

import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '01a1c220-0000-7000-8000-0000000000c1';
const dM = '01a1c511-0000-7000-8000-000000000001';
const dA = '01a1c511-0000-7000-8000-000000000002';
const dE = '01a1c511-0000-7000-8000-0000000000ee';

/// Made with fixed keys in JS (noble), byte-identical in the browser test suite. M and A are real members,
/// E is a server device. Circle key epoch 1 = 32 × 0x01 (the verifier has it).
const fixtures = r'''
{"newCircleFakeCreate":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"sig\":\"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4\",\"role\":\"admin\"}","s":{"by":"0gpz21_5x5lblNNNNEkl3FWDUPmg2m147USynl6NcD_qIqu2D5jICv_9-fAoSmPUudUSrk-57LaZt2CSHBYeBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"role\":\"admin\"}","s":{"by":"VbEx5CAIsJoOJlWQUxb4YgeJKje5878l-VFg-ff0v2lpY9cksv79dHH8b0fhA3arGgJADgzYvd4dgenI8z7FBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"GUCJbNxKBpxJgLk-VrrK69mwnlaveBjTlqDXhZoevqg\",\"t\":1765800000000,\"op\":\"add\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000002\",\"box\":\"IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM\",\"sig\":\"oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA\",\"role\":\"member\"}","s":{"by":"jADDj7mV6zulHjK10xZINS2ala79Pi4zSIzngfeiFaTfh09-093_qhkESIcZYninqral_oATvnx9HP1G6KnQBA"}}],"oldCircleFakeCreate":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"sig\":\"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4\",\"role\":\"admin\"}","s":{"by":"0gpz21_5x5lblNNNNEkl3FWDUPmg2m147USynl6NcD_qIqu2D5jICv_9-fAoSmPUudUSrk-57LaZt2CSHBYeBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"e\":1,\"mac\":\"cejEOEXWpK5cwNiHMP8jqkxfMs4l16LSBi0pKQGEPRM\"}","s":{"by":"FYZm0czWV3rRmVEmjCziCfHbGKDuOpt79GQbf-uhu6B4S5wDW5La0thh0UtIOcxGL_dQhoC7axVD_WKdnCINAg"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"CsNL38bTmeQnzqrBtX6NE5IasMXoCXnOMJenEFyiDyY\",\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000002\",\"dev\":\"01a1c511-0000-7000-8000-000000000002\",\"box\":\"IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM\",\"sig\":\"oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA\",\"e\":1,\"mac\":\"kQbiOqepv7qR6-0n3yZKwmitv5xQwk3IHww2c4IPf84\"}","s":{"by":"oGCTX-ZcWzHtiwLI7CXbFHi3IsPN-lPB0TwO70XJjrjKhBwW_mPrGTht2aCaSZiRAt8oOw46Y-t558h5mCISCw"}}],"enrollNumberBox":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"e\":1,\"mac\":\"cejEOEXWpK5cwNiHMP8jqkxfMs4l16LSBi0pKQGEPRM\"}","s":{"by":"FYZm0czWV3rRmVEmjCziCfHbGKDuOpt79GQbf-uhu6B4S5wDW5La0thh0UtIOcxGL_dQhoC7axVD_WKdnCINAg"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"CsNL38bTmeQnzqrBtX6NE5IasMXoCXnOMJenEFyiDyY\",\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"box\":123,\"sig\":\"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4\",\"e\":50,\"mac\":\"x\"}","s":{"by":"goccFsST4teD7qycmJkOhZBzJJuZf2ha43ccgq8_8EsWaMCANgfBzfNECbdJ2WJRAbTMGurqyIheE56-uIh2CQ"}}],"enrollHugeT":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"e\":1,\"mac\":\"cejEOEXWpK5cwNiHMP8jqkxfMs4l16LSBi0pKQGEPRM\"}","s":{"by":"FYZm0czWV3rRmVEmjCziCfHbGKDuOpt79GQbf-uhu6B4S5wDW5La0thh0UtIOcxGL_dQhoC7axVD_WKdnCINAg"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"CsNL38bTmeQnzqrBtX6NE5IasMXoCXnOMJenEFyiDyY\",\"t\":100000000000000000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"box\":\"NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ\",\"sig\":\"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4\",\"e\":50,\"mac\":\"x\"}","s":{"by":"eOaILdht7P7wNdK5CR4Sj9AzVvWXMcSE0th4fMfK_U7ZzMTm0NPbe6WWa2_rSLN6kSTl6gMcM5zH9e8C_M8pAg"}}],"enrollZip215":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"e\":1,\"mac\":\"cejEOEXWpK5cwNiHMP8jqkxfMs4l16LSBi0pKQGEPRM\"}","s":{"by":"FYZm0czWV3rRmVEmjCziCfHbGKDuOpt79GQbf-uhu6B4S5wDW5La0thh0UtIOcxGL_dQhoC7axVD_WKdnCINAg"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"CsNL38bTmeQnzqrBtX6NE5IasMXoCXnOMJenEFyiDyY\",\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"box\":\"NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ\",\"sig\":\"7v_______________________________________38\",\"e\":50,\"mac\":\"x\"}","s":{"by":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}],"addNestedFloat":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"role\":\"admin\"}","s":{"by":"VbEx5CAIsJoOJlWQUxb4YgeJKje5878l-VFg-ff0v2lpY9cksv79dHH8b0fhA3arGgJADgzYvd4dgenI8z7FBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"GUCJbNxKBpxJgLk-VrrK69mwnlaveBjTlqDXhZoevqg\",\"t\":1765800000000,\"op\":\"add\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000002\",\"box\":\"IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM\",\"sig\":\"oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA\",\"role\":\"member\",\"meta\":{\"e\":1.5}}","s":{"by":"VUNXtWnlZ086i8RDF5iKc2bfKo3sWtNuH9CU2guWD9Z0eMKE-tlSydqQzq2WqvIzpDzBbKErwAf84pCJoPT3DA"}}],"keysBigEpoch":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"role\":\"admin\"}","s":{"by":"VbEx5CAIsJoOJlWQUxb4YgeJKje5878l-VFg-ff0v2lpY9cksv79dHH8b0fhA3arGgJADgzYvd4dgenI8z7FBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"GUCJbNxKBpxJgLk-VrrK69mwnlaveBjTlqDXhZoevqg\",\"t\":1765800000000,\"op\":\"add\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000002\",\"box\":\"IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM\",\"sig\":\"oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA\",\"role\":\"member\"}","s":{"by":"jADDj7mV6zulHjK10xZINS2ala79Pi4zSIzngfeiFaTfh09-093_qhkESIcZYninqral_oATvnx9HP1G6KnQBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":2,\"prev\":\"hWCa86G5wIDqFryUFD6mmNPsfWN0Yc1zaRodfo254XM\",\"t\":1765800000000,\"op\":\"keys\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"e\":9007199254740993,\"to\":[\"01a1c511-0000-7000-8000-000000000001\",\"01a1c511-0000-7000-8000-000000000002\"]}","s":{"by":"mzp5g9WW4bWFu4Wy-g0QZAj8lyO5noLH3KQl483EbZHMlD0SiTFMstasQo3NvlG4Rx6w4Ei5QHJ-l2kwFPYzAA"}}]}
''';

Future<RosterState> verifyCase(String name) async {
  final list = (jsonDecode(fixtures) as Map)[name] as List;
  return verifyRoster(circle, [for (final x in list) RosterEntry.fromJson((x as Map).cast<String, Object?>())], keys: {1: List.filled(32, 1)});
}

Set<String> members(RosterState st) => st.members.keys.toSet();

class Dev {
  Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final DeviceKeyPair box;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(box.publicKey), 'sig': sign.pk};
  static Future<Dev> make(String id) async => Dev(id, await SignKeyPair.generate(), await DeviceKeyPair.generate());
}

class Book {
  var log = <RosterEntry>[];
  RosterState? st;
  Future<RosterEntry> put(String op, Dev by, Map<String, Object?> fields) async {
    st ??= await verifyRoster(circle, const []);
    final e = await rosterEntry(st!, op, by.id, fields, signer: by.sign);
    log = [...log, e];
    st = await verifyRoster(circle, log);
    return e;
  }
}

void main() {
  group('a rejected entry must not change the state', () {
    test('new circle: a fake create without box at the start changes nothing', () async {
      final st = await verifyCase('newCircleFakeCreate');
      expect(members(st), {dM, dA});
    });

    test('old circle (enroll): a rejected fake create without box neither closes enrollment nor wipes the roster', () async {
      // roster.dart:326-327: st.enrollOpen = false before _add, which throws on the missing box; the entry is rejected as
      // "incomplete", but enrollment stays closed. A new device then sees no members at all.
      final st = await verifyCase('oldCircleFakeCreate');
      expect(members(st), {dM, dA});
      expect(st.enrollOpen, isTrue);
    });
  });

  group('Dart and JS decide the same (expected outcome here = Dart)', () {
    test('server enrollment with a number as box: rejected', () async {
      expect(members(await verifyCase('enrollNumberBox')), {dM});
    });
    test('enrollment with t outside 64 bits: rejected', () async {
      expect(members(await verifyCase('enrollHugeT')), {dM});
    });
    test('ZIP-215: non-canonical identity key with R = identity, S = 0: rejected', () async {
      expect(members(await verifyCase('enrollZip215')), {dM});
    });
    test('member entry with a meaningless nested float: accepted', () async {
      expect(members(await verifyCase('addNestedFloat')), {dM, dA});
    });
    test('keys entry with epoch above 2^53 (JS cannot read it exactly): rejected on both platforms', () async {
      final st = await verifyCase('keysBigEpoch');
      expect(st.keyEntries, isEmpty, reason: 'Dart accepts epoch 9007199254740993, JS reads 9007199254740992');
    });
  });

  group('watch management', () {
    test('another member cannot take over a child watch via confirm', () async {
      final p = await Dev.make(dM), x = await Dev.make(dA), w = await Dev.make('01a1c511-0000-7000-8000-0000000000d1');
      final book = Book();
      await book.put('create', p, {...p.keys, 'role': 'admin'});
      await book.put('add', p, {...x.keys, 'role': 'member'});
      await book.put('add', p, {...w.keys, 'role': watchRole, 'of': p.id});
      expect(book.st!.members[w.id]!.addedBy, p.id);
      // X confirms the watch (keys are public in the roster) and then links it to itself
      await book.put('confirm', x, w.keys);
      await book.put('link', x, {'dev': w.id, 'of': x.id});
      final st = book.st!;
      expect(st.members[w.id]!.addedBy, p.id, reason: 'confirm (roster.dart:401) sets addedBy to the confirmer');
      expect(st.members[w.id]!.of, p.id, reason: 'P\'s watch now belongs to X');
      expect(st.companions[w.id], p.id);
    });
  });
}
