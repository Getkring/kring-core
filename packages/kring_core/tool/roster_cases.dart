// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Roster and signature cases for the shared vector (tool/vector.dart → web/test/core-vector.json): Dart's verdict is written
// next to each input, and web/test/roster-vector.test.js checks that web/js/roster.js decides exactly the same.
// Deterministic keys, so the output only changes when the rules do.
import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:kring_core/kring_core.dart';

const _circle = '01a1c220-0000-7000-8000-0000000000c1';
const _t0 = 1765800000000;

class _Dev {
  _Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final String box;
  Map<String, Object?> get keys => {'dev': id, 'box': box, 'sig': sign.pk};
}

Future<_Dev> _dev(int n) async =>
    _Dev('01a1c511-0000-7000-8000-${n.toRadixString(16).padLeft(12, '0')}', await SignKeyPair.fromSeed(List.filled(32, n)), b64urlEncode(List.filled(32, (n + 100) & 0xff)));

/// A roster under construction. [put] writes an entry like an app would; [raw] signs any body text as-is.
class _Book {
  final log = <RosterEntry>[];
  Map<int, List<int>> keys = const {};
  RosterState? _st;

  Future<RosterState> get st async => _st ??= await verifyRoster(_circle, log, keys: keys);

  Future<RosterEntry> put(String op, _Dev by, Map<String, Object?> f, {SignKeyPair? self, SignKeyPair? invite, int dt = 0}) async {
    final e = await rosterEntry(await st, op, by.id, f, signer: by.sign, self: self, invite: invite, now: DateTime.fromMillisecondsSinceEpoch(_t0 + dt));
    log.add(e);
    _st = null;
    return e;
  }

  /// The next entry with [fields] spliced in as raw JSON text (so `1.0`, `1e0` or huge numbers survive), signed by [by].
  Future<RosterEntry> raw(_Dev by, String op, String fields, {String? n, String? t, String? v, Map<String, SignKeyPair> extra = const {}}) async {
    final s = await st;
    final body = '{"v":${v ?? 1},"c":"$_circle","n":${n ?? s.n + 1},"prev":${jsonEncode(s.head)},"t":${t ?? _t0},"op":"$op","by":"${by.id}"$fields}';
    final msg = utf8.encode('kring-roster1|$body');
    final e = RosterEntry(body, {'by': await by.sign.sign(msg), for (final x in extra.entries) x.key: await x.value.sign(msg)});
    log.add(e);
    _st = null;
    return e;
  }
}

String _f(Map<String, Object?> m) => m.entries.map((e) => ',${jsonEncode(e.key)}:${jsonEncode(e.value)}').join();

/// Everything a verdict consists of, in a form JS can reproduce exactly.
Future<Map<String, Object?>> summary(RosterState st) async => {
      'hashes': st.hashes,
      'rejected': [for (final r in st.rejected) [r.hash, r.n]],
      'ignored': [for (final r in st.ignored) r.n],
      'members': {
        for (final m in (st.members.values.toList()..sort((a, b) => a.device.compareTo(b.device))))
          m.device: [m.box, m.sig, m.role, m.addedBy, m.n, m.verified, m.of],
      },
      'ever': st.ever.keys.toList()..sort(),
      'removed': st.removed.toList()..sort(),
      'removedEpoch': {for (final e in st.removedEpoch.entries) e.key: e.value},
      'epoch': st.epoch,
      'claimedEpoch': st.claimedEpoch,
      'enrollOpen': st.enrollOpen,
      'minEnrollEpoch': st.minEnrollEpoch,
      'lastRemoveN': st.lastRemoveN,
      'lastT': st.lastT,
      'anchorMissing': st.anchorMissing,
      'keyEntries': {
        for (final e in st.keyEntries.entries) '${e.key}': [e.value.by, e.value.to.toList()..sort(), e.value.kc, e.value.n],
      },
      'invites': {for (final e in st.invites.entries) e.key: [e.value.by, e.value.uses, e.value.used, e.value.exp, e.value.n, e.value.role]},
      'code': await st.code(),
    };

Future<Map<String, Object?>> rosterVector() async {
  final m = await _dev(1), a = await _dev(2), x = await _dev(3), w = await _dev(4), e = await _dev(0xee), ph = await _dev(5), inv = await _dev(6);
  final k1 = List<int>.filled(32, 1);
  final cases = <String, ({_Book book, String? trustedHead})>{};

  Future<_Book> newBook() async {
    final b = _Book();
    await b.put('create', m, {...m.keys, 'role': 'admin'});
    await b.put('add', m, {...a.keys, 'role': 'member'});
    return b;
  }

  Future<_Book> oldBook() async {
    final b = _Book()..keys = {1: k1};
    await b.put('enroll', m, await enrollFields(_circle, m.id, m.box, m.sign.pk, 1, k1));
    return b;
  }

  // a full book: invite, watch, keys with commitment, phone join + confirm, link, removal
  {
    final b = await newBook();
    await b.put('invite', m, {'ipk': inv.sign.pk, 'uses': 2, 'exp': _t0 + 3600000, 'role': 'member'});
    await b.put('add', x, {...x.keys, 'role': 'admin', 'inv': inv.sign.pk}, self: x.sign, invite: inv.sign, dt: 1000);
    await b.put('add', m, {...w.keys, 'role': watchRole, 'of': m.id});
    await b.put('keys', m, {'e': 2, 'to': [m.id, a.id, x.id, w.id], 'kc': await keyCommitment(_circle, 2, k1)});
    await b.put('add', a, {...ph.keys, 'role': 'admin', 'via': 'phone', 'for': [a.id]});
    await b.put('confirm', m, ph.keys);
    await b.put('link', m, {'dev': w.id, 'of': null});
    await b.put('remove', m, {'dev': a.id});
    await b.put('keys', x, {'e': 3, 'to': [m.id, x.id, w.id, ph.id]});
    cases['fullBook'] = (book: b, trustedHead: null);
    cases['fullBookViaInvite'] = (book: b, trustedHead: await b.log[2].hash());
  }
  // a rejected entry changes nothing
  {
    final b = _Book();
    await b.raw(e, 'create', _f({'dev': e.id, 'sig': e.sign.pk, 'role': 'admin'}));
    final real = _Book();
    await real.put('create', m, {...m.keys, 'role': 'admin'});
    await real.put('add', m, {...a.keys, 'role': 'member'});
    cases['fakeCreateNoBox'] = (book: _Book()..log.addAll([...b.log, ...real.log]), trustedHead: null);
    final old = await oldBook();
    await old.put('enroll', a, await enrollFields(_circle, a.id, a.box, a.sign.pk, 1, k1));
    cases['oldCircleFakeCreate'] = (book: _Book()..keys = {1: k1}..log.addAll([...b.log, ...old.log]), trustedHead: null);
  }
  {
    final b = await oldBook();
    await b.raw(e, 'enroll', ',"dev":"${e.id}","box":123,"sig":"${e.sign.pk}","e":50,"mac":"x"');
    cases['enrollNumberBox'] = (book: b, trustedHead: null);
  }
  for (final (name, t) in [('enrollHugeT', '100000000000000000000'), ('enrollTAboveSafe', '9007199254740993'), ('enrollFloatT', '1765800000000.0'), ('enrollExpT', '1.7658e12')]) {
    final b = await oldBook();
    await b.raw(e, 'enroll', _f({'dev': e.id, 'box': e.box, 'sig': e.sign.pk, 'e': 50, 'mac': 'x'}), t: t);
    cases[name] = (book: b, trustedHead: null);
  }
  {
    final b = await oldBook();
    await b.raw(e, 'enroll', _f({'dev': e.id, 'box': e.box, 'sig': e.sign.pk, 'mac': 'x'}).replaceFirst(',"mac"', ',"e":50.0,"mac"'));
    cases['enrollFloatEpoch'] = (book: b, trustedHead: null);
  }
  {
    final b = await newBook();
    await b.raw(m, 'keys', ',"e":9007199254740993,"to":["${m.id}","${a.id}"]');
    cases['keysBigEpoch'] = (book: b, trustedHead: null);
  }
  {
    final b = await newBook();
    await b.raw(m, 'keys', ',"e":2,"to":["${m.id}",7]');
    cases['keysNonStringTo'] = (book: b, trustedHead: null);
  }
  {
    final b = await newBook();
    await b.raw(m, 'add', '${_f(x.keys)},"role":"member","meta":{"e":1.5,"n":2.0}');
    cases['addNestedFloat'] = (book: b, trustedHead: null);
  }
  {
    final b = await newBook();
    await b.raw(m, 'add', '${_f(x.keys)},"role":"member"', n: '2.0');
    cases['addFloatN'] = (book: b, trustedHead: null);
  }
  {
    final b = await newBook();
    await b.raw(m, 'add', '${_f(x.keys)},"role":"member"', v: '1e0');
    cases['addExpV'] = (book: b, trustedHead: null);
  }
  {
    // an escaped key is the same key after decoding: "n" is "n"
    final b = await newBook();
    await b.raw(m, 'add', '${_f(x.keys)},"\\u006e":2.0');
    cases['escapedKeyFloat'] = (book: b, trustedHead: null);
    final ok = await newBook();
    await ok.raw(m, 'add', '${_f(x.keys)},"n":7,"\\u006e":2');
    cases['escapedKeyDuplicate'] = (book: ok, trustedHead: null);
  }
  {
    final b = await newBook();
    await b.raw(m, 'add', '${_f(x.keys)},"role":"member","__proto__":{"verified":false},"constructor":1', t: '-0');
    cases['protoKeysNegZero'] = (book: b, trustedHead: null);
  }
  {
    final b = await newBook();
    await b.raw(m, 'invite', ',"ipk":"${inv.sign.pk}","uses":1.5');
    await b.raw(m, 'invite', ',"ipk":"${inv.sign.pk}","uses":2,"exp":9007199254740993');
    cases['inviteBadNumbers'] = (book: b, trustedHead: null);
  }
  {
    // an epoch field must be a safe integer on every op, also where the verifier does not read it (invite, add)
    final b = await newBook();
    await b.raw(m, 'invite', ',"ipk":"${inv.sign.pk}","e":2.5');
    await b.raw(m, 'invite', ',"ipk":"${inv.sign.pk}","e":9007199254740993');
    await b.raw(m, 'add', '${_f(x.keys)},"role":"member","e":1.0');
    await b.raw(m, 'invite', ',"ipk":"${inv.sign.pk}","e":2,"kc":"x"');
    cases['epochFieldEverywhere'] = (book: b, trustedHead: null);
  }
  {
    final b = await oldBook();
    await b.raw(e, 'enroll', ',"dev":"${e.id}","box":"${e.box}","sig":"7v_______________________________________38","e":50,"mac":"x"');
    final zip = b.log.removeLast();
    b.log.add(RosterEntry(zip.body, {'by': 'AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'}));
    cases['enrollZip215'] = (book: b, trustedHead: null);
  }
  {
    // a confirm never moves management; the link of a confirmer under the earlier rule stays without effect, and the members
    // stay those the old rule gave (the confirmer leaving takes the watch along)
    final b = await newBook();
    await b.put('add', m, {...w.keys, 'role': watchRole, 'of': m.id});
    await b.put('confirm', a, w.keys);
    await b.put('link', a, {'dev': w.id, 'of': a.id});
    await b.put('link', m, {'dev': w.id, 'of': null});
    cases['confirmWatch'] = (book: b, trustedHead: null);
    final gone = await newBook();
    gone.log
      ..clear()
      ..addAll(b.log);
    await gone.put('remove', m, {'dev': a.id});
    await gone.put('add', m, {...w.keys, 'role': watchRole, 'of': m.id});
    cases['confirmWatchConfirmerLeaves'] = (book: gone, trustedHead: null);
  }
  {
    // garbage that must not crash either side
    final b = await newBook();
    final g = [...b.log, RosterEntry('', const {}), RosterEntry('[1,2]', const {'by': 'x'}), RosterEntry('{"v":1,"n":', const {}), RosterEntry('"str"', const {})];
    cases['garbage'] = (book: _Book()..log.addAll(g), trustedHead: null);
  }
  {
    // a forged entry before the trusted head, and a trusted head the chain does not reach
    final b = await newBook();
    await b.put('invite', m, {'ipk': inv.sign.pk});
    final forged = _Book();
    await forged.put('create', e, {...e.keys, 'role': 'admin'});
    cases['forgedBeforeTrusted'] = (book: _Book()..log.addAll([...forged.log, ...b.log]), trustedHead: await b.log.last.hash());
    cases['trustedHeadMissing'] = (book: _Book()..log.addAll(forged.log), trustedHead: await b.log.last.hash());
  }
  {
    // An old fork of length 1 in which a member re-added itself with the same keys, and a new member whose trusted head
    // is a later invite: the fork never takes effect (it is only harmless, which the web does not track). The same
    // fork with an effect (a removal) is rejected the same way on both sides.
    final b = await newBook();
    await b.put('invite', m, {'ipk': inv.sign.pk, 'uses': 5});
    final at = await b.st;
    final now = DateTime.fromMillisecondsSinceEpoch(_t0);
    final reAdd = await rosterEntry(at, 'add', a.id, {...a.keys, 'role': 'member', 'inv': inv.sign.pk}, signer: a.sign, self: a.sign, invite: inv.sign, now: now);
    final removal = await rosterEntry(at, 'remove', m.id, {'dev': a.id}, signer: m.sign, now: now);
    await b.put('invite', a, {'ipk': ph.sign.pk, 'uses': 1});
    await b.put('invite', m, {'ipk': x.sign.pk, 'uses': 1});
    final trusted = await b.log.last.hash();
    await b.put('add', x, {...x.keys, 'role': 'member', 'inv': x.sign.pk}, self: x.sign, invite: x.sign, dt: 1000);
    for (final (name, fork) in [('selfReAddFork', reAdd), ('removalFork', removal)]) {
      cases['${name}ServerOrder'] = (book: _Book()..log.addAll([...b.log.sublist(0, 3), fork, ...b.log.sublist(3)]), trustedHead: trusted);
      cases['${name}AppOrder'] = (book: _Book()..log.addAll([...b.log, fork]), trustedHead: trusted);
    }
    cases['selfReAddForkNoAnchor'] = (book: _Book()..log.addAll([...b.log.sublist(0, 3), reAdd, ...b.log.sublist(3)]), trustedHead: null);
  }
  {
    // A lone surrogate turns into U+FFFD when signed, so the forged body shares the hash and signature of the real
    // one. Both sides reject it without counting its hash as seen: the real body after it still counts. Escaped in the
    // JSON text it is rejected just the same.
    final real = _Book();
    final c = await real.put('create', m, {...m.keys, 'role': 'admin', 'x': '\uFFFD'});
    final forged = RosterEntry(c.body.replaceAll('\uFFFD', '\uD800'), c.sigs);
    cases['loneSurrogateFirst'] = (book: _Book()..log.addAll([forged, c]), trustedHead: null);
    final esc = await newBook();
    await esc.raw(m, 'add', '${_f(x.keys)},"role":"member","x":"\\udc00"');
    await esc.raw(m, 'add', '${_f(x.keys)},"role":"member","\\ud83d":1');
    await esc.raw(m, 'add', '${_f(x.keys)},"role":"member","x":["\\ud83d\\ude00"]');
    cases['loneSurrogateEscaped'] = (book: esc, trustedHead: null);
  }

  final out = <String, Object?>{};
  for (final c in cases.entries) {
    final book = c.value.book;
    final st = await verifyRoster(_circle, book.log, keys: book.keys, trustedHead: c.value.trustedHead);
    out[c.key] = {
      'entries': [for (final e in book.log) e.toJson()],
      'keys': {for (final k in book.keys.entries) '${k.key}': b64urlEncode(k.value)},
      'trustedHead': c.value.trustedHead,
      'expect': await summary(st),
    };
  }
  // non-string body and signatures, as the server could send them
  out['nonStringBody'] = {
    'entries': [
      ...(out['fullBook']! as Map)['entries'] as List,
      {'b': 123, 's': []},
      {'b': {'v': 1}, 's': {'by': 5}},
    ],
    'keys': <String, String>{},
    'trustedHead': null,
    'expect': await summary(await verifyRoster(_circle, [
      ...cases['fullBook']!.book.log,
      RosterEntry.fromJson({'b': 123, 's': <Object>[]}),
      RosterEntry.fromJson({'b': {'v': 1}, 's': {'by': 5}}),
    ])),
  };
  return {'circle': _circle, 'cases': out};
}

/// Key anchors (`ka` in a `keys` entry): per case a roster, the circle keys a device holds, and Dart's
/// verdict from commitmentAnchor(): the hash of the entry that anchors the roster for that device, or null.
/// web/test/roster-vector.test.js checks that the browser reaches the same verdict.
Future<Map<String, Object?>> anchorVector() async {
  final m = await _dev(1), a = await _dev(2), e = await _dev(0xee);
  final k1 = List<int>.filled(32, 1), k2 = List<int>.filled(32, 2), k3 = List<int>.filled(32, 3);
  final cases = <String, ({_Book book, Map<int, List<int>> held})>{};

  Future<_Book> newBook() async {
    final b = _Book();
    await b.put('create', m, {...m.keys, 'role': 'admin'});
    await b.put('add', m, {...a.keys, 'role': 'member'});
    return b;
  }

  Future<void> rotate(_Book b, _Dev by, int ep, List<int> key, Map<int, List<int>> held, {Object? ka}) async =>
      b.put('keys', by, {'e': ep, 'to': [m.id, a.id], 'kc': await keyCommitment(_circle, ep, key), 'ka': ka ?? await keyAnchors(await b.st, by.id, ep, {...held, ep: key})});

  final real = await newBook();
  await rotate(real, m, 2, k2, {1: k1});
  cases['newKey'] = (book: real, held: {2: k2});
  cases['previousKey'] = (book: real, held: {1: k1});
  cases['wrongKey'] = (book: real, held: {2: k3, 1: k2});
  cases['noKeys'] = (book: real, held: {});
  {
    // two rotations: the latest entry a held key vouches for
    final b = await newBook();
    await rotate(b, m, 2, k2, {1: k1});
    await rotate(b, a, 3, k3, {1: k1, 2: k2});
    cases['latestOfTwo'] = (book: b, held: {1: k1, 2: k2});
    cases['onlyFirst'] = (book: b, held: {1: k1});
  }
  {
    // an older app: the readable commitment alone anchors nothing
    final b = await newBook();
    await b.put('keys', m, {'e': 2, 'to': [m.id, a.id], 'kc': await keyCommitment(_circle, 2, k2)});
    cases['commitmentOnly'] = (book: b, held: {2: k2});
  }
  {
    // the server's own roster with every public field of the genuine one copied, anchors included
    final gen = (await real.st).entries.last;
    final b = _Book();
    await b.put('create', e, {...e.keys, 'role': 'admin'});
    await b.put('add', e, {...a.keys, 'role': 'member'});
    await b.put('keys', e, {'e': 2, 'to': [e.id, a.id], 'kc': gen.b['kc'], 'ka': gen.b['ka']});
    cases['copiedIntoForgedBook'] = (book: b, held: {1: k1, 2: k2});
  }
  {
    // The server shows a reinstalled member a fork from before a removal, in which the removed member writes the
    // next key, with and without a key anchor under the old key it still holds. Without a limit on the newest key held,
    // the old key anchors such a fork (the app passes that limit, see rosterAnchored); the plain fork anchors nothing.
    final b = await newBook();
    await rotate(b, m, 2, k2, {1: k1});
    final at = await b.st;
    final plain = _Book()..log.addAll(b.log);
    await plain.put('keys', a, {'e': 1000, 'to': [m.id, a.id]});
    cases['removedMemberForkPlain'] = (book: plain, held: {1: k1, 2: k2});
    final under = _Book()..log.addAll(b.log);
    await under.put('keys', a, {'e': 1000, 'to': [m.id, a.id], 'ka': await keyAnchors(at, a.id, 1000, {2: k2})});
    cases['forkAnchoredUnderOldKey'] = (book: under, held: {2: k2, 3: k3});
  }
  // malformed fields: never an anchor, never a crash, and the same on both sides
  for (final (name, raw) in [
    ('kaList', '["x","y","z"]'),
    ('kaString', '"x"'),
    ('kaNumber', '2'),
    ('kaNull', 'null'),
    ('kaNumberValue', '{"2":7}'),
    ('kaNestedValue', '{"2":{"a":1}}'),
    ('kaProto', '{"__proto__":"x","constructor":"y","2":null}'),
  ]) {
    final b = await newBook();
    await b.raw(m, 'keys', ',"e":2,"to":["${m.id}","${a.id}"],"ka":$raw');
    cases[name] = (book: b, held: {0: k2, 1: k2, 2: k2});
  }
  {
    // a list whose index equals the epoch: an array is not a map of epochs
    final b = await newBook();
    final s = await b.st;
    final mac = await keyAnchorMac(k1, _circle, n: s.n + 1, prev: s.head, by: m.id, epoch: 2, under: 1);
    await b.raw(m, 'keys', ',"e":2,"to":["${m.id}","${a.id}"],"ka":["x",${jsonEncode(mac)}]');
    cases['kaListIndexIsEpoch'] = (book: b, held: {1: k1});
    // a duplicate epoch: the last one counts, as everywhere in JSON
    final d = await newBook();
    await d.raw(m, 'keys', ',"e":2,"to":["${m.id}","${a.id}"],"ka":{"1":${jsonEncode(mac)},"1":"x"}');
    cases['kaDuplicateLastWins'] = (book: d, held: {1: k1});
    final ok = await newBook();
    await ok.raw(m, 'keys', ',"e":2,"to":["${m.id}","${a.id}"],"ka":{"1":"x","1":${jsonEncode(mac)}}');
    cases['kaDuplicateLastValid'] = (book: ok, held: {1: k1});
  }

  final out = <String, Object?>{};
  for (final c in cases.entries) {
    final st = await verifyRoster(_circle, c.value.book.log);
    out[c.key] = {
      'entries': [for (final x in c.value.book.log) x.toJson()],
      'held': {for (final k in c.value.held.entries) '${k.key}': b64urlEncode(k.value)},
      'anchor': await commitmentAnchor(st, c.value.held),
    };
  }
  return {'circle': _circle, 'cases': out};
}

/// Dart's verdict on the crafted signatures in test/fixtures/ed25519_cases.json, plus the torsion, small-order,
/// non-canonical and degenerate-sum cases of test/fixtures/ed25519_edge_cases.json, each with its own message.
Future<Map<String, Object?>> ed25519Vector() async {
  final f = jsonDecode(_fixture('ed25519_cases.json').readAsStringSync()) as Map<String, dynamic>;
  final msg = b64urlDecode(f['msg'] as String);
  final t = jsonDecode(_fixture('ed25519_edge_cases.json').readAsStringSync()) as Map<String, dynamic>;
  final torsion = (t['cases'] as List).cast<Map<String, dynamic>>();
  return {
    'msg': f['msg'],
    'cases': {
      for (final c in (f['cases'] as Map).cast<String, Map<String, dynamic>>().entries)
        c.key: {'pk': c.value['pk'], 'sig': c.value['sig'], 'ok': await verifySignature(c.value['pk'] as String, msg, c.value['sig'] as String)},
    },
    'torsion': [
      for (final c in torsion)
        {
          'note': c['note'],
          'pk': c['pk'],
          'msg': c['msg'],
          'sig': c['sig'],
          'ok': await verifySignature(c['pk'] as String, b64urlDecode(c['msg'] as String), c['sig'] as String),
        },
    ],
    'honest': await _honestSignatures(512),
  };
}

/// [n] honest package:cryptography signatures from deterministic seeds, message lengths 0..n-1: the browser must accept
/// every one. Dart's own large random sample is in test/ed25519_edge_test.dart.
Future<List<Map<String, String>>> _honestSignatures(int n) async {
  final ed = Ed25519();
  final out = <Map<String, String>>[];
  for (var i = 0; i < n; i++) {
    final seed = (await Sha256().hash(utf8.encode('kring-ed25519-honest|$i'))).bytes;
    final kp = await ed.newKeyPairFromSeed(seed);
    final pk = await kp.extractPublicKey();
    final msg = List<int>.generate(i, (j) => (j * 31 + i * 7) & 255);
    final sig = await ed.sign(msg, keyPair: kp);
    out.add({'pk': b64urlEncode(pk.bytes), 'msg': b64urlEncode(msg), 'sig': b64urlEncode(sig.bytes)});
  }
  return out;
}

/// A fixture of kring_core, whether this tool runs from packages/kring_core or from a sibling package that imports it.
File _fixture(String name) {
  final here = File('test/fixtures/$name');
  return here.existsSync() ? here : File('../kring_core/test/fixtures/$name');
}
