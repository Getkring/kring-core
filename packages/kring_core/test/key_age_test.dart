// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// A circle key older than keyMaxAge is replaced: by whom, when, and when not (key_age.dart).
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const _circle = '01a1c220-0000-7000-8000-0000000000c8';
const _t0 = 1765800000000;
const _hour = 3600 * 1000;
const _day = 24 * _hour;

class _Dev {
  _Dev(this.id, this.sign);
  final String id;
  final SignKeyPair sign;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(List.filled(32, id.codeUnitAt(35))), 'sig': sign.pk};
}

Future<_Dev> _dev(int n) async => _Dev('01a1c511-0000-7000-8000-${n.toRadixString(16).padLeft(12, '0')}', await SignKeyPair.fromSeed(List.filled(32, n)));

void main() {
  late _Dev a, b, c, watch, web;
  late List<RosterEntry> log;

  Future<RosterState> st() => verifyRoster(_circle, log);
  Future<void> put(String op, _Dev by, Map<String, Object?> f, {required int t, SignKeyPair? self, SignKeyPair? invite}) async =>
      log.add(await rosterEntry(await st(), op, by.id, f, signer: by.sign, self: self, invite: invite, now: DateTime.fromMillisecondsSinceEpoch(t)));

  setUp(() async {
    a = await _dev(0xa1);
    b = await _dev(0xb2);
    c = await _dev(0xc3);
    watch = await _dev(0xd4);
    web = await _dev(0xe5);
    log = [];
    await put('create', a, {...a.keys, 'role': 'admin'}, t: _t0);
    await put('add', a, {...b.keys, 'role': 'member'}, t: _t0);
    await put('add', a, {...c.keys, 'role': 'member'}, t: _t0);
  });

  test('the key dates from the circle\'s first entry, then from the newest keys entry', () async {
    expect(keyBorn(await st()), _t0);
    await put('keys', b, {'e': 2, 'to': [a.id, b.id, c.id]}, t: _t0 + 5 * _day);
    expect(keyBorn(await st()), _t0 + 5 * _day);
    expect(keyBorn(RosterState(_circle)), 0);
  });

  test('not before 30 days; from then on in turns an hour apart, and everyone within the day', () async {
    final s = await st();
    final due = _t0 + keyMaxAge.inMilliseconds;
    for (final d in [a, b, c]) {
      expect(keyAgeDue(s, d.id, now: due - 1), isFalse);
    }
    // this roster vouches for no epoch yet (0): the turn starts at the first in order of device id
    expect(s.epoch, 0);
    expect([for (final d in [a, b, c]) keyAgeDue(s, d.id, now: due)], [true, false, false]);
    expect([for (final d in [a, b, c]) keyAgeDue(s, d.id, now: due + _hour)], [true, true, false]);
    expect([for (final d in [a, b, c]) keyAgeDue(s, d.id, now: due + 2 * _hour)], [true, true, true]);
  });

  test('a new key starts the count again, and the first turn moves on to the next member', () async {
    await put('keys', b, {'e': 2, 'to': [a.id, b.id, c.id]}, t: _t0 + 30 * _day);
    final s = await st();
    expect([for (final d in [a, b, c]) keyAgeDue(s, d.id, now: _t0 + 59 * _day)], [false, false, false]);
    expect(s.epoch, 2);
    expect([for (final d in [a, b, c]) keyAgeDue(s, d.id, now: _t0 + 60 * _day)], [false, false, true], reason: 'epoch 2: the third starts');
    expect([for (final d in [a, b, c]) keyAgeDue(s, d.id, now: _t0 + 60 * _day + _hour)], [true, false, true]);
  });

  test('a watch, a web dashboard and an outsider never; they also take no turn', () async {
    await put('add', a, {...watch.keys, 'role': 'watch', 'of': a.id}, t: _t0);
    await put('add', a, {...web.keys, 'role': 'viewer'}, t: _t0);
    final s = await st();
    final late = _t0 + 400 * _day;
    expect(keyAgeDue(s, watch.id, now: late), isFalse);
    expect(keyAgeDue(s, web.id, now: late), isFalse);
    expect(keyAgeDue(s, (await _dev(0xf6)).id, now: late), isFalse);
    final due = _t0 + keyMaxAge.inMilliseconds;
    expect([for (final d in [a, b, c]) keyAgeDue(s, d.id, now: due + 2 * _hour)], [true, true, true], reason: 'three turns, not five');
  });

  test('waits while an invite is open (a new key would end it), but never longer than an invite can live', () async {
    final ik = await SignKeyPair.fromSeed(List.filled(32, 0x51));
    final made = _t0 + 29 * _day;
    await put('invite', a, {'ipk': ik.pk, 'uses': 5, 'exp': 0, 'role': 'member', 'kl': 1}, t: made);
    final s = await st();
    final due = _t0 + keyMaxAge.inMilliseconds;
    expect(keyAgeDue(s, a.id, now: due + 10 * _hour), isFalse, reason: 'the invite is open until 72 hours after it was made');
    expect(keyAgeDue(s, a.id, now: made + inviteMaxAge.inMilliseconds + 1), isTrue, reason: 'the invite ran out');
    // someone keeps an invite open all the time: three days after the key was due it is replaced anyway
    await put('invite', a, {'ipk': (await SignKeyPair.fromSeed(List.filled(32, 0x52))).pk, 'uses': 5, 'exp': 0, 'role': 'member', 'kl': 1}, t: due + 2 * _day);
    final s2 = await st();
    expect(keyAgeDue(s2, a.id, now: due + inviteMaxAge.inMilliseconds - 1), isFalse);
    expect(keyAgeDue(s2, a.id, now: due + inviteMaxAge.inMilliseconds), isTrue);
  });

  test('a used-up or revoked invite does not hold it up', () async {
    final ik = await SignKeyPair.fromSeed(List.filled(32, 0x53));
    final j = await _dev(0x99);
    await put('invite', a, {'ipk': ik.pk, 'uses': 1, 'exp': 0, 'role': 'member', 'kl': 1}, t: _t0 + 29 * _day);
    await put('add', j, {...j.keys, 'role': 'member', 'inv': ik.pk}, t: _t0 + 29 * _day, self: j.sign, invite: ik);
    final s = await st();
    final order = [a.id, b.id, c.id, j.id]..sort();
    expect(keyAgeDue(s, order[s.epoch % order.length], now: _t0 + keyMaxAge.inMilliseconds), isTrue);
  });

  test('a key dated in the future (a phone with a wrong clock made it) is not replaced early; a phone whose clock runs behind waits', () async {
    await put('keys', b, {'e': 2, 'to': [a.id, b.id, c.id]}, t: _t0 + 400 * _day);
    final s = await st();
    for (final d in [a, b, c]) {
      expect(keyAgeDue(s, d.id, now: _t0 + 100 * _day), isFalse);
    }
  });

  test('waits while the server holds a newer key than the roster shows (its keys entry is still on its way)', () async {
    final s = await st();
    final order = [a.id, b.id, c.id]..sort();
    final first = order[s.epoch % order.length];
    final now = _t0 + keyMaxAge.inMilliseconds + _hour;
    expect(s.epoch, 0, reason: 'never replaced: the roster names no epoch, the server says 1');
    expect(keyAgeDue(s, first, now: now, serverEpoch: 1), isTrue);
    expect(keyAgeDue(s, first, now: now, serverEpoch: 2), isFalse);
    expect(keyAgeDue(s, first, now: now), isTrue, reason: 'without the server\'s word: the roster decides as before');
    // a roster that lags the server for good does not stop the rule: at most as long as an invite can hold it up
    expect(keyAgeDue(s, first, now: _t0 + keyMaxAge.inMilliseconds + inviteMaxAge.inMilliseconds, serverEpoch: 2), isTrue);
  });

  test('never on a roster whose trusted head is missing', () async {
    final s = await verifyRoster(_circle, log, trustedHead: 'x' * 43);
    expect(s.anchorMissing, isTrue);
    expect(keyAgeDue(s, b.id, now: _t0 + 400 * _day), isFalse);
  });
}
