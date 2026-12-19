// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Who may remove whom, judged by the roster policy. The roster rules still let any verified member
// remove another (older apps read the same chain), so the chain itself must stay valid; the policy flags a removal without
// authority (a child removing anyone, a non-administrator removing an administrator), so the removed device keeps the circle
// with an alarm instead of forgetting it. The honest removals must stay clean. A removed device that rejoins on an
// administrator's invite made after its removal is clean, as the server lets it in.
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c';

class Dev {
  Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final DeviceKeyPair box;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(box.publicKey), 'sig': sign.pk};
  static Future<Dev> make(int n) async =>
      Dev('0190a1b2-0000-7000-8000-${n.toRadixString(16).padLeft(12, '0')}', await SignKeyPair.generate(), await DeviceKeyPair.generate());
}

class Log {
  var entries = <RosterEntry>[];
  late RosterState st;
  Future<void> start() async => st = await verifyRoster(circle, const []);
  Future<RosterEntry> put(String op, Dev by, Map<String, Object?> f, {SignKeyPair? self, SignKeyPair? invite}) async {
    final e = await rosterEntry(st, op, by.id, f, signer: by.sign, self: self, invite: invite, now: DateTime.utc(2026, 12, 16, 10));
    entries = [...entries, e];
    st = await verifyRoster(circle, entries);
    expect(st.rejected, isEmpty, reason: 'the chain itself stays valid for every app version');
    return e;
  }

  Future<RosterEntry> join(Dev d, SignKeyPair ik) => put('add', d, {...d.keys, 'role': 'member', 'inv': ik.pk}, self: d.sign, invite: ik);
}

void main() {
  late Dev parent, partner, kid, m, x, np, w, web;
  late Log log;

  setUp(() async {
    parent = await Dev.make(1);
    partner = await Dev.make(2);
    kid = await Dev.make(3);
    m = await Dev.make(4);
    x = await Dev.make(5);
    np = await Dev.make(6);
    w = await Dev.make(7);
    web = await Dev.make(8);
    log = Log();
    await log.start();
    await log.put('create', parent, {...parent.keys, 'role': 'admin'});
    await log.put('add', parent, {...partner.keys, 'role': 'admin'});
    await log.put('add', parent, {...kid.keys, 'role': 'child'});
    await log.put('add', parent, {...m.keys, 'role': 'member'});
  });

  ({String? reason, bool removed}) last(String dev) {
    final p = rosterPolicy(log.st);
    final n = log.entries.length - 1;
    final a = p.acts.where((a) => a.n == n).firstOrNull;
    return (reason: a?.reason, removed: !log.st.members.containsKey(dev));
  }

  group('a removal without authority is flagged, and still applied by the roster', () {
    test('a child removes a parent: suspect (no_authority); the parent keeps the circle', () async {
      await log.put('remove', kid, {'dev': parent.id});
      expect(last(parent.id), (reason: SuspectReason.noAuthority, removed: true));
    });

    test('a child removes another member: suspect', () async {
      await log.put('remove', kid, {'dev': m.id});
      expect(last(m.id).reason, SuspectReason.noAuthority);
    });

    test('a plain member removes an administrator: suspect', () async {
      await log.put('remove', m, {'dev': partner.id});
      expect(last(partner.id).reason, SuspectReason.noAuthority);
    });

    test('an administrator\'s new phone admitted via the number, not confirmed yet, removes the other administrator: suspect', () async {
      await log.put('add', m, {...np.keys, 'role': 'member', 'via': 'phone', 'for': [parent.id]});
      await log.put('remove', np, {'dev': partner.id});
      expect(last(partner.id).reason, SuspectReason.noAuthority);
    });

    test('a suspect removal voids no invites and marks nobody as removed by someone else', () async {
      final ik = await SignKeyPair.generate();
      await log.put('invite', parent, {'ipk': ik.pk, 'uses': 5, 'exp': DateTime.utc(2026, 12, 18).millisecondsSinceEpoch, 'role': 'member'});
      await log.put('remove', kid, {'dev': m.id});
      expect(invitesToRevoke(log.st, parent.id), isEmpty);
      await log.join(m, ik);
      expect(rosterPolicy(log.st).isSuspect(m.id), isFalse);
    });
  });

  group('the legitimate removals stay clean', () {
    test('an administrator removes a member, and a plain member removes another plain member (the server decides that one)', () async {
      await log.put('remove', parent, {'dev': m.id});
      expect(last(m.id), (reason: null, removed: true));
      await log.put('add', parent, {...x.keys, 'role': 'member'});
      await log.put('add', parent, {...m.keys, 'role': 'member'});
      await log.put('remove', x, {'dev': m.id});
      expect(last(m.id).reason, isNull);
    });

    test('a member removes its own other phone, in both directions (tied by `for`)', () async {
      await log.put('add', parent, {...np.keys, 'role': 'member', 'via': 'phone', 'for': [kid.id]});
      // the child's own new phone removes the old one (the confirmed removal of an old phone the server replaced)
      await log.put('remove', np, {'dev': kid.id});
      expect(last(kid.id).reason, isNull);
      // and an old phone removes the new one ("this wasn't me")
      await log.put('add', parent, {...kid.keys, 'role': 'child'});
      await log.put('add', parent, {...x.keys, 'role': 'member', 'via': 'phone', 'for': [kid.id]});
      await log.put('remove', kid, {'dev': x.id});
      expect(last(x.id).reason, isNull);
    });

    test('a parent that is no administrator in the roster removes the child\'s watch it linked, and a member its web dashboard', () async {
      await log.put('add', m, {...w.keys, 'role': watchRole, 'of': m.id});
      await log.put('remove', m, {'dev': w.id});
      expect(last(w.id).reason, isNull);
      await log.put('add', m, {...web.keys, 'role': 'viewer'});
      await log.put('remove', m, {'dev': web.id});
      expect(last(web.id).reason, isNull);
    });

    test('an adult member removes someone\'s new phone that nobody confirmed yet; a child may not', () async {
      await log.put('add', parent, {...np.keys, 'role': 'member', 'via': 'phone', 'for': [partner.id]});
      await log.put('remove', kid, {'dev': np.id});
      expect(last(np.id).reason, SuspectReason.noAuthority);
      await log.put('add', parent, {...np.keys, 'role': 'member', 'via': 'phone', 'for': [partner.id]});
      await log.put('remove', m, {'dev': np.id});
      expect(last(np.id).reason, isNull);
    });

    test('an administrator\'s new phone, confirmed (QR or "this was me"), carries its authority; added by the old phone itself at once', () async {
      await log.put('add', m, {...np.keys, 'role': 'member', 'via': 'phone', 'for': [parent.id]});
      await log.put('confirm', parent, np.keys);
      await log.put('remove', np, {'dev': partner.id});
      expect(last(partner.id).reason, isNull);
      // QR by the old phone: tied to it by the add itself
      await log.put('add', parent, {...x.keys, 'role': 'member', 'for': [parent.id]});
      await log.put('add', parent, {...partner.keys, 'role': 'admin'});
      await log.put('remove', x, {'dev': partner.id});
      expect(last(partner.id).reason, isNull);
    });

    test('leaving yourself is never flagged, also for a child', () async {
      await log.put('remove', kid, {'dev': kid.id});
      expect(last(kid.id).reason, isNull);
    });
  });

  group('back on an administrator\'s invite made after the removal', () {
    test('clean on an administrator\'s later invite; a member\'s later invite stays removed_member, as the server refuses it', () async {
      await log.put('add', parent, {...x.keys, 'role': 'member'});
      await log.put('remove', parent, {'dev': x.id});
      final ik = await SignKeyPair.generate(), ik2 = await SignKeyPair.generate();
      final exp = DateTime.utc(2026, 12, 18).millisecondsSinceEpoch;
      await log.put('invite', m, {'ipk': ik.pk, 'uses': 5, 'exp': exp, 'role': 'member'});
      await log.join(x, ik);
      expect(last(x.id).reason, SuspectReason.removedMember);
      await log.put('remove', x, {'dev': x.id});
      await log.put('invite', partner, {'ipk': ik2.pk, 'uses': 1, 'exp': exp, 'role': 'member'});
      await log.join(x, ik2);
      expect(last(x.id).reason, isNull);
      expect(rosterPolicy(log.st).isSuspect(x.id), isFalse);
    });

    test('an administrator\'s invite made before the removal stays stale', () async {
      await log.put('add', parent, {...x.keys, 'role': 'member'});
      final ik = await SignKeyPair.generate();
      await log.put('invite', parent, {'ipk': ik.pk, 'uses': 5, 'exp': DateTime.utc(2026, 12, 18).millisecondsSinceEpoch, 'role': 'member'});
      await log.put('remove', parent, {'dev': x.id});
      await log.join(x, ik);
      expect(last(x.id).reason, SuspectReason.staleInvite);
    });
  });
}
