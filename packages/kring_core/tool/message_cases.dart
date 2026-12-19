// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Message cases for the shared vector (tool/vector.dart → web/test/core-vector.json, key `messages`): envelopes in a strict
// circle with a carried-over member, signature edge cases and replays, each with Dart's verdict. web/test/message-
// vector.test.js checks that web/js/proto.js and roster.js decide the same (strict Ed25519 on envelopes);
// test/message_rules_test.dart checks the verdicts against what the rules say.
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:kring_core/kring_core.dart';

const _circle = '01a1c220-0000-7000-8000-0000000000c1';
const _t0 = 1765800000000;
final _l = BigInt.parse('7237005577332262213973186563042994240857116359379907606001950938285454250989');

/// Expected verdict per case name: the rule as written down, independent of the code under test.
const messageExpect = {
  'signed': 'accept',
  'signedOldProfileReplay': 'ignore',
  'signedSameProfileAgain': 'accept',
  'signedOldStatus': 'accept',
  'unsignedFromRosterMember': 'forged',
  'unsignedFromCarriedOver': 'accept',
  'unsignedCarriedOverPlace': 'accept',
  'unsignedCarriedOverStatus': 'ignore',
  'unsignedCarriedOverHistory': 'pointsBefore',
  'unsignedSameEpochAsPin': 'forged',
  'unsignedNeverSigned': 'ignore',
  'unknownKey': 'ignore',
  'malformedSignatureField': 'forged',
  'sigBigS': 'forged',
  'sigSmallOrderKey': 'forged',
  'sigNegZeroR': 'forged',
  'sigNonCanonicalKey': 'forged',
  'sigWrongKey': 'forged',
};

class _Dev {
  _Dev(this.id, this.sign);
  final String id;
  final SignKeyPair sign;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(List.filled(32, id.codeUnitAt(35))), 'sig': sign.pk};
}

Future<_Dev> _dev(int n) async => _Dev('01a1c511-0000-7000-8000-${n.toRadixString(16).padLeft(12, '0')}', await SignKeyPair.fromSeed(List.filled(32, n)));

List<int> _senderMessage(Envelope e, String json) => [...utf8.encode('kring-env1|'), ...e.aad, 0x7c, ...utf8.encode(json)];

/// Seals [json] exactly as given (so any `_s` value can be tested).
Future<Envelope> _sealRaw(List<int> key, Envelope draft, String json) async {
  final aead = Xchacha20.poly1305Aead();
  final box = await aead.encrypt(pad(utf8.encode(json)), secretKey: SecretKey(key), nonce: aead.newNonce(), aad: draft.aad);
  return Envelope(
    id: draft.id,
    circle: draft.circle,
    sender: draft.sender,
    epoch: draft.epoch,
    seq: draft.seq,
    type: draft.type,
    body: Uint8List.fromList([...box.nonce, ...box.cipherText, ...box.mac.bytes]),
  );
}

Envelope _draft(String sender, int epoch, int seq, String type, int n) => Envelope(
    id: '01a1c600-0000-7000-8000-${n.toRadixString(16).padLeft(12, '0')}', circle: _circle, sender: sender, epoch: epoch, seq: seq, type: type, body: Uint8List(0));

String _withSig(String json, String sig) => '${json.substring(0, json.length - 1)},"_s":"$sig"}';

/// S + L: the same signature with a non-canonical scalar.
String _bigS(String sig) {
  final s = b64urlDecode(sig);
  var v = BigInt.zero;
  for (var i = 63; i >= 32; i--) {
    v = (v << 8) | BigInt.from(s[i]);
  }
  v += _l;
  final out = Uint8List.fromList(s);
  for (var i = 32; i < 64; i++) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return b64urlEncode(out);
}

Future<Map<String, Object?>> messageVector() async {
  final k1 = List<int>.filled(32, 1), k2 = List<int>.filled(32, 2);
  final a = await _dev(1), b = await _dev(2), c = await _dev(3), stranger = await _dev(9);
  // an old circle: A and B enrolled (carried over), A sealed it (strict), then added C through the roster
  final log = <RosterEntry>[];
  Future<RosterState> st() => verifyRoster(_circle, log, keys: {1: k1});
  Future<void> put(String op, _Dev by, Map<String, Object?> f) async =>
      log.add(await rosterEntry(await st(), op, by.id, f, signer: by.sign, now: DateTime.fromMillisecondsSinceEpoch(_t0 + log.length)));
  await put('enroll', a, await enrollFields(_circle, a.id, a.keys['box'] as String, a.sign.pk, 1, k1));
  await put('enroll', b, await enrollFields(_circle, b.id, b.keys['box'] as String, b.sign.pk, 1, k1));
  await put('confirm', a, {...a.keys, 'seal': true});
  await put('add', a, {...c.keys, 'role': 'member'});
  final roster = await st();
  final strict = roster.hashes.isNotEmpty && !roster.enrollOpen;

  final identity = 'AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  final cases = <String, Map<String, Object?>>{};
  var n = 0;
  Future<void> add(String name, _Dev from, int epoch, int seq, String type, Map<String, Object?> payload,
      {SignKeyPair? signer, String Function(String sig)? sig, String? rawSig, String? pk, int? pinEpoch, int? newestSeq, bool history = false, String? json}) async {
    final key = epoch == 1 ? k1 : k2;
    final draft = _draft(from.id, epoch, seq, type, n++);
    var text = json ?? jsonEncode(payload);
    if (rawSig != null) {
      text = _withSig(text, rawSig);
    } else if (signer != null) {
      final s = await signer.sign(_senderMessage(draft, text));
      text = _withSig(text, sig == null ? s : sig(s));
    }
    final env = await _sealRaw(key, draft, text);
    final senderPk = pk ?? roster.ever[from.id]?.sig;
    final opened = await CircleCipher(key, epoch: epoch).openChecked(env, senderPk);
    final verdict = messageVerdict(
      proof: opened.proof,
      strict: strict,
      type: type,
      epoch: epoch,
      seq: seq,
      pinEpoch: pinEpoch,
      carriedOver: carriedOver(roster, from.id),
      history: history,
      newestSeq: newestSeq,
    );
    cases[name] = {
      'envelope': env.toJson(),
      'key': b64urlEncode(key),
      'pk': senderPk,
      'pkFromRoster': pk == null,
      'pinEpoch': pinEpoch,
      'newestSeq': newestSeq,
      'history': history,
      'proof': opened.proof.name,
      'verdict': verdict.name,
      'payload': opened.payload,
    };
  }

  final name = {'name': 'C', 'color': '#2563eb'};
  await add('signed', c, 2, 10, EnvelopeType.profile, name, signer: c.sign);
  await add('signedOldProfileReplay', c, 2, 5, EnvelopeType.profile, {'name': 'Old', 'color': '#2563eb'}, signer: c.sign, newestSeq: 10);
  await add('signedSameProfileAgain', c, 2, 10, EnvelopeType.profile, name, signer: c.sign, newestSeq: 10);
  await add('signedOldStatus', c, 2, 5, EnvelopeType.status, {'t': _t0}, signer: c.sign, newestSeq: 10);
  await add('unsignedFromRosterMember', c, 1, 99, EnvelopeType.profile, {'name': 'Forged', 'color': '#000000'}, pinEpoch: 2);
  await add('unsignedFromCarriedOver', b, 1, 3, EnvelopeType.profile, {'name': 'B', 'color': '#16a34a'}, pinEpoch: 2);
  await add('unsignedCarriedOverPlace', b, 1, 4, EnvelopeType.place, {'id': 'p1', 'name': 'Home'}, pinEpoch: 2);
  await add('unsignedCarriedOverStatus', b, 1, 5, EnvelopeType.status, {'t': _t0}, pinEpoch: 2);
  await add('unsignedCarriedOverHistory', b, 1, 6, EnvelopeType.locBatch, {'pts': [{'t': _t0, 'la': 52.1, 'lo': 5.1}]}, pinEpoch: 2, history: true);
  await add('unsignedSameEpochAsPin', b, 2, 7, EnvelopeType.profile, {'name': 'B', 'color': '#16a34a'}, pinEpoch: 2);
  await add('unsignedNeverSigned', b, 1, 8, EnvelopeType.profile, {'name': 'B', 'color': '#16a34a'});
  await add('unknownKey', stranger, 2, 1, EnvelopeType.profile, {'name': 'X', 'color': '#000000'}, signer: stranger.sign);
  await add('malformedSignatureField', c, 2, 11, EnvelopeType.profile, const {}, json: '{"name":"C","_s":"short"}');
  await add('sigBigS', c, 2, 12, EnvelopeType.profile, name, signer: c.sign, sig: _bigS);
  // message-independent signatures that lenient verifiers (ZIP-215, cofactored) accept for every message
  final r0s0 = 'AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  await add('sigSmallOrderKey', c, 2, 13, EnvelopeType.profile, name, rawSig: r0s0, pk: identity);
  await add('sigNegZeroR', c, 2, 14, EnvelopeType.profile, name,
      rawSig: 'AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', pk: identity);
  await add('sigNonCanonicalKey', c, 2, 15, EnvelopeType.profile, name, rawSig: r0s0, pk: '7v_______________________________________38');
  await add('sigWrongKey', c, 2, 16, EnvelopeType.profile, name, signer: stranger.sign);
  return {'circle': _circle, 'roster': [for (final e in log) e.toJson()], 'keys': {'1': b64urlEncode(k1)}, 'strict': strict, 'cases': cases};
}
