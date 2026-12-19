// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'envelope.dart';
import 'padding.dart';
import 'roster.dart';
import 'uuid7.dart';

const _nonceLength = 24;
const _macLength = 16;
const keyLength = 32;

/// What an envelope proves about its sender.
enum SenderProof {
  /// Signed by the sender's key.
  valid,

  /// Claims a signature that does not verify: forged by a circle-key holder. Any `_s` field that is not exactly
  /// the signature tail counts as this, never as [unsigned].
  invalid,

  /// Signed, but the sender's key is not (yet) known.
  unknownKey,

  /// Not signed (older app).
  unsigned,
}

final _signedTail = RegExp(r'"_s":"([A-Za-z0-9_-]{86})"\}$');

List<int> _senderMessage(List<int> aad, String json) => [...utf8.encode('kring-env1|'), ...aad, 0x7c, ...utf8.encode(json)];

/// A new random 256-bit circle key.
Uint8List newCircleKey() {
  final r = Random.secure();
  return Uint8List.fromList(List.generate(keyLength, (_) => r.nextInt(256)));
}

/// Encrypts and decrypts envelopes with one circle key: XChaCha20-Poly1305 (IETF), random 24-byte nonces,
/// byte-compatible with libsodium `crypto_aead_xchacha20poly1305_ietf_*` for the web client.
class CircleCipher {
  CircleCipher(List<int> key, {this.epoch = 1, this.signer})
      : _key = SecretKey(List<int>.unmodifiable(_checkKey(key)));

  /// A real check, not an `assert`: asserts are disabled in release builds.
  static List<int> _checkKey(List<int> key) {
    if (key.length != keyLength) throw ArgumentError.value(key.length, 'key', 'circle key must be $keyLength bytes');
    return key;
  }

  final SecretKey _key;
  final int epoch;

  /// Signs every envelope: members share the circle key, so without a signature one member could impersonate
  /// another. The signature is inside the ciphertext.
  final SignKeyPair? signer;
  static final _aead = Xchacha20.poly1305Aead();

  Future<Envelope> seal({
    required String circle,
    required String sender,
    required int seq,
    required String type,
    required Map<String, Object?> payload,
    String? id,
  }) async {
    final draft = Envelope(
      id: id ?? uuid7(),
      circle: circle,
      sender: sender,
      epoch: epoch,
      seq: seq,
      type: type,
      body: Uint8List(0),
    );
    var json = jsonEncode(payload);
    if (signer != null) {
      // appended as text so the recipient verifies the exact bytes (no Dart/JS differences); older apps ignore it
      final sig = await signer!.sign(_senderMessage(draft.aad, json));
      json = '${json.substring(0, json.length - 1)}${json == '{}' ? '' : ','}"_s":"$sig"}';
    }
    final plain = pad(utf8.encode(json));
    final box = await _aead.encrypt(
      plain,
      secretKey: _key,
      nonce: _aead.newNonce(),
      aad: draft.aad,
    );
    final body = Uint8List(_nonceLength + box.cipherText.length + _macLength)
      ..setAll(0, box.nonce)
      ..setAll(_nonceLength, box.cipherText)
      ..setAll(_nonceLength + box.cipherText.length, box.mac.bytes);
    return Envelope(
      id: draft.id,
      circle: circle,
      sender: sender,
      epoch: epoch,
      seq: seq,
      type: type,
      body: body,
    );
  }

  /// Throws [SecretBoxAuthenticationError] if content or metadata was altered or the key is wrong.
  Future<Map<String, Object?>> open(Envelope e) async => (await openChecked(e, null)).payload;

  /// Decrypts and verifies the sender against its roster key.
  Future<({Map<String, Object?> payload, SenderProof proof})> openChecked(Envelope e, String? senderPk) async {
    if (e.body.length < _nonceLength + _macLength) {
      throw const FormatException('Envelope too short');
    }
    final b = e.body;
    final box = SecretBox(
      Uint8List.sublistView(b, _nonceLength, b.length - _macLength),
      nonce: Uint8List.sublistView(b, 0, _nonceLength),
      mac: Mac(Uint8List.sublistView(b, b.length - _macLength)),
    );
    final plain = await _aead.decrypt(box, secretKey: _key, aad: e.aad);
    // fatal UTF-8 decoding, as in the web client (`fatal: true`)
    final json = utf8.decode(unpad(Uint8List.fromList(plain)));
    final decoded = jsonDecode(json);
    if (decoded is! Map) throw const FormatException('Envelope payload is not an object');
    final payload = decoded.cast<String, Object?>();
    // any signature field that is not exactly the signature tail is a forgery attempt
    final claimed = payload.containsKey('_s');
    payload.remove('_s');
    final m = _signedTail.firstMatch(json);
    if (m == null) return (payload: payload, proof: claimed ? SenderProof.invalid : SenderProof.unsigned);
    if (senderPk == null) return (payload: payload, proof: SenderProof.unknownKey);
    // the original text: everything before the appended field
    var original = json.substring(0, m.start);
    original = original.endsWith(',') ? '${original.substring(0, original.length - 1)}}' : '$original}';
    final ok = await verifySignature(senderPk, _senderMessage(e.aad, original), m.group(1)!);
    return (payload: payload, proof: ok ? SenderProof.valid : SenderProof.invalid);
  }
}
