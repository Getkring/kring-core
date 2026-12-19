// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'b64.dart';
import 'cipher.dart';
import 'envelope.dart';
import 'keybox.dart';

/// Per-friend ghost mode. All members of a circle share one key, so whoever hides from some friends sends their location
/// encrypted once more: a fresh key per batch, sealed (sealed box) only for the friends allowed to see it. The others
/// (and older apps) see only the outside: no points and status "hidden".
/// Batch layout: pts (empty), st (hidden), w = {k: {device: box}, e: envelope}.
abstract final class SealedFor {
  static const field = 'w';

  static Future<Map<String, Object?>> seal({
    required String circle,
    required String sender,
    required int epoch,
    required Map<String, String> recipients, // device -> public key (b64url)
    required Map<String, Object?> inner,
  }) async {
    final key = newCircleKey();
    final env = await CircleCipher(key, epoch: epoch).seal(circle: circle, sender: sender, seq: 0, type: EnvelopeType.locBatch, payload: inner);
    return {
      'k': {
        for (final r in recipients.entries)
          r.key: await sealKeyBox(recipientPk: b64urlDecode(r.value), circle: circle, epoch: epoch, device: r.key, key: key),
      },
      'e': env.toJson(),
    };
  }

  /// The inner payload for [device], or null if not addressed to it. [sender] and [epoch] are those of the outer
  /// envelope, whose signature covers this whole field. The inner envelope carries no signature of its own, so it
  /// must name the same circle, sender and epoch: otherwise a member could put someone else's sealed part into its own
  /// batch and have that location shown as its own.
  static Future<Map<String, Object?>?> open(Map<String, Object?> outer,
      {required DeviceKeyPair me, required String device, required String circle, required String sender, required int epoch}) async {
    final w = outer[field];
    if (w is! Map) return null;
    final box = (w['k'] as Map?)?[device];
    if (box is! String) return null;
    try {
      final key = await openKeyBox(me: me, circle: circle, epoch: epoch, device: device, box: box);
      final env = Envelope.fromJson((w['e'] as Map).cast<String, Object?>());
      if (env.circle != circle || env.sender != sender || env.epoch != epoch || env.type != EnvelopeType.locBatch) return null;
      return await CircleCipher(key, epoch: epoch).open(env);
    } catch (_) {
      return null;
    }
  }
}
