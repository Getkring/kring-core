// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Which opened envelopes a client takes. The app and the web dashboard (messageVerdict in web/js/proto.js) apply this
// one rule; tool/vector.dart writes cases with Dart's
// verdict and web/test/message-vector.test.js checks that the browser decides the same.
import 'cipher.dart';
import 'envelope.dart';
import 'roster.dart';

/// What to do with an opened envelope.
enum MessageVerdict {
  /// Take the payload.
  accept,

  /// Drop quietly: unknown key or unsigned in a strict circle, or older than a newer message already seen.
  ignore,

  /// Drop and warn: written in another member's name by someone holding the circle key.
  forged,

  /// History only: keep the location points from before the sender's first signature.
  pointsBefore,
}

/// Envelope types where only the newest message per sender counts and nothing else orders them, so a replayed older
/// one would silently undo a change. Places (folded per place id), status and locations (ordered by their own
/// time) are not in here.
const newestOnlyTypes = {EnvelopeType.profile};

/// Whether [device] joined the roster by enrolment, i.e. was in the circle before the roster existed. Only such a
/// member ever wrote unsigned messages; whoever joined through the roster always signed.
bool carriedOver(RosterState? st, String device) {
  final m = st?.ever[device];
  return m != null && m.n >= 0 && m.n < st!.entries.length && st.entries[m.n].op == 'enroll';
}

/// The verdict for an envelope of [type] under [epoch] with sequence number [seq].
///
/// - [strict]: the circle takes nothing unsigned and nothing from unknown keys.
/// - [pinEpoch]: epoch of the sender's first signed message on this device; null when it never signed. Unsigned
///   messages only count when written under an older circle key than that (the envelope epoch is authenticated by the
///   circle key, the server's receive time is not).
/// - [carriedOver]: see [carriedOver]; in a strict circle only such a member's older unsigned messages count.
/// - [newestSeq]: highest sequence number of a signed message of this [type] from this sender; a lower one is a
///   replay for [newestOnlyTypes]. The same message again (equal seq) is fine.
MessageVerdict messageVerdict({
  required SenderProof proof,
  required bool strict,
  required String type,
  required int epoch,
  required int seq,
  int? pinEpoch,
  bool carriedOver = false,
  bool history = false,
  int? newestSeq,
}) {
  if (proof == SenderProof.invalid) return MessageVerdict.forged;
  if (newestSeq != null && newestOnlyTypes.contains(type) && seq < newestSeq) return MessageVerdict.ignore;
  switch (proof) {
    case SenderProof.valid:
      return MessageVerdict.accept;
    case SenderProof.unknownKey:
      return strict ? MessageVerdict.ignore : MessageVerdict.accept;
    case SenderProof.invalid:
      return MessageVerdict.forged;
    case SenderProof.unsigned:
      if (pinEpoch == null) return strict ? MessageVerdict.ignore : MessageVerdict.accept;
      if (epoch >= pinEpoch) return MessageVerdict.forged;
      if (strict && !carriedOver) return MessageVerdict.forged;
      if (type == EnvelopeType.profile || type == EnvelopeType.circle || type == EnvelopeType.place) return MessageVerdict.accept;
      if (history && type == EnvelopeType.locBatch) return MessageVerdict.pointsBefore;
      return MessageVerdict.ignore;
  }
}
