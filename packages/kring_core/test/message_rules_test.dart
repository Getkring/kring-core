// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Signed messages, newest-only types and strict Ed25519 on envelopes: the verdicts of the shared message vector (tool/message_cases.dart, also
// checked in the browser by web/test/message-vector.test.js) are the ones the rules prescribe.
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

import '../tool/message_cases.dart';

void main() {
  late Map<String, dynamic> v;
  setUpAll(() async => v = await messageVector());

  test('the circle of the vector is strict and has a carried-over member', () {
    expect(v['strict'], isTrue);
    expect((v['cases'] as Map).length, messageExpect.length);
  });

  for (final e in messageExpect.entries) {
    test('case "${e.key}": ${e.value}', () {
      final c = (v['cases'] as Map)[e.key] as Map;
      expect(c['verdict'], e.value);
    });
  }

  test('newest-only applies only to types without their own order', () {
    expect(messageVerdict(proof: SenderProof.valid, strict: true, type: EnvelopeType.profile, epoch: 2, seq: 4, newestSeq: 5), MessageVerdict.ignore);
    for (final t in [EnvelopeType.place, EnvelopeType.status, EnvelopeType.locBatch, EnvelopeType.circle, EnvelopeType.sos]) {
      expect(messageVerdict(proof: SenderProof.valid, strict: true, type: t, epoch: 2, seq: 4, newestSeq: 5), MessageVerdict.accept, reason: t);
    }
  });

  test('a circle that is not strict yet still takes messages from older apps', () {
    expect(messageVerdict(proof: SenderProof.unsigned, strict: false, type: EnvelopeType.locBatch, epoch: 1, seq: 1), MessageVerdict.accept);
    expect(messageVerdict(proof: SenderProof.unknownKey, strict: false, type: EnvelopeType.status, epoch: 1, seq: 1), MessageVerdict.accept);
    expect(messageVerdict(proof: SenderProof.unsigned, strict: false, type: EnvelopeType.profile, epoch: 1, seq: 1, pinEpoch: 2), MessageVerdict.accept);
  });
}
