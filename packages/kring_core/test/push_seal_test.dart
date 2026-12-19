// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// The iOS Location Push extension encrypts without Dart (KringSeal.swift). This
// envelope was made with exactly that algorithm (HChaCha20 + ChaCha20-Poly1305,
// padding, signature as "_s", fixed nonce): Dart must open it and recognise the
// sender. The same vectors are in RunnerTests (Swift).
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const key = 'yMfGxcTDwsHAv769vLu6ubi3trW0s7KxsK-urayrqqk';
const pk = 'ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ';
const swiftEnvelope = {
  'v': 1,
  'id': '01a1e3a1-976a-78c9-b59d-082b09ff7000',
  'circle': '01a1c220-0000-7000-8000-00000000000a',
  'sender': '01a1c2de-0000-7000-8000-00000000d001',
  'epoch': 3,
  'seq': 4243,
  'type': 'loc_batch',
  'body': 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXv8JV2T0j1hmowSSznPLSgMZ8jienQ_sVVteWo2OlSNBICzdlksDJDR6P6JeC3uW5dncx71kQ1vaFi6D86FKRqzUfuVSFipLSa3SiIMVnfFO4x5Ge3NsQTOyAOAIujAiYKGyYDTLQHpdaJbJekZe5c3jhMzWXqb6653HODt3S_14dkD4YYk2MySSZrZLkGGYt0IvGcT0B70uQkUntKs6-w67iBiDYSrX8IoJQeecGZIIqqEEmsIIADWN1RqWesLtON7B1f8lgITNhVDg26pEoFFoIIGiNI2uQswOa0CTGPt0VjQxiiPuQyCib91QTiEkCYIpAgytVhbb_Tq0DvdBoo1j9yBzOUjMzVSINkb2OaG0',
};

void main() {
  test('envelope from the extension: Dart opens it and the signature is valid', () async {
    final env = Envelope.fromJson(swiftEnvelope);
    final r = await CircleCipher(b64urlDecode(key), epoch: 3).openChecked(env, pk);
    expect(r.proof, SenderProof.valid);
    final batch = LocBatch.fromJson(r.payload);
    expect(batch.points.single.lat, 52.1);
    expect(batch.points.single.moving, isFalse);
    expect(batch.status, isNull, reason: 'the extension only sends a point, never a status');
  });

  test('modified metadata (different sequence number): opening fails', () async {
    final env = Envelope.fromJson({...swiftEnvelope, 'seq': 4244});
    await expectLater(CircleCipher(b64urlDecode(key), epoch: 3).open(env), throwsA(anything));
  });
}
