// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// The shared test vector of the core: inputs with the verdict of this Dart code next to them, so that the browser
// files (web/js) can be checked to decide exactly the same. Read by web/test/roster-vector.test.js,
// roster-policy-vector.test.js, message-vector.test.js, invite-vector.test.js, photo-vector.test.js,
// session-store.test.js and keys.test.js.
// Run from packages/kring_core: dart run tool/vector.dart > ../../web/test/core-vector.json
// Keys are drawn at random, so every run gives a different file with the same verdicts.
import 'dart:convert';

import 'package:kring_core/kring_core.dart';

import 'epoch_fixture.dart' show epochFixture;
import 'invite_cases.dart';
import 'message_cases.dart';
import 'photo_cases.dart';
import 'policy_cases.dart';
import 'roster_cases.dart';

/// The vector as a map; the private Kring repository adds cases for code that is not in this package.
Future<Map<String, Object?>> coreVector() async {
  final key = newCircleKey();
  final c = CircleCipher(key);
  final e = await c.seal(
    circle: '0192f1c4-0000-7000-8000-000000000001',
    sender: '0192f1c4-0000-7000-8000-000000000002',
    seq: 42,
    type: EnvelopeType.locBatch,
    payload: LocBatch(points: [
      LocPoint(t: DateTime.utc(2026, 10, 29, 12), lat: 52.370216, lng: 4.895168, acc: 8, battery: 77, activity: 'walking'),
    ], status: DeviceStatus(t: DateTime.utc(2026, 10, 29, 12), permission: 'always', powerSave: true)).toJson(),
  );
  final pair = PairingCode('pair_test_1234', newCircleKey());
  final pairBlob = await sealPairing(pair, {'circle': e.circle, 'k': b64urlEncode(key), 'e': 1});
  final web = await DeviceKeyPair.generate();
  final keyBox = await sealKeyBox(recipientPk: web.publicKey, circle: e.circle, epoch: 2, device: 'web-dev', key: key);
  final inv = Invite(circleId: e.circle, code: 'testcode_-1', key: key);
  return {
    'key': b64urlEncode(key),
    'envelope': e.toJson(),
    'invite': inv.toLink('https://x.test'),
    'pair': pair.toString(),
    'pairBlob': pairBlob,
    'webPriv': b64urlEncode(web.privateKey),
    'webPub': b64urlEncode(web.publicKey),
    'keyBox': keyBox,
    // session-only web pairing: the deadline and the expiry rule, decided identically in web/js/proto.js
    'webSession': {
      'maxMs': webSessionMax.inMilliseconds,
      'cases': [
        for (final (exp, now) in <(Object?, int)>[(1000, 999), (1000, 1000), (1000, 1001), (null, 5000), (0, 5000), (-1, 5000), ('1000', 5000), (1000.5, 5000), (true, 5000)])
          {'exp': exp, 'now': now, 'expired': webViewerExpired(exp, now)},
      ],
    },
    'roster': await rosterVector(),
    'anchors': await anchorVector(),
    'policy': await policyVector(),
    'ed25519': await ed25519Vector(),
    'messages': await messageVector(),
    'invites': await inviteVector(),
    'photos': photoVector(),
    'epochs': await epochFixture(),
  };
}

Future<void> main() async => print(jsonEncode(await coreVector()));
