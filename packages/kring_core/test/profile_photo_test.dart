// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Profile photo inside the encrypted profile: round trip, an absent field (old apps), strict checks on receive, and the
// size of the envelope against the server's limit.
import 'dart:convert';

import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

import '../tool/photo_cases.dart';

/// The server refuses a larger envelope body (the server code is not part of this package).
const serverMaxEnvelopeBody = 64 * 1024;

void main() {
  final photo = base64.encode(fakeJpeg(9000));

  group('profile with a photo', () {
    test('round trip keeps the photo and the other fields', () {
      final p = Profile.fromJson(Profile(name: 'Wilma', color: '#2563eb', emoji: '🙂', views: true, photo: photo).toJson());
      expect(p.photo, photo);
      expect(p.name, 'Wilma');
      expect(p.color, '#2563eb');
      expect(p.emoji, '🙂');
      expect(p.views, isTrue);
    });

    test('round trip through JSON text (as inside an envelope)', () {
      final text = jsonEncode(Profile(name: 'Wilma', color: '#2563eb', photo: photo).toJson());
      expect(Profile.fromJson((jsonDecode(text) as Map).cast<String, Object?>()).photo, photo);
    });

    test('without a photo the JSON is exactly what older apps send', () {
      expect(jsonEncode(const Profile(name: 'Wilma', color: '#2563eb').toJson()), '{"name":"Wilma","color":"#2563eb"}');
      expect(jsonEncode(const Profile(name: 'Wilma', color: '#2563eb', emoji: '🙂', views: true).toJson()), '{"name":"Wilma","color":"#2563eb","emoji":"🙂","vw":true}');
      expect(const Profile(name: 'Wilma', color: '#2563eb').toJson().containsKey('photo'), isFalse);
    });

    test('a profile from an old app (no photo field) still parses', () {
      final p = Profile.fromJson(const {'name': 'Opa', 'color': '#16a34a'});
      expect(p.name, 'Opa');
      expect(p.photo, isNull);
      expect(Profile.fromJson(const {'name': 'Opa'}).color, '#64748b');
      expect(Profile.fromJson(const <String, Object?>{}).name, '?');
    });

    test('an old app reading a profile with a photo keeps name and colour (it only reads the fields it knows)', () {
      final j = Profile(name: 'Wilma', color: '#2563eb', photo: photo).toJson();
      // what Profile.fromJson did before the photo existed
      expect(j['name'], 'Wilma');
      expect(j['color'], '#2563eb');
      expect(j['emoji'], isNull);
      expect(j['vw'], isNull);
    });

    test('copyWith keeps, replaces and clears', () {
      final a = Profile(name: 'Wilma', color: '#2563eb', photo: photo);
      final other = base64.encode(fakeJpeg(500));
      expect(a.copyWith(name: 'W').photo, photo);
      expect(a.copyWith(photo: other).photo, other);
      expect(a.copyWith(clearPhoto: true).photo, isNull);
      expect(a.copyWith(clearPhoto: true).name, 'Wilma');
      expect(a.copyWith(clearPhoto: true).toJson().containsKey('photo'), isFalse, reason: 'removing must reach the circle as a profile without photo');
    });

    test('same limit as photoMaxBytes', () {
      expect(Profile.maxPhotoBytes, photoMaxBytes);
    });
  });

  group('a photo from someone else is never trusted', () {
    final expected = <String, String?>{
      'jpeg': 'image/jpeg', 'png': 'image/png', 'webp': 'image/webp', 'jpegPadded1': 'image/jpeg', 'jpegPadded2': 'image/jpeg',
      'smallest': 'image/jpeg', 'largest': 'image/jpeg',
      'tooSmall': null, 'tooLarge': null, 'wayTooLarge': null, 'empty': null, 'notAnImage': null, 'gif': null, 'svg': null, 'html': null,
      'base64url': null, 'unpadded': null, 'paddingInside': null, 'withNewline': null, 'withSpace': null, 'dataUrl': null, 'cssBreakout': null,
      'number': null, 'list': null, 'map': null, 'bool': null, 'null': null,
    };

    test('every case is covered', () => expect(photoCases().keys.toSet(), expected.keys.toSet()));

    for (final e in photoCases().entries) {
      test('${e.key}: ${expected[e.key] ?? 'dropped'}', () {
        final bytes = photoBytes(e.value);
        expect(bytes == null ? null : photoMime(bytes), expected[e.key]);
        // inside a profile: never a crash, the name stays, the photo only when accepted
        final p = Profile.fromJson({'name': 'Wilma', 'color': '#2563eb', 'photo': e.value});
        expect(p.name, 'Wilma');
        expect(p.photo, expected[e.key] == null ? isNull : e.value);
        expect(cleanPhoto(e.value), expected[e.key] == null ? isNull : e.value);
      });
    }

    test('an accepted photo holds only characters that are safe in a URL or style attribute', () {
      final safe = RegExp(r'^[A-Za-z0-9+/]+={0,2}$');
      for (final e in photoCases().entries) {
        final ok = cleanPhoto(e.value);
        if (ok != null) expect(safe.hasMatch(ok), isTrue, reason: e.key);
      }
    });

    test('a smaller limit can be asked for', () {
      expect(cleanPhoto(base64.encode(fakeJpeg(1000)), maxBytes: 999), isNull);
      expect(cleanPhoto(base64.encode(fakeJpeg(999)), maxBytes: 999), isNotNull);
    });

    test('the vector for the web client carries the same verdicts', () {
      final v = (photoVector()['cases'] as Map).cast<String, Map<String, Object?>>();
      expect({for (final e in v.entries) e.key: e.value['mime']}, expected);
    });
  });

  group('envelope size', () {
    // a member with the longest photo, a long name, an emoji and "see who looked", signed
    Future<Envelope> seal(Profile p, {bool signed = true}) async {
      final signer = signed ? await SignKeyPair.fromSeed(List.filled(32, 7)) : null;
      return CircleCipher(newCircleKey(), epoch: 3, signer: signer).seal(
        circle: '01a1c220-0000-7000-8000-00000000000a',
        sender: '01a1c1ef-0000-7000-8000-000000000002',
        seq: 1765800000000,
        type: EnvelopeType.profile,
        payload: p.toJson(),
      );
    }

    test('the largest photo fits the server limit with room to spare', () async {
      final p = Profile(name: 'Wilhelmina ' * 20, color: '#2563eb', emoji: '👨‍👩‍👧', views: true, photo: base64.encode(fakeJpeg(photoMaxBytes)));
      final e = await seal(p);
      expect(e.body.length, lessThanOrEqualTo(serverMaxEnvelopeBody));
      expect(serverMaxEnvelopeBody - e.body.length, greaterThan(8 * 1024), reason: 'room for the name and the signature');
    });

    test('a sealed profile with photo opens with the photo intact, signature valid', () async {
      final key = newCircleKey();
      final signer = await SignKeyPair.fromSeed(List.filled(32, 9));
      final c = CircleCipher(key, signer: signer);
      final e = await c.seal(
        circle: '01a1c220-0000-7000-8000-00000000000a',
        sender: '01a1c1ef-0000-7000-8000-000000000002',
        seq: 5,
        type: EnvelopeType.profile,
        payload: Profile(name: 'Wilma', color: '#2563eb', photo: photo).toJson(),
      );
      final r = await CircleCipher(key).openChecked(Envelope.fromJson(e.toJson()), signer.pk);
      expect(r.proof, SenderProof.valid);
      expect(Profile.fromJson(r.payload).photo, photo);
    });

    test('a profile without a photo is as small as before (one padding block)', () async {
      final e = await seal(const Profile(name: 'Wilma', color: '#2563eb'));
      expect(e.body.length, 24 + paddingBlock + 16);
    });

    test('the photo the app makes (12 KiB) costs about 16.5 KiB per circle', () async {
      final e = await seal(Profile(name: 'Wilma', color: '#2563eb', photo: base64.encode(fakeJpeg(12 * 1024))));
      expect(e.body.length, inInclusiveRange(16 * 1024, 17 * 1024));
    });
  });
}
