// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Profile photo cases for the shared vector (tool/vector.dart → web/test/core-vector.json, key `photos`): raw `photo` values
// as they may arrive in a profile, with Dart's verdict (the accepted image type, or null when dropped).
// web/test/photo-vector.test.js checks that web/js/proto.js decides the same; test/profile_photo_test.dart checks the
// verdicts themselves.
import 'dart:convert';
import 'dart:typed_data';

import 'package:kring_core/kring_core.dart';

/// [n] bytes that start like a JPEG.
Uint8List fakeJpeg(int n) => Uint8List(n)
  ..fillRange(0, n, 0x41)
  ..setAll(0, const [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01]);

/// [n] bytes that start like a PNG.
Uint8List fakePng(int n) => Uint8List(n)..setAll(0, const [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13]);

/// [n] bytes that start like a WebP.
Uint8List fakeWebp(int n) => Uint8List(n)..setAll(0, const [0x52, 0x49, 0x46, 0x46, 0x10, 0, 0, 0, 0x57, 0x45, 0x42, 0x50]);

/// Raw values by case name. Not only strings: a profile is JSON from another device.
Map<String, Object?> photoCases() {
  final jpeg = base64.encode(fakeJpeg(600));
  return {
    'jpeg': jpeg,
    'png': base64.encode(fakePng(600)),
    'webp': base64.encode(fakeWebp(600)),
    'jpegPadded1': base64.encode(fakeJpeg(599)),
    'jpegPadded2': base64.encode(fakeJpeg(598)),
    'smallest': base64.encode(fakeJpeg(photoMinBytes)),
    'tooSmall': base64.encode(fakeJpeg(photoMinBytes - 1)),
    'largest': base64.encode(fakeJpeg(photoMaxBytes)),
    'tooLarge': base64.encode(fakeJpeg(photoMaxBytes + 1)),
    'wayTooLarge': base64.encode(fakeJpeg(photoMaxBytes * 4)),
    'empty': '',
    'notAnImage': base64.encode(Uint8List(600)),
    'gif': base64.encode(Uint8List(600)..setAll(0, ascii.encode('GIF89a'))),
    'svg': base64.encode(utf8.encode('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">${' ' * 80}</svg>')),
    'html': base64.encode(utf8.encode('<html><script>alert(1)</script>${' ' * 80}</html>')),
    'base64url': base64Url.encode(Uint8List.fromList([...fakeJpeg(12), ...List.filled(588, 0xFB)])),
    'unpadded': base64.encode(fakeJpeg(599)).replaceAll('=', ''),
    'paddingInside': '${jpeg.substring(0, 8)}==${jpeg.substring(10)}',
    'withNewline': '${jpeg.substring(0, 76)}\n${jpeg.substring(76)}',
    'withSpace': '${jpeg.substring(0, jpeg.length - 4)}    ',
    'dataUrl': 'data:image/jpeg;base64,$jpeg',
    'cssBreakout': '${jpeg.substring(0, jpeg.length - 4)}");x',
    'number': 42,
    'list': [jpeg],
    'map': {'b64': jpeg},
    'bool': true,
    'null': null,
  };
}

/// The vector: `{name: {raw, mime}}`, with mime null when Dart drops the photo.
Map<String, Object?> photoVector() => {
      'maxBytes': photoMaxBytes,
      'cases': {
        for (final e in photoCases().entries)
          e.key: {'raw': e.value, 'mime': switch (photoBytes(e.value)) { null => null, final b => photoMime(b) }},
      },
    };
