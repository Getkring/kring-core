// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
/// Rules for a photo inside an encrypted profile. A photo comes from another member's phone and is never trusted: only
/// a small, well-formed image is shown, anything else is dropped (the initial on the member's colour stays). The web
/// dashboard applies the same rules (`cleanPhoto` in web/js/proto.js).
library;

import 'dart:convert';
import 'dart:typed_data';

/// Largest photo (decoded bytes) accepted in a profile. With base64 and padding the envelope stays well below the
/// server's 64 KiB limit per envelope.
const photoMaxBytes = 40 * 1024;

/// Anything smaller cannot be an image.
const photoMinBytes = 32;

/// The image type by its first bytes: `image/jpeg`, `image/png` or `image/webp`; null for anything else.
String? photoMime(List<int> b) {
  if (b.length < 12) return null;
  if (b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF) return 'image/jpeg';
  if (b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4E && b[3] == 0x47 && b[4] == 0x0D && b[5] == 0x0A && b[6] == 0x1A && b[7] == 0x0A) return 'image/png';
  // "RIFF" <size> "WEBP"
  if (b[0] == 0x52 && b[1] == 0x49 && b[2] == 0x46 && b[3] == 0x46 && b[8] == 0x57 && b[9] == 0x45 && b[10] == 0x42 && b[11] == 0x50) return 'image/webp';
  return null;
}

/// Decoded bytes of an acceptable photo, or null. Accepts only a string of standard base64 (padded, no other
/// characters: it may end up in a URL on the web) that decodes to [photoMinBytes]..[maxBytes] of JPEG, PNG or WebP.
Uint8List? photoBytes(Object? raw, {int maxBytes = photoMaxBytes}) {
  if (raw is! String) return null;
  final n = raw.length;
  if (n == 0 || n % 4 != 0 || n > (maxBytes + 2) ~/ 3 * 4) return null;
  var pad = 0;
  for (var i = 0; i < n; i++) {
    final c = raw.codeUnitAt(i);
    final letter = (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || (c >= 0x30 && c <= 0x39) || c == 0x2B || c == 0x2F;
    if (c == 0x3D) {
      // "=" only as the last one or two characters
      if (i < n - 2) return null;
      pad++;
    } else if (!letter || pad > 0) {
      return null;
    }
  }
  final Uint8List bytes;
  try {
    bytes = base64.decode(raw);
  } on FormatException {
    return null;
  }
  if (bytes.length < photoMinBytes || bytes.length > maxBytes || photoMime(bytes) == null) return null;
  return bytes;
}

/// [raw] itself when it is an acceptable photo (see [photoBytes]), otherwise null.
String? cleanPhoto(Object? raw, {int maxBytes = photoMaxBytes}) => photoBytes(raw, maxBytes: maxBytes) == null ? null : raw as String;
