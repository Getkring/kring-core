// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:typed_data';

/// Padding block size: the ciphertext length reveals only the 256-byte bucket, not the exact size.
const paddingBlock = 256;

/// ISO/IEC 7816-4 padding (0x80 then zeros), as sodium_pad.
Uint8List pad(List<int> data, [int block = paddingBlock]) {
  final total = ((data.length + 1 + block - 1) ~/ block) * block;
  final out = Uint8List(total);
  out.setRange(0, data.length, data);
  out[data.length] = 0x80;
  return out;
}

Uint8List unpad(Uint8List data) {
  var i = data.length - 1;
  while (i >= 0 && data[i] == 0) {
    i--;
  }
  if (i < 0 || data[i] != 0x80) {
    throw const FormatException('Invalid padding');
  }
  return Uint8List.sublistView(data, 0, i);
}
