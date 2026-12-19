// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:io' show ZLibDecoder;
import 'dart:typed_data';

/// Default cap for unpacking anything that came over the network: a few hundred KB of gzip can unpack to gigabytes.
const inflateLimit = 64 << 20;

/// Unpacks gzip data (zlib data with [gzip] false), stopping with a [FormatException] as soon as the
/// output passes [max] bytes. The input is fed in small pieces and the output counted while it
/// is produced, so memory stays near [max] whatever the input expands to. Corrupt data also throws a FormatException.
Uint8List inflateBounded(List<int> data, {int max = inflateLimit, bool gzip = true}) {
  final out = _Capped(max);
  final sink = ZLibDecoder(gzip: gzip).startChunkedConversion(out);
  try {
    for (var i = 0; i < data.length; i += 4096) {
      sink.add(data.sublist(i, i + 4096 < data.length ? i + 4096 : data.length));
    }
    sink.close();
  } on FormatException {
    rethrow;
  } catch (e) {
    throw FormatException('cannot unpack: $e');
  }
  return out.bytes.takeBytes();
}

class _Capped implements Sink<List<int>> {
  _Capped(this.max);
  final int max;
  final bytes = BytesBuilder(copy: false);

  @override
  void add(List<int> chunk) {
    if (bytes.length + chunk.length > max) throw FormatException('unpacked data larger than $max bytes');
    bytes.add(chunk);
  }

  @override
  void close() {}
}
