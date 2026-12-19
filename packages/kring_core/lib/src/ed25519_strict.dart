// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

// Strict Ed25519 verification with one exact rule set, ported line by line to web/js/proto.js (verifySig), so
// a signature can never verify on one platform and fail on the other. Libraries differ here: ZIP-215 vs
// RFC 8032 decoding, cofactored vs cofactorless equations, small-order keys. The rule:
// - A (public key) and R are canonical encodings: y < p, and no "negative zero" (x = 0 with the sign bit set);
// - S < L;
// - A is not of small order ([8]A != identity);
// - cofactorless: encode([S]B - [k]A) must equal the 32 bytes of R exactly, k = SHA-512(R || A || M) mod L.
// Every honest signature passes; only crafted ones (torsion in R or A, non-canonical encodings) differ.

final _p = (BigInt.one << 255) - BigInt.from(19);
final _l = (BigInt.one << 252) + BigInt.parse('27742317777372353535851937790883648493');
final _d = (BigInt.from(-121665) * BigInt.from(121666).modInverse(_p)) % _p;
final _d2 = (_d * BigInt.two) % _p;
final _sqrtM1 = BigInt.two.modPow((_p - BigInt.one) >> 2, _p);
final _pm5d8 = (_p - BigInt.from(5)) >> 3;
final _pm2 = _p - BigInt.two;
final _sha512 = Sha512();

/// A point in extended coordinates (X:Y:Z:T), x = X/Z, y = Y/Z, xy = T/Z.
class _Pt {
  const _Pt(this.x, this.y, this.z, this.t);
  final BigInt x, y, z, t;

  static final zero = _Pt(BigInt.zero, BigInt.one, BigInt.one, BigInt.zero);

  _Pt add(_Pt q) {
    final a = ((y - x) * (q.y - q.x)) % _p;
    final b = ((y + x) * (q.y + q.x)) % _p;
    final c = (t * _d2 % _p) * q.t % _p;
    final d = (z * q.z * BigInt.two) % _p;
    final e = b - a, f = d - c, g = d + c, h = b + a;
    return _Pt(e * f % _p, g * h % _p, f * g % _p, e * h % _p);
  }

  _Pt dbl() {
    final a = x * x % _p;
    final b = y * y % _p;
    final c = (z * z * BigInt.two) % _p;
    final h = a + b;
    final s = (x + y) % _p;
    final e = (h - s * s) % _p;
    final g = a - b;
    final f = c + g;
    return _Pt(e * f % _p, g * h % _p, f * g % _p, e * h % _p);
  }

  _Pt neg() => _Pt((_p - x) % _p, y, z, (_p - t) % _p);

  bool get isZero => x % _p == BigInt.zero && (y - z) % _p == BigInt.zero;

  Uint8List encode() {
    final zi = z.modPow(_pm2, _p);
    final ax = x * zi % _p, ay = y * zi % _p;
    final out = Uint8List(32);
    var v = ay;
    for (var i = 0; i < 32; i++) {
      out[i] = (v & _byte).toInt();
      v >>= 8;
    }
    if (ax.isOdd) out[31] |= 0x80;
    return out;
  }
}

final _byte = BigInt.from(0xff);

BigInt _le(List<int> b) {
  var v = BigInt.zero;
  for (var i = b.length - 1; i >= 0; i--) {
    v = (v << 8) | BigInt.from(b[i]);
  }
  return v;
}

/// RFC 8032 5.1.3 decoding, strict: null for y >= p, a non-square, or x = 0 with the sign bit set.
_Pt? _decode(List<int> bytes) {
  final sign = bytes[31] >> 7;
  final y = _le([...bytes.sublist(0, 31), bytes[31] & 0x7f]);
  if (y >= _p) return null;
  final yy = y * y % _p;
  final u = (yy - BigInt.one) % _p;
  final v = (_d * yy + BigInt.one) % _p;
  final v3 = v * v % _p * v % _p;
  var x = u * v3 % _p * (u * (v3 * v3 % _p * v % _p) % _p).modPow(_pm5d8, _p) % _p;
  final vxx = v * x % _p * x % _p;
  if (vxx != u) {
    if (vxx != (_p - u) % _p) return null;
    x = x * _sqrtM1 % _p;
  }
  if (x == BigInt.zero && sign == 1) return null;
  if ((x.isOdd ? 1 : 0) != sign) x = _p - x;
  return _Pt(x, y, BigInt.one, x * y % _p);
}

/// j * 16^i * B for i < 64, j < 16: [S]B in 64 additions.
final List<List<_Pt>> _baseTable = () {
  final by = BigInt.parse('46316835694926478169428394003475163141307993866256225615783033603165251855960');
  var b = _decode(_encodeY(by))!;
  final out = <List<_Pt>>[];
  for (var i = 0; i < 64; i++) {
    final row = [_Pt.zero, b];
    for (var j = 2; j < 16; j++) {
      row.add(row[j - 1].add(b));
    }
    out.add(row);
    b = row[15].add(b);
  }
  return out;
}();

Uint8List _encodeY(BigInt y) {
  final out = Uint8List(32);
  var v = y;
  for (var i = 0; i < 32; i++) {
    out[i] = (v & _byte).toInt();
    v >>= 8;
  }
  return out;
}

int _nibble(BigInt k, int i) => ((k >> (4 * i)) & BigInt.from(15)).toInt();

_Pt _mulBase(BigInt k) {
  var r = _Pt.zero;
  for (var i = 0; i < 64; i++) {
    final n = _nibble(k, i);
    if (n != 0) r = r.add(_baseTable[i][n]);
  }
  return r;
}

/// Per public key: its small multiples, and whether it is acceptable (not small order). Bounded.
final _keyCache = <String, List<_Pt>?>{};

List<_Pt>? _keyTable(List<int> pk) {
  final id = String.fromCharCodes(pk);
  if (_keyCache.containsKey(id)) return _keyCache[id];
  List<_Pt>? table;
  final a = _decode(pk);
  if (a != null && !a.dbl().dbl().dbl().isZero) {
    table = [_Pt.zero, a];
    for (var j = 2; j < 16; j++) {
      table.add(table[j - 1].add(a));
    }
  }
  if (_keyCache.length >= 256) _keyCache.remove(_keyCache.keys.first);
  return _keyCache[id] = table;
}

_Pt _mulTable(List<_Pt> table, BigInt k) {
  var r = _Pt.zero;
  for (var i = 63; i >= 0; i--) {
    r = r.dbl().dbl().dbl().dbl();
    final n = _nibble(k, i);
    if (n != 0) r = r.add(table[n]);
  }
  return r;
}

/// Verifies [sig] (64 bytes) by [pk] (32 bytes) over [message] with the strict rule above.
Future<bool> ed25519VerifyStrict(List<int> pk, List<int> message, List<int> sig) async {
  if (pk.length != 32 || sig.length != 64) return false;
  final s = _le(sig.sublist(32));
  if (s >= _l) return false;
  final table = _keyTable(pk);
  if (table == null) return false;
  final rb = sig.sublist(0, 32);
  final h = await _sha512.hash([...rb, ...pk, ...message]);
  final k = _le(h.bytes) % _l;
  final r = _mulBase(s).add(_mulTable(table, k).neg()).encode();
  for (var i = 0; i < 32; i++) {
    if (r[i] != rb[i]) return false;
  }
  return true;
}
