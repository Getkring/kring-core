// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'payloads.dart' show LocBatch;

/// Driving-behaviour event kinds on a car trip.
///
/// The driver's phone detects candidates on the device and sends only the marker, encrypted inside the regular batch
/// ([LocBatch.drive]); raw sensor data never leaves the phone. How markers are evaluated is not part of this package;
/// this file holds only the data and its JSON.
enum DriveKind {
  brake('b'),
  accel('a'),
  corner('c'),
  speeding('s'),

  /// Not an event but the user's choice about a trip: [DriveEvent.level] 1 = "I was driving", 0 = "I was not driving"
  /// (passenger). Applies to the trip containing [DriveEvent.t].
  claim('d'),

  /// Driving behaviour was off (setting) from [DriveEvent.t] to [DriveEvent.t] + [DriveEvent.ms]: trips touching that
  /// period get nothing, not even speeding (which others would otherwise compute from the points).
  off('o');

  const DriveKind(this.code);
  final String code;
  static DriveKind? of(String? c) => DriveKind.values.where((k) => k.code == c).firstOrNull;
}

class DriveEvent {
  const DriveEvent({
    required this.t,
    required this.kind,
    this.level = 1,
    this.g = 0,
    this.fromKmh = 0,
    this.toKmh = 0,
    this.ms = 0,
    this.lat = 0,
    this.lng = 0,
    this.src = 0,
    this.own = false,
    this.limit,
  });

  /// Midpoint of the event.
  final DateTime t;
  final DriveKind kind;

  /// 1 = firm, 2 = harsh. For [DriveKind.claim]: 1 = I was driving, 0 = I was not.
  final int level;

  /// Peak force in g (braking, accelerating, cornering); 0 for speeding.
  final double g;

  /// Speed at start and end (braking, accelerating), or in the corner / the highest speeding speed (both equal).
  final double fromKmh, toKmh;

  /// Duration in ms.
  final int ms;
  final double lat, lng;

  /// Evidence bits: [srcGps], [srcAccel], [srcGyro].
  final int src;

  /// Connected to the user's own car (Android Auto, CarPlay, car Bluetooth): probably the driver.
  final bool own;

  /// For speeding: the local speed limit (km/h).
  final int? limit;

  static const srcGps = 1, srcAccel = 2, srcGyro = 4;

  Map<String, Object?> toJson() => {
        't': t.millisecondsSinceEpoch,
        'k': kind.code,
        'l': level,
        if (g > 0) 'g': (g * 100).round() / 100,
        if (fromKmh > 0) 'v0': fromKmh.round(),
        if (toKmh > 0) 'v1': toKmh.round(),
        if (ms > 0) 'ms': ms,
        if (lat != 0 || lng != 0) 'la': (lat * 1e5).round() / 1e5,
        if (lat != 0 || lng != 0) 'lo': (lng * 1e5).round() / 1e5,
        if (src != 0) 'src': src,
        if (own) 'own': true,
        if (limit != null) 'lim': limit,
      };

  /// Null for an unknown kind (from a newer app): skip it, don't break.
  static DriveEvent? fromJson(Map<String, Object?> j) {
    final kind = DriveKind.of(j['k'] as String?);
    final t = j['t'];
    if (kind == null || t is! num) return null;
    return DriveEvent(
      t: DateTime.fromMillisecondsSinceEpoch(t.toInt()),
      kind: kind,
      level: (j['l'] as num?)?.toInt() ?? 1,
      g: (j['g'] as num?)?.toDouble() ?? 0,
      fromKmh: (j['v0'] as num?)?.toDouble() ?? 0,
      toKmh: (j['v1'] as num?)?.toDouble() ?? 0,
      ms: (j['ms'] as num?)?.toInt() ?? 0,
      lat: (j['la'] as num?)?.toDouble() ?? 0,
      lng: (j['lo'] as num?)?.toDouble() ?? 0,
      src: (j['src'] as num?)?.toInt() ?? 0,
      own: j['own'] == true,
      limit: (j['lim'] as num?)?.toInt(),
    );
  }

  /// Dedup key: the same event (repeated across batches) has the same kind and moment.
  String get key => '${kind.code}${t.millisecondsSinceEpoch}';

  @override
  bool operator ==(Object other) => other is DriveEvent && other.key == key && other.level == level;

  @override
  int get hashCode => Object.hash(key, level);
}

/// Parses a batch list, dropping duplicates and unknown kinds. For choices ([DriveKind.claim]) the latest made wins (the
/// list is in order of creation).
List<DriveEvent> driveEventsFromJson(List? raw) {
  final out = <String, DriveEvent>{};
  for (final r in raw ?? const []) {
    if (r is! Map) continue;
    final e = DriveEvent.fromJson(r.cast<String, Object?>());
    if (e != null) out[e.key] = e;
  }
  return out.values.toList()..sort((a, b) => a.t.compareTo(b.t));
}
