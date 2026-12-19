// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
/// Decrypted payload schemas: the data classes and their JSON. Short keys keep envelopes small; the web client uses the
/// same keys. Only the data lives here; how the apps interpret it is not part of this package.
library;

import 'payload_drive.dart';
import 'photo.dart';

/// One measured location.
class LocPoint {
  const LocPoint({
    required this.t,
    required this.lat,
    required this.lng,
    required this.acc,
    this.speed,
    this.speedAcc,
    this.heading,
    this.alt,
    this.battery,
    this.charging,
    this.activity,
    this.moving,
    this.car,
  });

  /// Time of measurement.
  final DateTime t;
  final double lat;
  final double lng;

  /// Accuracy in metres.
  final double acc;

  /// m/s
  final double? speed;

  /// Uncertainty of [speed] in m/s (1 sigma), from the GPS chip, or (acc + acc) / time for a speed derived from
  /// two points. Null = unknown (older app). See moveSpeed().
  final double? speedAcc;
  final double? heading;
  final double? alt;

  /// 0-100
  final int? battery;
  final bool? charging;

  /// still | on_foot | walking | running | on_bicycle | in_vehicle | unknown
  final String? activity;
  final bool? moving;

  /// Measured while connected to the user's own car (Android Auto, CarPlay or the car system via Bluetooth; never
  /// headphones): the strongest evidence for a car trip, which is then never a train. Null = unknown (older app, iPhone,
  /// no permission).
  final bool? car;

  Map<String, Object?> toJson() => {
        't': t.millisecondsSinceEpoch,
        'la': _r(lat, 6),
        'lo': _r(lng, 6),
        'a': _r(acc, 1),
        if (speed != null && speed! >= 0) 's': _r(speed!, 1),
        if (speed != null && speed! >= 0 && speedAcc != null && speedAcc! >= 0) 'sa': _r(speedAcc!, 1),
        if (heading != null && heading! >= 0) 'h': _r(heading!, 0),
        if (alt != null) 'al': _r(alt!, 0),
        if (battery != null) 'b': battery,
        if (charging != null) 'c': charging,
        if (activity != null) 'm': activity,
        if (moving != null) 'mv': moving,
        if (car == true) 'cr': true,
      };

  factory LocPoint.fromJson(Map<String, Object?> j) => LocPoint(
        t: DateTime.fromMillisecondsSinceEpoch((j['t'] as num).toInt()),
        lat: (j['la'] as num).toDouble(),
        lng: (j['lo'] as num).toDouble(),
        acc: (j['a'] as num).toDouble(),
        speed: (j['s'] as num?)?.toDouble(),
        speedAcc: (j['sa'] as num?)?.toDouble(),
        heading: (j['h'] as num?)?.toDouble(),
        alt: (j['al'] as num?)?.toDouble(),
        battery: (j['b'] as num?)?.toInt(),
        charging: j['c'] as bool?,
        activity: j['m'] as String?,
        moving: j['mv'] as bool?,
        car: j['cr'] as bool?,
      );

  /// Coarse ±2 km version for "approximate" sharing, without speed, heading or activity. Snapped to a fixed grid,
  /// so repeated rounding reveals nothing.
  LocPoint coarse() => LocPoint(
        t: DateTime.fromMillisecondsSinceEpoch(t.millisecondsSinceEpoch ~/ 300000 * 300000),
        lat: (lat / 0.02).round() * 0.02,
        lng: (lng / 0.03).round() * 0.03,
        acc: 2000,
        battery: battery,
        charging: charging,
      );

  static double _r(double v, int d) {
    final f = [1, 10, 100, 1000, 10000, 100000, 1000000][d];
    return (v * f).roundToDouble() / f;
  }
}

/// Device status explaining why updates are (not) arriving.
class DeviceStatus {
  const DeviceStatus({
    required this.t,
    this.permission,
    this.precise,
    this.locationServices,
    this.powerSave,
    this.ignoringBatteryOptimizations,
    this.battery,
    this.charging,
    this.mode,
    this.paused = false,
    this.visibility = 'visible',
    this.pending,
    this.platform,
    this.appVersion,
    this.rosterHead,
  });

  final DateTime t;

  /// always | when_in_use | denied | unknown
  final String? permission;
  final bool? precise;
  final bool? locationServices;
  final bool? powerSave;
  final bool? ignoringBatteryOptimizations;
  final int? battery;
  final bool? charging;

  /// stationary | walking | cycling | driving | low_power | live
  final String? mode;

  /// The user deliberately paused sharing.
  final bool paused;

  /// Visibility for this circle: visible | approx | hidden (ghost mode).
  final String visibility;

  /// Number of points not yet uploaded.
  final int? pending;
  final String? platform;
  final String? appVersion;

  /// The roster head as the sender sees it (`<entry>.<short hash>`), encrypted so the server cannot forge it.
  /// A mismatch means the server is showing members different rosters.
  final String? rosterHead;

  Map<String, Object?> toJson() => {
        't': t.millisecondsSinceEpoch,
        if (permission != null) 'perm': permission,
        if (precise != null) 'precise': precise,
        if (locationServices != null) 'gps': locationServices,
        if (powerSave != null) 'ps': powerSave,
        if (ignoringBatteryOptimizations != null)
          'ibo': ignoringBatteryOptimizations,
        if (battery != null) 'b': battery,
        if (charging != null) 'c': charging,
        if (mode != null) 'mode': mode,
        if (paused) 'paused': true,
        if (visibility != 'visible') 'vis': visibility,
        if (pending != null) 'pend': pending,
        if (platform != null) 'os': platform,
        if (appVersion != null) 'ver': appVersion,
        if (rosterHead != null) 'rh': rosterHead,
      };

  factory DeviceStatus.fromJson(Map<String, Object?> j) => DeviceStatus(
        t: DateTime.fromMillisecondsSinceEpoch((j['t'] as num).toInt()),
        permission: j['perm'] as String?,
        precise: j['precise'] as bool?,
        locationServices: j['gps'] as bool?,
        powerSave: j['ps'] as bool?,
        ignoringBatteryOptimizations: j['ibo'] as bool?,
        battery: (j['b'] as num?)?.toInt(),
        charging: j['c'] as bool?,
        mode: j['mode'] as String?,
        paused: j['paused'] == true,
        visibility: (j['vis'] as String?) ?? 'visible',
        pending: (j['pend'] as num?)?.toInt(),
        platform: j['os'] as String?,
        appVersion: j['ver'] as String?,
        rosterHead: j['rh'] as String?,
      );

  DeviceStatus withVisibility(String v) => copy(visibility: v);

  DeviceStatus withRoster(String? head) => copy(rosterHead: head);

  DeviceStatus copy({String? visibility, String? rosterHead}) => DeviceStatus(
        t: t,
        permission: permission,
        precise: precise,
        locationServices: locationServices,
        powerSave: powerSave,
        ignoringBatteryOptimizations: ignoringBatteryOptimizations,
        battery: battery,
        charging: charging,
        mode: mode,
        paused: paused,
        visibility: visibility ?? this.visibility,
        pending: pending,
        platform: platform,
        appVersion: appVersion,
        rosterHead: rosterHead ?? this.rosterHead,
      );
}

/// Steps per minute from the step counter. Outside [from]-[to] the count is unknown, not zero.
class StepLog {
  StepLog({required this.from, required this.to, required this.minutes});
  final DateTime from, to;

  /// Minute since epoch → steps; minutes without steps are absent.
  final Map<int, int> minutes;

  static int minuteOf(DateTime t) => t.millisecondsSinceEpoch ~/ 60000;

  Map<String, Object?> toJson() => {
        'f': from.millisecondsSinceEpoch,
        't': to.millisecondsSinceEpoch,
        'm': [for (final e in minutes.entries) [e.key, e.value]],
      };

  factory StepLog.fromJson(Map<String, Object?> j) => StepLog(
        from: DateTime.fromMillisecondsSinceEpoch((j['f'] as num).toInt()),
        to: DateTime.fromMillisecondsSinceEpoch((j['t'] as num).toInt()),
        minutes: {
          for (final e in (j['m'] as List? ?? const []))
            ((e as List)[0] as num).toInt(): (e[1] as num).toInt(),
        },
      );
}

class LocBatch {
  const LocBatch({required this.points, this.status, this.steps, this.drive});
  final List<LocPoint> points;
  final DeviceStatus? status;
  final StepLog? steps;

  /// Driving behaviour markers and choices ("I was not driving"); see payload_drive.dart. Older apps ignore this.
  final List<DriveEvent>? drive;

  Map<String, Object?> toJson() => {
        'pts': [for (final p in points) p.toJson()],
        if (status != null) 'st': status!.toJson(),
        if (steps != null) 'steps': steps!.toJson(),
        if (drive != null && drive!.isNotEmpty) 'drv': [for (final e in drive!) e.toJson()],
      };

  factory LocBatch.fromJson(Map<String, Object?> j) => LocBatch(
        points: [
          for (final p in (j['pts'] as List? ?? const []))
            LocPoint.fromJson((p as Map).cast<String, Object?>()),
        ],
        status: j['st'] == null
            ? null
            : DeviceStatus.fromJson((j['st'] as Map).cast<String, Object?>()),
        steps: j['steps'] == null ? null : StepLog.fromJson((j['steps'] as Map).cast<String, Object?>()),
        drive: j['drv'] is List ? driveEventsFromJson(j['drv'] as List) : null,
      );
}

class Profile {
  const Profile({required this.name, required this.color, this.emoji, this.views = false, this.photo});
  final String name;

  /// Hex, e.g. `#2563eb`
  final String color;
  final String? emoji;

  /// Wants to see who looks at them (optional for adults in a family; always on among friends).
  final bool views;

  /// Profile photo: base64 JPEG, PNG or WebP of at most [maxPhotoBytes], square (shown as a circle). Travels only
  /// inside the encrypted profile, so the server never sees it. Absent = the initial on [color]; a profile without it
  /// is byte for byte what older apps send, and older apps ignore the field.
  final String? photo;

  /// Same limit as a circle photo (`CircleProfile.maxPhotoBytes`).
  static const maxPhotoBytes = photoMaxBytes;

  Map<String, Object?> toJson() =>
      {'name': name, 'color': color, if (emoji != null) 'emoji': emoji, if (views) 'vw': true, if (photo != null) 'photo': photo};

  /// A photo that is too large, not base64 or not an image is dropped (see [cleanPhoto]); the rest of the profile stays.
  factory Profile.fromJson(Map<String, Object?> j) => Profile(
        name: (j['name'] as String?) ?? '?',
        color: (j['color'] as String?) ?? '#64748b',
        emoji: j['emoji'] as String?,
        views: j['vw'] == true,
        photo: cleanPhoto(j['photo']),
      );

  /// [clearPhoto] removes the photo ([photo] null means "keep").
  Profile copyWith({String? name, String? color, String? emoji, bool? views, String? photo, bool clearPhoto = false}) => Profile(
        name: name ?? this.name,
        color: color ?? this.color,
        emoji: emoji ?? this.emoji,
        views: views ?? this.views,
        photo: clearPhoto ? null : photo ?? this.photo,
      );
}

/// A circle's shared place, encrypted: the server does not know where "Home" is. The newest version (t) per id wins;
/// [deleted] removes it.
class SharedPlace {
  const SharedPlace({
    required this.id,
    required this.name,
    required this.emoji,
    required this.lat,
    required this.lng,
    required this.radius,
    required this.t,
    this.deleted = false,
    this.due,
    this.when,
  });

  final String id;
  final String name;
  final String emoji;
  final double lat;
  final double lng;

  /// meters
  final double radius;
  final DateTime t;
  final bool deleted;

  /// Who is expected here on which days ("at school at 8:45").
  final Expectation? due;

  /// Smart place alert (Pro Plus): only on these days and times, optionally only the first alert per day. Null = always
  /// alert.
  final PlaceRule? when;

  Map<String, Object?> toJson() => {
        'id': id,
        'name': name,
        'emoji': emoji,
        'la': lat,
        'lo': lng,
        'r': radius,
        't': t.millisecondsSinceEpoch,
        if (deleted) 'del': true,
        if (due != null) 'due': due!.toJson(),
        if (when != null) 'when': when!.toJson(),
      };

  factory SharedPlace.fromJson(Map<String, Object?> j) => SharedPlace(
        id: j['id'] as String,
        name: (j['name'] as String?) ?? '',
        emoji: (j['emoji'] as String?) ?? '📍',
        lat: (j['la'] as num).toDouble(),
        lng: (j['lo'] as num).toDouble(),
        radius: (j['r'] as num? ?? 120).toDouble(),
        t: DateTime.fromMillisecondsSinceEpoch((j['t'] as num).toInt()),
        deleted: j['del'] == true,
        due: j['due'] is Map ? Expectation.fromJson((j['due'] as Map).cast<String, Object?>()) : null,
        when: j['when'] is Map ? PlaceRule.fromJson((j['when'] as Map).cast<String, Object?>()) : null,
      );
}

/// [who] is expected at a place on [days] at [at] (e.g. school, Mon-Fri 8:45); a parent is alerted if the child
/// is still not there a few minutes later.
class Expectation {
  const Expectation({required this.who, required this.at, this.days = const [1, 2, 3, 4, 5], this.leave = false});

  /// false: alert if not yet arrived at [at]; true: alert if not yet left ("grandpa still not left at 10:00").
  final bool leave;

  /// Devices (children) concerned.
  final List<String> who;

  /// Minutes after midnight.
  final int at;

  /// DateTime.weekday: 1 = Monday ... 7 = Sunday.
  final List<int> days;

  Map<String, Object?> toJson() => {'who': who, 'at': at, 'd': days, if (leave) 'k': 'leave'};

  factory Expectation.fromJson(Map<String, Object?> j) => Expectation(
        who: [for (final w in (j['who'] as List? ?? const [])) w as String],
        at: (j['at'] as num? ?? 525).toInt(),
        days: [for (final d in (j['d'] as List? ?? const [1, 2, 3, 4, 5])) (d as num).toInt()],
        leave: j['k'] == 'leave',
      );
}

/// Smart place alerts: arrivals/departures only on [days] between [from] and [to] (minutes after midnight; may span
/// midnight), and with [first] only the first per person, place and kind per day. Older apps alert on everything.
class PlaceRule {
  const PlaceRule({this.days = const [1, 2, 3, 4, 5, 6, 7], this.from, this.to, this.first = false});

  final List<int> days;
  final int? from;
  final int? to;
  final bool first;

  Map<String, Object?> toJson() => {'d': days, if (from != null) 'f': from, if (to != null) 'u': to, if (first) '1': true};

  factory PlaceRule.fromJson(Map<String, Object?> j) => PlaceRule(
        days: [for (final d in (j['d'] as List? ?? const [1, 2, 3, 4, 5, 6, 7])) (d as num).toInt()],
        from: (j['f'] as num?)?.toInt(),
        to: (j['u'] as num?)?.toInt(),
        first: j['1'] == true,
      );
}

/// Arrived at or left a place.
class PlaceEvent {
  const PlaceEvent({required this.t, required this.place, required this.arrive, this.verified = false});
  final DateTime t;
  final String place;
  final bool arrive;

  /// Confirmed by the sender's own fixes (PlaceCheck); older apps do not.
  final bool verified;

  Map<String, Object?> toJson() => {'t': t.millisecondsSinceEpoch, 'place': place, 'a': arrive ? 'arrive' : 'leave', if (verified) 'v': 2};

  factory PlaceEvent.fromJson(Map<String, Object?> j) => PlaceEvent(
        t: DateTime.fromMillisecondsSinceEpoch((j['t'] as num).toInt()),
        place: j['place'] as String,
        arrive: j['a'] == 'arrive',
        verified: j['v'] == 2,
      );
}
