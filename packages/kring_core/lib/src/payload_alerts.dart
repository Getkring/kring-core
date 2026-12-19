// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
/// Notification payloads: the encrypted messages members exchange about alerts, preferences and consent.
///
/// The server does not know where someone is, how fast they drive or how full their battery is, so the phones decide:
///  1. the subject's phone detects an event and sends an encrypted [AlertEvent] (envelope type `alert`);
///  2. the server wakes the other devices, without content;
///  3. the recipient's phone decrypts it and decides whether to show it, based on its own wishes ([NotifyPrefs]) and the
///     subject's permission ([NotifyConsent]).
///
/// This file holds only the data and its JSON; the decision rules of the apps are not part of this package.
library;

/// Notification kinds.
enum AlertKind {
  arrive,
  depart,
  battery,
  speed,
  sos,
  crash,

  /// App removed, phone off, battery dead, location off, paused or silent (no contact); one switch for the recipient.
  status,

  /// Friends: someone is nearby.
  nearby;

  static AlertKind? parse(String? s) {
    for (final k in values) {
      if (k.name == s) return k;
    }
    return null;
  }
}

/// Sub-kind of [AlertKind.status].
enum StatusAlert {
  appGone,
  phoneOff,
  batteryDead,
  locationOff,
  paused,
  silent;

  static StatusAlert? parse(String? s) {
    for (final k in values) {
      if (k.name == s) return k;
    }
    return null;
  }
}

/// The event, sent encrypted in an `alert` envelope.
class AlertEvent {
  const AlertEvent({required this.kind, required this.t, this.place, this.step, this.status, this.battery, this.verified = false});

  final AlertKind kind;
  final DateTime t;

  /// [AlertKind.arrive]/[AlertKind.depart]: id of the shared place.
  final String? place;

  /// [AlertKind.battery]: the step (20/15/10/5); [AlertKind.speed]: the speed step (km/h).
  final int? step;

  /// [AlertKind.status]: which status.
  final StatusAlert? status;

  /// Battery level at that moment (for "phone off (battery 34%)").
  final int? battery;

  /// Confirmed by the sender's own measurements before sending; false from older apps.
  final bool verified;

  static bool isAlert(Map<String, Object?> j) => j['k'] == 'alert';

  Map<String, Object?> toJson() => {
        'k': 'alert',
        'kind': kind.name,
        't': t.millisecondsSinceEpoch,
        if (place != null) 'place': place,
        if (step != null) 'step': step,
        if (status != null) 'st': status!.name,
        if (battery != null) 'b': battery,
        if (verified) 'v': 2,
      };

  static AlertEvent? tryParse(Map<String, Object?> j) {
    final kind = AlertKind.parse(j['kind'] as String?);
    final t = j['t'];
    if (!isAlert(j) || kind == null || t is! num) return null;
    return AlertEvent(
      kind: kind,
      t: DateTime.fromMillisecondsSinceEpoch(t.toInt()),
      place: j['place'] as String?,
      step: (j['step'] as num?)?.toInt(),
      status: StatusAlert.parse(j['st'] as String?),
      battery: (j['b'] as num?)?.toInt(),
      verified: j['v'] == 2,
    );
  }
}

/// What a recipient wants to hear about one person. Kept on the recipient's phone and published (encrypted) in the
/// circle, so the subject can see what is enabled about them ("About me").
class NotifyPrefs {
  const NotifyPrefs({
    this.arrive = false,
    this.depart = false,
    this.places,
    this.batteryBelow,
    this.speedAbove,
    this.status = false,
    this.silentHours = 6,
    this.nearby = false,
  });

  final bool arrive, depart;

  /// Only these places; null = all shared places.
  final Set<String>? places;

  /// Notify when the battery drops below this step (null = off).
  final int? batteryBelow;

  /// Speed in km/h to notify above (null = off).
  final int? speedAbove;
  final bool status;

  /// Hours of silence before "no contact" (with [status]).
  final int silentHours;

  /// Friends: the single per-friend switch ("notifications from this friend").
  final bool nearby;

  static const none = NotifyPrefs();

  /// Enabled kinds (for "About me" and consent).
  Set<AlertKind> get kinds => {
        if (arrive) AlertKind.arrive,
        if (depart) AlertKind.depart,
        if (batteryBelow != null) AlertKind.battery,
        if (speedAbove != null) AlertKind.speed,
        if (status) AlertKind.status,
        if (nearby) AlertKind.nearby,
      };

  bool get anyOn => kinds.isNotEmpty;

  NotifyPrefs copyWith({
    bool? arrive,
    bool? depart,
    Set<String>? places,
    bool clearPlaces = false,
    int? batteryBelow,
    bool clearBattery = false,
    int? speedAbove,
    bool clearSpeed = false,
    bool? status,
    int? silentHours,
    bool? nearby,
  }) =>
      NotifyPrefs(
        arrive: arrive ?? this.arrive,
        depart: depart ?? this.depart,
        places: clearPlaces ? null : places ?? this.places,
        batteryBelow: clearBattery ? null : batteryBelow ?? this.batteryBelow,
        speedAbove: clearSpeed ? null : speedAbove ?? this.speedAbove,
        status: status ?? this.status,
        silentHours: silentHours ?? this.silentHours,
        nearby: nearby ?? this.nearby,
      );

  Map<String, Object?> toJson() => {
        if (arrive) 'a': 1,
        if (depart) 'd': 1,
        if (places != null) 'p': places!.toList()..sort(),
        if (batteryBelow != null) 'b': batteryBelow,
        if (speedAbove != null) 's': speedAbove,
        if (status) 'st': 1,
        if (silentHours != 6) 'sh': silentHours,
        if (nearby) 'n': 1,
      };

  factory NotifyPrefs.fromJson(Map<String, Object?> j) => NotifyPrefs(
        arrive: j['a'] == 1,
        depart: j['d'] == 1,
        places: (j['p'] as List?)?.cast<String>().toSet(),
        batteryBelow: (j['b'] as num?)?.toInt(),
        speedAbove: (j['s'] as num?)?.toInt(),
        status: j['st'] == 1,
        silentHours: (j['sh'] as num?)?.toInt() ?? 6,
        nearby: j['n'] == 1,
      );

  @override
  bool operator ==(Object other) => other is NotifyPrefs && _eq(toJson(), other.toJson());
  @override
  int get hashCode => toJson().toString().hashCode;
}

bool _eq(Map<String, Object?> a, Map<String, Object?> b) => a.toString() == b.toString();

/// What the subject allows per recipient. Signed and encrypted in the circle; the recipient's app abides by it.
class NotifyConsent {
  const NotifyConsent({this.blocked = const {}, this.allowed = const {}});

  /// Recipient → kinds the subject does NOT allow.
  final Map<String, Set<AlertKind>> blocked;

  /// Recipient → kinds that need explicit consent ([needsExplicit]: speed between adults) and were granted.
  final Map<String, Set<AlertKind>> allowed;

  static const none = NotifyConsent();

  /// Speed between adults requires an explicit "yes".
  static const needsExplicit = {AlertKind.speed};

  bool allows(String receiver, AlertKind k) {
    if (blocked[receiver]?.contains(k) ?? false) return false;
    if (needsExplicit.contains(k)) return allowed[receiver]?.contains(k) ?? false;
    return true;
  }

  NotifyConsent set(String receiver, AlertKind k, bool on) {
    final b = {for (final e in blocked.entries) e.key: {...e.value}};
    final a = {for (final e in allowed.entries) e.key: {...e.value}};
    if (on) {
      b[receiver]?.remove(k);
      if (needsExplicit.contains(k)) (a[receiver] ??= {}).add(k);
    } else {
      (b[receiver] ??= {}).add(k);
      a[receiver]?.remove(k);
    }
    b.removeWhere((_, v) => v.isEmpty);
    a.removeWhere((_, v) => v.isEmpty);
    return NotifyConsent(blocked: b, allowed: a);
  }

  Map<String, Object?> toJson() => {
        'bl': {for (final e in blocked.entries) e.key: (e.value.map((k) => k.name).toList()..sort())},
        'al': {for (final e in allowed.entries) e.key: (e.value.map((k) => k.name).toList()..sort())},
      };

  factory NotifyConsent.fromJson(Map<String, Object?> j) {
    Map<String, Set<AlertKind>> read(Object? m) => {
          for (final e in ((m as Map?) ?? const {}).entries)
            e.key as String: (e.value as List).map((s) => AlertKind.parse(s as String)).whereType<AlertKind>().toSet(),
        };
    return NotifyConsent(blocked: read(j['bl']), allowed: read(j['al']));
  }
}

/// A recipient's [NotifyPrefs] for all members in one message, published in the circle so subjects can review them
/// ("About me") and get a heads-up when someone enables something new about them.
class NotifySubscriptions {
  const NotifySubscriptions({required this.t, required this.about});
  final DateTime t;
  final Map<String, NotifyPrefs> about;

  static bool isSubs(Map<String, Object?> j) => j['k'] == 'nsub';

  Map<String, Object?> toJson() => {
        'k': 'nsub',
        't': t.millisecondsSinceEpoch,
        'about': {for (final e in about.entries) e.key: e.value.toJson()},
      };

  factory NotifySubscriptions.fromJson(Map<String, Object?> j) => NotifySubscriptions(
        t: DateTime.fromMillisecondsSinceEpoch((j['t'] as num).toInt()),
        about: {
          for (final e in ((j['about'] as Map?) ?? const {}).entries)
            e.key as String: NotifyPrefs.fromJson((e.value as Map).cast<String, Object?>()),
        },
      );
}

/// What the subject allows ([NotifyConsent]), as a circle message.
class NotifyConsentEvent {
  const NotifyConsentEvent({required this.t, required this.consent});
  final DateTime t;
  final NotifyConsent consent;

  static bool isConsent(Map<String, Object?> j) => j['k'] == 'ncon';

  Map<String, Object?> toJson() => {'k': 'ncon', 't': t.millisecondsSinceEpoch, ...consent.toJson()};

  factory NotifyConsentEvent.fromJson(Map<String, Object?> j) =>
      NotifyConsentEvent(t: DateTime.fromMillisecondsSinceEpoch((j['t'] as num).toInt()), consent: NotifyConsent.fromJson(j));
}
