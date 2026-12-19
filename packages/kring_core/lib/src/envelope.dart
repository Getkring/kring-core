// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';
import 'dart:typed_data';

import 'b64.dart';

/// Current protocol version.
const protocolVersion = 1;

/// Envelope types; readable by the server for routing, unlike the content.
abstract final class EnvelopeType {
  /// Location points plus the current device status.
  static const locBatch = 'loc_batch';

  /// Name, colour and emoji of a member.
  static const profile = 'profile';

  /// Status only (e.g. a heartbeat without new points).
  static const status = 'status';

  /// Emergency alert (SOS).
  static const sos = 'sos';

  /// Shared place, or its removal.
  static const place = 'place';

  /// Arrived at or left a place.
  static const event = 'event';

  /// Circle name, emoji, colour and photo (newest wins).
  static const circle = 'circle';

  /// Notification about a member (see payload_alerts.dart); a distinct type so the server can wake the circle.
  static const alert = 'alert';


  /// Notification preferences and consent; the latest per member survives the retention period.
  static const notify = 'notify';
  static const all = {locBatch, profile, status, sos, place, event, circle, alert, notify};
}

/// An encrypted envelope, as sent over the wire and stored on the server.
class Envelope {
  Envelope({
    required this.id,
    required this.circle,
    required this.sender,
    required this.epoch,
    required this.seq,
    required this.type,
    required this.body,
    this.cursor,
    this.receivedAt,
  });

  final String id;
  final String circle;
  final String sender;
  final int epoch;
  final int seq;
  final String type;

  /// nonce (24) || ciphertext || tag (16)
  final Uint8List body;

  /// Server-assigned increasing sequence number (only when fetching).
  final int? cursor;
  /// Server receive time. Not authenticated: never base a security decision on it.
  final DateTime? receivedAt;

  /// Associated data binding all metadata to the content.
  Uint8List get aad => Uint8List.fromList(utf8.encode(
      'kring$protocolVersion|$id|$circle|$sender|$epoch|$seq|$type'));

  Map<String, Object?> toJson() => {
        'v': protocolVersion,
        'id': id,
        'circle': circle,
        'sender': sender,
        'epoch': epoch,
        'seq': seq,
        'type': type,
        'body': b64urlEncode(body),
      };

  factory Envelope.fromJson(Map<String, Object?> j) => Envelope(
        id: j['id'] as String,
        circle: j['circle'] as String,
        sender: j['sender'] as String,
        // strictly integers: 1.0 could parse differently on other platforms
        epoch: j['epoch'] as int,
        seq: j['seq'] as int,
        type: j['type'] as String,
        body: b64urlDecode(j['body'] as String),
        cursor: j['cursor'] as int?,
        receivedAt: j['received_at'] == null
            ? null
            : DateTime.parse(j['received_at'] as String),
      );
}
