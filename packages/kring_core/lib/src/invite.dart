// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:typed_data';

import 'b64.dart';

/// An invite: circle id + one-time code (for the server) + the invite signing seed ([inviteSeed]) and the invite entry
/// hash ([entryHash]), so the new member can verify the real roster and add itself to it.
///
/// Link (current): `https://<host>/j/#j2=<circleId>.<code>.<inviteSeed>.<entryHash>`.
///
/// It carries no circle key ([keyless]). The joiner adds itself with a signed `add`; a member's phone then seals the
/// current circle key to it (`handoverDue`, invite_rules.dart), and if no member answers within `handoverWait` the
/// joiner makes the circle's next key itself, sealed to every member of the roster. So:
/// - whoever sees the link (chat backup, screenshot) and has the server's ciphertext reads nothing with it;
/// - using the link is always visible: it takes a signed entry in the roster that every member's app shows, and only a
///   device that entry admitted is handed a key;
/// - who is handed a key is read from the signed roster, never from the server's member list.
/// The link is still a bearer token while it has a free place: whoever holds it can join instead of the invitee.
///
/// Link (before): `…/j/#j=<circleId>.<code>.<key>[.<inviteSeed>.<entryHash>]`, with the circle key in the fragment.
/// Apps still accept it, because an inviter with an older app makes nothing else; what bounds that exposure is in
/// invite_rules.dart (`inviteRotationDue`): the key is replaced once the invite is used up, expired (at most 72 hours)
/// or revoked. No current app makes such a link.
class Invite {
  Invite({required this.circleId, required this.code, this.key, this.inviteSeed, this.entryHash})
      : assert(key != null || (inviteSeed != null && entryHash != null), 'a keyless invite needs the roster data');

  final String circleId;
  final String code;

  /// The circle key, only in a link of the earlier format; null for a current (keyless) link.
  final Uint8List? key;
  final Uint8List? inviteSeed;
  final String? entryHash;

  /// Whether the link carries roster data (every link but the oldest).
  bool get signed => inviteSeed != null && entryHash != null;

  /// Whether the link carries no circle key (the current format).
  bool get keyless => key == null;

  String toLink(String baseUrl) {
    final base = '${baseUrl.replaceAll(RegExp(r'/+$'), '')}/j/';
    if (keyless) return '$base#j2=$circleId.$code.${b64urlEncode(inviteSeed!)}.$entryHash';
    return '$base#j=$circleId.$code.${b64urlEncode(key!)}${signed ? '.${b64urlEncode(inviteSeed!)}.$entryHash' : ''}';
  }

  static final _keyless = RegExp(r'(?:^|[#?&/\s])j2=([0-9a-fA-F-]{36})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{22})(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])');
  static final _keyed = RegExp(r'j=([0-9a-fA-F-]{36})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)(?:\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{22}))?');

  /// Accepts a full link or just the `j2=` (or earlier `j=`) part.
  static Invite? tryParse(String input) {
    final text = input.trim();
    try {
      final k = _keyless.firstMatch(text);
      if (k != null) {
        final seed = b64urlDecode(k.group(3)!);
        if (seed.length != 32) return null;
        return Invite(circleId: k.group(1)!.toLowerCase(), code: k.group(2)!, inviteSeed: seed, entryHash: k.group(4));
      }
      final m = _keyed.firstMatch(text);
      if (m == null) return null;
      final key = b64urlDecode(m.group(3)!);
      if (key.length != 32) return null;
      final seed = m.group(4) == null ? null : b64urlDecode(m.group(4)!);
      if (seed != null && seed.length != 32) return null;
      return Invite(circleId: m.group(1)!.toLowerCase(), code: m.group(2)!, key: key, inviteSeed: seed, entryHash: seed == null ? null : m.group(5));
    } on FormatException {
      return null;
    }
  }
}
