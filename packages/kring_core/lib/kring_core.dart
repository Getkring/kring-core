// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
/// Kring core: the end-to-end encryption, the signed member list (roster), pairing, invites and the payload schemas.
///
/// This is the part of Kring that decides what the server can and cannot read. The server never decrypts anything;
/// only clients use [CircleCipher].
library;

export 'src/b64.dart';
export 'src/cipher.dart';
export 'src/ed25519_strict.dart';
export 'src/envelope.dart';
export 'src/inflate.dart';
export 'src/install.dart';
export 'src/invite.dart';
export 'src/invite_rules.dart';
export 'src/key_age.dart';
export 'src/keybox.dart';
export 'src/mac_equals.dart';
export 'src/message_rules.dart';
export 'src/padding.dart';
export 'src/pairing.dart';
export 'src/payload_alerts.dart';
export 'src/payload_drive.dart';
export 'src/payloads.dart';
export 'src/phone_join.dart';
export 'src/photo.dart';
export 'src/roster.dart';
export 'src/roster_policy.dart';
export 'src/sealed_for.dart';
export 'src/support_seal.dart';
export 'src/uuid7.dart';
export 'src/vault_crypto.dart';
export 'src/web_release.dart';
