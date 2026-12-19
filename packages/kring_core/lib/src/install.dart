// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';

import 'package:cryptography/cryptography.dart';

import 'b64.dart';

/// Install code for the server: a hash of an id that survives a reinstall on the same phone (Android: this app's
/// ANDROID_ID; iOS: our own id in the keychain). The raw id never goes to the server; the server hashes this code again
/// with its own secret and uses it only to count users (a reinstall is not a new user).
Future<String?> installCode(String? rawId) async {
  final id = rawId?.trim() ?? '';
  // empty, or the known fixed value of old Android emulators: unusable
  if (id.length < 8 || id == '9774d56d682e549c') return null;
  final h = await Sha256().hash(utf8.encode('kring-install1|$id'));
  return b64urlEncode(h.bytes).replaceAll('=', '');
}
