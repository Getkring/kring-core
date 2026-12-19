// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
/// Verification of a signed web dashboard release: the pure part of the check the app runs before it pairs a browser.
///
/// A release is a manifest (`release.json`: `{"built": ISO-8601 time, "files": {path: sha256 base64url}}`) plus an
/// Ed25519 signature (`release.sig`, base64url) over `kring-web1|` followed by the exact manifest bytes. The signing key
/// never lives on the web server, so a server that serves different code cannot produce a valid release.
/// Fetching the files (the way a browser does) is the caller's job; this file only decides.
library;

import 'dart:convert';

import 'roster.dart' show sha256B64, verifySignature;

/// Public key (Ed25519, base64url) that signs the web dashboard releases.
const webReleasePublicKey = 'L34MapRRKiR4kO9fOqjk4hZTHW0oUdhV4b5ff6vv5RE';

/// Domain separation: the signature covers this prefix plus the manifest, so it cannot be reused for anything else.
const webReleaseContext = 'kring-web1|';

/// The bytes a release signature covers.
List<int> webReleaseMessage(String manifest) => utf8.encode('$webReleaseContext$manifest');

/// A verified release manifest.
class WebRelease {
  const WebRelease({required this.built, required this.files});

  /// Build time from the manifest; null when missing or unreadable (then every earlier release counts as newer).
  final DateTime? built;

  /// File path (without query, relative to the dashboard root) → SHA-256 of its bytes, base64url without padding.
  final Map<String, String> files;

  /// Whether [bytes], served for [path], are exactly the signed file. A path the manifest does not list is not part of
  /// the release: false.
  Future<bool> matches(String path, List<int> bytes) async {
    final want = files[path];
    return want != null && await sha256B64(bytes) == want;
  }
}

/// The manifest when [signature] is a valid signature by [publicKey] over [manifest], otherwise null (also for a
/// manifest that is not the expected JSON shape).
Future<WebRelease?> verifyWebRelease(String manifest, String signature, {String publicKey = webReleasePublicKey}) async {
  if (!await verifySignature(publicKey, webReleaseMessage(manifest), signature.trim())) return null;
  try {
    final m = (jsonDecode(manifest) as Map).cast<String, Object?>();
    final files = (m['files'] as Map).cast<String, String>();
    return WebRelease(built: DateTime.tryParse(m['built'] as String? ?? ''), files: files);
  } catch (_) {
    return null;
  }
}

/// A validly signed release older than the newest one this device already saw is a rollback (back to a release with a
/// known flaw), and is rejected.
bool isWebRollback(DateTime? built, DateTime? newestSeen) => newestSeen != null && (built == null || built.isBefore(newestSeen));

/// Code or styling files: they determine what the browser does, so an unsigned one counts as a difference.
bool isWebCodePath(String path) => RegExp(r'\.(html|js|mjs|css|json|webmanifest)$').hasMatch(path);
