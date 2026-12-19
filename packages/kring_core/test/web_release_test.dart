// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Signed web release: only a manifest signed by the pinned key counts, every file must hash to its manifest entry, and
// an older signed release is a rollback.
import 'dart:convert';

import 'package:cryptography/cryptography.dart';
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

void main() {
  final algo = Ed25519();

  Future<(String, Future<String> Function(String))> signer() async {
    final kp = await algo.newKeyPair();
    final pk = b64urlEncode((await kp.extractPublicKey()).bytes);
    Future<String> sign(String manifest) async => b64urlEncode((await algo.sign(webReleaseMessage(manifest), keyPair: kp)).bytes);
    return (pk, sign);
  }

  Future<String> manifestOf(Map<String, String> files, {String built = '2026-12-16T10:00:00.000Z'}) async =>
      jsonEncode({'v': 1, 'built': built, 'files': {for (final e in files.entries) e.key: await sha256B64(utf8.encode(e.value))}});

  test('a release signed with the pinned key verifies, and its files match byte for byte', () async {
    final (pk, sign) = await signer();
    final manifest = await manifestOf({'index.html': '<!doctype html>', 'js/main.js': 'export {};\n'});
    final r = await verifyWebRelease(manifest, '${await sign(manifest)}\n', publicKey: pk);
    expect(r, isNotNull);
    expect(r!.built, DateTime.parse('2026-12-16T10:00:00.000Z'));
    expect(await r.matches('js/main.js', utf8.encode('export {};\n')), isTrue);
    expect(await r.matches('js/main.js', utf8.encode('export const evil = 1;\n')), isFalse);
    expect(await r.matches('js/extra.js', utf8.encode('')), isFalse, reason: 'a file outside the manifest is not part of the release');
  });

  test('another key, a changed manifest or a signature without the context prefix is refused', () async {
    final (pk, sign) = await signer();
    final (otherPk, _) = await signer();
    final manifest = await manifestOf({'index.html': 'a'});
    final sig = await sign(manifest);
    expect(await verifyWebRelease(manifest, sig, publicKey: otherPk), isNull);
    expect(await verifyWebRelease(manifest.replaceFirst('2026', '2027'), sig, publicKey: pk), isNull);
    final kp = await algo.newKeyPair();
    final bare = b64urlEncode((await algo.sign(utf8.encode(manifest), keyPair: kp)).bytes);
    final kpPk = b64urlEncode((await kp.extractPublicKey()).bytes);
    expect(await verifyWebRelease(manifest, bare, publicKey: kpPk), isNull, reason: 'the signature must cover the kring-web1| prefix');
    expect(await verifyWebRelease(manifest, 'not a signature', publicKey: pk), isNull);
  });

  test('rollback: a release older than the newest one seen is rejected', () {
    final newest = DateTime.utc(2026, 12, 10);
    expect(isWebRollback(DateTime.utc(2026, 12, 9), newest), isTrue);
    expect(isWebRollback(null, newest), isTrue);
    expect(isWebRollback(DateTime.utc(2026, 12, 10), newest), isFalse);
    expect(isWebRollback(DateTime.utc(2026, 12, 11), newest), isFalse);
    expect(isWebRollback(null, null), isFalse);
  });

  test('code paths: what decides what the browser does', () {
    for (final p in ['index.html', 'js/main.js', 'a.mjs', 'app.css', 'release.json', 'manifest.webmanifest']) {
      expect(isWebCodePath(p), isTrue, reason: p);
    }
    for (final p in ['icons/a.png', 'fonts/x.woff2', 'favicon.svg']) {
      expect(isWebCodePath(p), isFalse, reason: p);
    }
  });

  test('the pinned key is a 32-byte Ed25519 public key', () {
    expect(b64urlDecode(webReleasePublicKey), hasLength(32));
  });
}
