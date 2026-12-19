// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
package com.getkring.wear.core

import com.google.crypto.tink.aead.internal.InsecureNonceXChaCha20Poly1305
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.X25519
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * Same crypto as packages/kring_core (Dart) and web/js/proto.js:
 * - XChaCha20-Poly1305 (IETF), body = nonce (24) || ciphertext || tag (16);
 * - ISO/IEC 7816-4 padding in blocks of 256 bytes (sodium_pad);
 * - Ed25519 for signatures (verified with the strict rule in Ed25519Strict.kt), X25519 + sha256 for key boxes.
 * Tested against a vector produced by the Dart code (WearCryptoTest).
 */
object Crypto {
    private const val NONCE = 24
    private const val TAG = 16
    const val PAD_BLOCK = 256
    private val rnd = SecureRandom()

    fun random(n: Int): ByteArray = ByteArray(n).also { rnd.nextBytes(it) }

    fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    fun unb64(s: String): ByteArray = Base64.getUrlDecoder().decode(s.trimEnd('='))

    fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        parts.forEach { md.update(it) }
        return md.digest()
    }

    fun pad(data: ByteArray, block: Int = PAD_BLOCK): ByteArray {
        val total = (data.size + 1 + block - 1) / block * block
        return ByteArray(total).also {
            data.copyInto(it)
            it[data.size] = 0x80.toByte()
        }
    }

    fun unpad(data: ByteArray): ByteArray {
        var i = data.size - 1
        while (i >= 0 && data[i] == 0.toByte()) i--
        require(i >= 0 && data[i] == 0x80.toByte()) { "Invalid padding" }
        return data.copyOf(i)
    }

    /** nonce || ct || tag; [nonce] for tests only (fixed), otherwise random. */
    fun seal(key: ByteArray, plain: ByteArray, aad: ByteArray, nonce: ByteArray = random(NONCE)): ByteArray {
        require(key.size == 32 && nonce.size == NONCE)
        return nonce + InsecureNonceXChaCha20Poly1305(key).encrypt(nonce, plain, aad)
    }

    /** Throws a GeneralSecurityException if anything was tampered with or the key is wrong. */
    fun open(key: ByteArray, box: ByteArray, aad: ByteArray): ByteArray {
        require(box.size >= NONCE + TAG) { "Too short" }
        return InsecureNonceXChaCha20Poly1305(key).decrypt(box.copyOf(NONCE), box.copyOfRange(NONCE, box.size), aad)
    }

    // ----------------------------------------------------------------- signing

    class SignKeys(val seed: ByteArray) {
        val publicKey: ByteArray = Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey
        val pk: String get() = b64(publicKey)
        fun sign(msg: ByteArray): String = b64(Ed25519Sign(seed).sign(msg))

        companion object {
            fun generate() = SignKeys(Ed25519Sign.KeyPair.newKeyPair().privateKey)
        }
    }

    /** Strict and identical on every platform, see [Ed25519Strict]: a library's own rule differs on crafted signatures. */
    fun verify(pk: String, msg: ByteArray, sig: String): Boolean = try {
        Ed25519Strict.verify(unb64Strict(pk), msg, unb64Strict(sig))
    } catch (_: Exception) {
        false
    }

    /** Canonical base64url without padding only, as b64urlDecode in Dart and the browser: one text per byte string. */
    fun unb64Strict(s: String): ByteArray {
        val b = Base64.getUrlDecoder().decode(s)
        require(!s.contains('=') && b64(b) == s) { "Not canonical base64url" }
        return b
    }

    // ------------------------------------------------------------------ key box

    class BoxKeys(val privateKey: ByteArray) {
        val publicKey: ByteArray = X25519.publicFromPrivate(privateKey)

        companion object {
            fun generate() = BoxKeys(X25519.generatePrivateKey())
        }
    }

    private fun boxAad(circle: String, epoch: Int, device: String) = "kring-box1|$circle|$epoch|$device".toByteArray()

    /** Identical to sealKeyBox() in keybox.dart: ephPk (32) || nonce || ct || tag. */
    fun sealKeyBox(recipientPk: ByteArray, circle: String, epoch: Int, device: String, key: ByteArray): String {
        val eph = BoxKeys.generate()
        val shared = X25519.computeSharedSecret(eph.privateKey, recipientPk)
        val k = sha256("kring-box1".toByteArray(), shared, eph.publicKey, recipientPk)
        return b64(eph.publicKey + seal(k, key, boxAad(circle, epoch, device)))
    }

    fun openKeyBox(me: BoxKeys, circle: String, epoch: Int, device: String, box: String): ByteArray {
        val b = unb64(box)
        require(b.size >= 32 + NONCE + TAG) { "Key box too short" }
        val eph = b.copyOf(32)
        val shared = X25519.computeSharedSecret(me.privateKey, eph)
        // all zeros = a low-order key: the "secret" is known to everyone (same check as _boxKey in keybox.dart)
        require(shared.size == 32 && shared.any { it != 0.toByte() }) { "Key box with a low-order key" }
        val k = sha256("kring-box1".toByteArray(), shared, eph, me.publicKey)
        return open(k, b.copyOfRange(32, b.size), boxAad(circle, epoch, device))
    }

    /** Signature over a key box (keyBoxMessage in roster.dart). */
    fun keyBoxMessage(circle: String, epoch: Int, device: String, box: String) = "kring-kb1|$circle|$epoch|$device|$box".toByteArray()
}
