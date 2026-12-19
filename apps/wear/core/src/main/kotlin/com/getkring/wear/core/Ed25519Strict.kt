// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
package com.getkring.wear.core

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Strict Ed25519 verification: the same rule as ed25519_strict.dart and verifySig in web/js/proto.js, so a signature
 * can never verify on the watch and fail on the phone or in the browser (or the other way round):
 * - A (public key) and R are canonical encodings: y < p, and no "negative zero" (x = 0 with the sign bit set);
 * - S < L;
 * - A is not of small order ([8]A != identity);
 * - cofactorless: encode([S]B - [k]A) must equal the 32 bytes of R exactly, k = SHA-512(R || A || M) mod L.
 * Verification handles public data only, so variable-time arithmetic is fine here. Tested against the shared
 * edge-case fixture (packages/kring_core/test/fixtures/ed25519_edge_cases.json).
 */
object Ed25519Strict {
    private val ONE = BigInteger.ONE
    private val TWO = BigInteger.TWO
    private val P = ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L = ONE.shiftLeft(252).add(BigInteger("27742317777372353535851937790883648493"))
    private val D = BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P)
    private val D2 = D.multiply(TWO).mod(P)
    private val SQRT_M1 = TWO.modPow(P.subtract(ONE).shiftRight(2), P)
    private val PM5D8 = P.subtract(BigInteger.valueOf(5)).shiftRight(3)
    private val PM2 = P.subtract(TWO)

    /** A point in extended coordinates (X:Y:Z:T). */
    private class Pt(val x: BigInteger, val y: BigInteger, val z: BigInteger, val t: BigInteger) {
        fun add(q: Pt): Pt {
            val a = y.subtract(x).multiply(q.y.subtract(q.x)).mod(P)
            val b = y.add(x).multiply(q.y.add(q.x)).mod(P)
            val c = t.multiply(D2).mod(P).multiply(q.t).mod(P)
            val d = z.multiply(q.z).multiply(TWO).mod(P)
            val e = b.subtract(a)
            val f = d.subtract(c)
            val g = d.add(c)
            val h = b.add(a)
            return Pt(e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P))
        }

        fun dbl(): Pt = add(this)

        fun neg(): Pt = Pt(P.subtract(x).mod(P), y, z, P.subtract(t).mod(P))

        val isZero: Boolean get() = x.mod(P).signum() == 0 && y.subtract(z).mod(P).signum() == 0

        fun mul(k: BigInteger): Pt {
            var r = ZERO
            for (i in k.bitLength() - 1 downTo 0) {
                r = r.dbl()
                if (k.testBit(i)) r = r.add(this)
            }
            return r
        }

        fun encode(): ByteArray {
            val zi = z.modPow(PM2, P)
            val ax = x.multiply(zi).mod(P)
            val out = le32(y.multiply(zi).mod(P))
            if (ax.testBit(0)) out[31] = (out[31].toInt() or 0x80).toByte()
            return out
        }
    }

    private val ZERO = Pt(BigInteger.ZERO, ONE, ONE, BigInteger.ZERO)
    private val BASE = decode(le32(BigInteger("46316835694926478169428394003475163141307993866256225615783033603165251855960")))!!

    private fun le(b: ByteArray): BigInteger = BigInteger(1, b.reversedArray())

    private fun le32(v: BigInteger): ByteArray {
        val out = ByteArray(32)
        var x = v
        for (i in 0 until 32) {
            out[i] = x.toInt().toByte()
            x = x.shiftRight(8)
        }
        return out
    }

    /** RFC 8032 5.1.3 decoding, strict: null for y >= p, a non-square, or x = 0 with the sign bit set. */
    private fun decode(bytes: ByteArray): Pt? {
        val sign = (bytes[31].toInt() and 0xff) shr 7
        val yb = bytes.copyOf()
        yb[31] = (yb[31].toInt() and 0x7f).toByte()
        val y = le(yb)
        if (y >= P) return null
        val yy = y.multiply(y).mod(P)
        val u = yy.subtract(ONE).mod(P)
        val v = D.multiply(yy).add(ONE).mod(P)
        val v3 = v.multiply(v).mod(P).multiply(v).mod(P)
        val v7 = v3.multiply(v3).mod(P).multiply(v).mod(P)
        var x = u.multiply(v3).mod(P).multiply(u.multiply(v7).mod(P).modPow(PM5D8, P)).mod(P)
        val vxx = v.multiply(x).mod(P).multiply(x).mod(P)
        if (vxx != u) {
            if (vxx != P.subtract(u).mod(P)) return null
            x = x.multiply(SQRT_M1).mod(P)
        }
        if (x.signum() == 0 && sign == 1) return null
        if ((if (x.testBit(0)) 1 else 0) != sign) x = P.subtract(x)
        return Pt(x, y, ONE, x.multiply(y).mod(P))
    }

    /** Verifies [sig] (64 bytes) by [pk] (32 bytes) over [message] with the strict rule above. */
    fun verify(pk: ByteArray, message: ByteArray, sig: ByteArray): Boolean {
        if (pk.size != 32 || sig.size != 64) return false
        val s = le(sig.copyOfRange(32, 64))
        if (s >= L) return false
        val a = decode(pk) ?: return false
        if (a.dbl().dbl().dbl().isZero) return false
        val rb = sig.copyOf(32)
        val md = MessageDigest.getInstance("SHA-512")
        md.update(rb)
        md.update(pk)
        md.update(message)
        val k = le(md.digest()).mod(L)
        return BASE.mul(s).add(a.mul(k).neg()).encode().contentEquals(rb)
    }
}
