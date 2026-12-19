// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
package com.getkring.wear.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The watch decides every signature exactly like the phone (ed25519_strict.dart) and the browser (verifySig):
 * the shared edge-case fixture lists crafted signatures (torsion, non-canonical encodings, S >= L, small-order keys)
 * with the verdict all platforms must reach.
 */
class Ed25519StrictTest {
    private val fixture = JSONObject(File("../../../packages/kring_core/test/fixtures/ed25519_edge_cases.json").readText())

    @Test
    fun everyEdgeCaseGetsTheSharedVerdict() {
        val cases = fixture.getJSONArray("cases")
        assertTrue(cases.length() >= 200)
        var accepted = 0
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val got = Crypto.verify(c.getString("pk"), Crypto.unb64(c.getString("msg")), c.getString("sig"))
            assertEquals("case $i: ${c.getString("note")}", c.getBoolean("ok"), got)
            if (got) accepted++
        }
        assertTrue("the fixture must contain accepted and rejected cases", accepted in 1 until cases.length())
    }

    @Test
    fun everyHonestSignatureVerifiesAndAChangedMessageDoesNot() {
        val honest = fixture.getJSONArray("honest")
        for (i in 0 until honest.length()) {
            val h = honest.getJSONObject(i)
            val msg = Crypto.unb64(h.getString("msg"))
            assertTrue("honest $i", Crypto.verify(h.getString("pk"), msg, h.getString("sig")))
            assertFalse("honest $i with another message", Crypto.verify(h.getString("pk"), msg + 1, h.getString("sig")))
            // the watch signs with the same seed to the same bytes
            assertEquals(h.getString("sig"), Crypto.SignKeys(Crypto.unb64(h.getString("seed"))).sign(msg))
        }
    }

    @Test
    fun onlyCanonicalBase64IsAccepted() {
        val h = fixture.getJSONArray("honest").getJSONObject(0)
        val msg = Crypto.unb64(h.getString("msg"))
        assertFalse(Crypto.verify(h.getString("pk") + "=", msg, h.getString("sig")))
        assertFalse(Crypto.verify(h.getString("pk"), msg, h.getString("sig") + "="))
        assertFalse(Crypto.verify(h.getString("pk"), msg, h.getString("sig").dropLast(1)))
    }

    /** A key box on a low-order ephemeral key (all-zero shared secret) is refused, as on the phone and in the browser. */
    @Test
    fun aKeyBoxWithALowOrderEphemeralKeyIsRefused() {
        val me = Crypto.BoxKeys.generate()
        val lowOrder = listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        )
        for (h in lowOrder) {
            val eph = h.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            // what an attacker computes without any secret: the shared secret is 32 zero bytes
            val k = Crypto.sha256("kring-box1".toByteArray(), ByteArray(32), eph, me.publicKey)
            val forged = Crypto.b64(eph + Crypto.seal(k, ByteArray(32) { 7 }, "kring-box1|c|3|d".toByteArray()))
            val refused = try {
                Crypto.openKeyBox(me, "c", 3, "d", forged)
                false
            } catch (_: Exception) {
                true
            }
            assertTrue("low-order $h", refused)
        }
        val honest = Crypto.sealKeyBox(me.publicKey, "c", 3, "d", ByteArray(32) { 9 })
        assertTrue(Crypto.openKeyBox(me, "c", 3, "d", honest).contentEquals(ByteArray(32) { 9 }))
    }
}
