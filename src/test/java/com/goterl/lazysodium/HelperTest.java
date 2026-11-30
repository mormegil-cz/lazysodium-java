/*
 * Copyright (c) Terl Tech Ltd • 01/04/2021, 12:31 • goterl.com
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v2.0. If a copy of the MPL was not distributed with this
 * file, you can obtain one at http://mozilla.org/MPL/2.0/.
 */

package com.goterl.lazysodium;

import com.goterl.lazysodium.exceptions.SodiumException;
import com.goterl.lazysodium.interfaces.Helpers;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class HelperTest extends BaseTest {

    private Helpers.Native helpersNative;
    private Helpers.Lazy helpersLazy;

    @BeforeAll
    public void before() {
        helpersNative = lazySodium;
        helpersLazy = lazySodium;
    }

    @Test
    public void compare() {
        byte[] b1 = new byte[]{4, 2, 2, 1};
        byte[] b2 = new byte[]{4, 2, 2, 1};

        int r = lazySodium.getSodium().sodium_compare(b1, b2, 4);

        assertEquals(0, r);
    }

    @Test
    public void testIp2BinNative() {
        final byte[] expected = new byte[]{
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF, (byte) 198, 51, 100, (byte) 161
        };
        final byte[] bin = new byte[16];
        assertTrue(helpersNative.sodiumIP2Bin("198.51.100.161", bin));
        assertArrayEquals(expected, bin);

        assertTrue(helpersNative.sodiumIP2Bin("::", bin));
        assertArrayEquals(new byte[16], bin);

        assertFalse(helpersNative.sodiumIP2Bin("", bin));
        assertFalse(helpersNative.sodiumIP2Bin("foobar", bin));
        assertFalse(helpersNative.sodiumIP2Bin("192.168.1.256", bin));
        assertFalse(helpersNative.sodiumIP2Bin("1::2::3", bin));
        assertFalse(helpersNative.sodiumIP2Bin("0:1:2:3:4:5:6:7:8:9:A:B:C:D:E:F:0", bin));
    }

    @Test
    public void testIp2BinNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> helpersNative.sodiumIP2Bin(null, new byte[16]));
        assertThrows(IllegalArgumentException.class, () -> helpersNative.sodiumIP2Bin("foobar", new byte[15]));
        assertThrows(IllegalArgumentException.class, () -> helpersNative.sodiumIP2Bin("foobar", new byte[17]));
    }

    @Test
    public void testIP2BinLazy() throws SodiumException {
        final byte[] expected = new byte[]{
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF, (byte) 198, 51, 100, (byte) 161
        };
        assertArrayEquals(expected, helpersLazy.sodiumIP2Bin("198.51.100.161"));
        assertArrayEquals(new byte[16], helpersLazy.sodiumIP2Bin("::"));

        assertThrows(SodiumException.class, () -> helpersLazy.sodiumIP2Bin(""));
        assertThrows(SodiumException.class, () -> helpersLazy.sodiumIP2Bin("foobar"));
        assertThrows(SodiumException.class, () -> helpersLazy.sodiumIP2Bin("192.168.1.256"));
        assertThrows(SodiumException.class, () -> helpersLazy.sodiumIP2Bin("1::2::3"));
        assertThrows(SodiumException.class, () -> helpersLazy.sodiumIP2Bin("0:1:2:3:4:5:6:7:8:9:A:B:C:D:E:F:0"));
    }

    @Test
    public void testIp2BinLazyChecks() {
        assertThrows(IllegalArgumentException.class, () -> helpersLazy.sodiumIP2Bin(null));
    }

    @Test
    public void testBin2IPLazy() throws SodiumException {
        final byte[] bin = new byte[]{
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF, (byte) 198, 51, 100, (byte) 161
        };
        assertEquals("198.51.100.161", helpersLazy.sodiumBin2IP(bin));
        assertEquals("::", helpersLazy.sodiumBin2IP(new byte[16]));
    }

    @Test
    public void testBin2IPLazyChecks() {
        assertThrows(IllegalArgumentException.class, () -> helpersLazy.sodiumBin2IP(new byte[15]));
        assertThrows(IllegalArgumentException.class, () -> helpersLazy.sodiumBin2IP(new byte[17]));
    }
}
