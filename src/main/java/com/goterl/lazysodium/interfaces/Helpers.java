/*
 * Copyright (c) Terl Tech Ltd • 01/04/2021, 12:31 • goterl.com
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v2.0. If a copy of the MPL was not distributed with this
 * file, you can obtain one at http://mozilla.org/MPL/2.0/.
 */

package com.goterl.lazysodium.interfaces;


import com.goterl.lazysodium.exceptions.SodiumException;

public interface Helpers {

    interface Native {
        int sodiumInit();

        String sodiumVersionString();
        int sodiumVersionMajor();
        int sodiumVersionMinor();
        boolean sodiumLibraryMinimal();

        /**
         * Convert an IP address to a binary representation.
         * @param ip The IP address to convert.
         * @param bin 16-byte array to store the IP address in.
         * @return True if the conversion was successful.
         */
        boolean sodiumIP2Bin(String ip, byte[] bin);
    }

    interface Lazy {

        /**
         * Binary to hexadecimal. This method does not null terminate strings.
         * @param bin The binary bytes you want to convert to a string.
         * @return A hexadecimal string solely made up of the characters 0123456789ABCDEF.
         */
        String sodiumBin2Hex(byte[] bin);

        /**
         * Hexadecimal to binary. Does not null terminate the binary
         * array.
         * @param hex Hexadecimal string (a string that's
         *            made up of the characters 0123456789ABCDEF)
         *            to convert to a binary array.
         * @return Binary byte array.
         */
        byte[] sodiumHex2Bin(String hex);

        /**
         * Convert an IP address to a binary representation.
         * @param ip The IP address to convert.
         * @throws SodiumException If the IP address is invalid and cannot be converted.
         */
        byte[] sodiumIP2Bin(String ip) throws SodiumException;

        /**
         * Convert a binary representation of an IP address to a string.
         * @param bin The binary representation of the IP address.
         * @return The IP address as a string.
         * @throws SodiumException If the IP address could not be converted.
         */
        String sodiumBin2IP(byte[] bin) throws SodiumException;

    }


}
