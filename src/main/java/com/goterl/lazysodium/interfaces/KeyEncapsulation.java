/*
 * Copyright (c) Petr Kadlec • 2026-11-30
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v2.0. If a copy of the MPL was not distributed with this
 * file, you can obtain one at http://mozilla.org/MPL/2.0/.
 */

package com.goterl.lazysodium.interfaces;

import com.goterl.lazysodium.exceptions.SodiumException;
import com.goterl.lazysodium.utils.BaseChecker;
import com.goterl.lazysodium.utils.EncapsulatedKey;
import com.goterl.lazysodium.utils.Key;
import com.goterl.lazysodium.utils.KeyPair;

/**
 * Key encapsulation mechanism. (KEM)
 *
 * @see <a href="https://doc.libsodium.org/doc/public-key_cryptography/key_encapsulation">Libsodium: Key encapsulation</a>
 */
public interface KeyEncapsulation {

    int XWING_PUBLICKEYBYTES = 1216;
    int XWING_SECRETKEYBYTES = 32;
    int XWING_CIPHERTEXTBYTES = 1120;
    int XWING_SHAREDSECRETBYTES = 32;
    int XWING_SEEDBYTES = 32;

    int PUBLICKEYBYTES = XWING_PUBLICKEYBYTES;
    int SECRETKEYBYTES = XWING_SECRETKEYBYTES;
    int CIPHERTEXTBYTES = XWING_CIPHERTEXTBYTES;
    int SHAREDSECRETBYTES = XWING_SHAREDSECRETBYTES;
    int SEEDBYTES = XWING_SEEDBYTES;
    String PRIMITIVE = "xwing";

    interface Native {

        /**
         * Deterministically generate a public and secret key.
         * Store the seed somewhere if you want to generate these
         * keys again.
         *
         * @param publicKey Public key will be populated here of size {@link #PUBLICKEYBYTES}.
         * @param secretKey Secret key will be populated here of size {@link #SECRETKEYBYTES}.
         * @param seed      A random seed of size {@link #SEEDBYTES}.
         * @return True if generated successfully.
         */
        boolean cryptoKemSeedKeypair(byte[] publicKey, byte[] secretKey, byte[] seed);

        /**
         * Generate a public and a secret key.
         *
         * @param publicKey Public key will be populated here of size {@link #PUBLICKEYBYTES}.
         * @param secretKey Secret key will be populated here of size {@link #SECRETKEYBYTES}.
         * @return True if generated successfully.
         */
        boolean cryptoKemKeypair(byte[] publicKey, byte[] secretKey);

        /**
         * Create the encapsulated key ciphertext and store the shared secret.
         *
         * @param cipherText   Ciphertext will be populated here of size {@link #CIPHERTEXTBYTES}.
         * @param sharedSecret Shared secret will be populated here of size {@link #SHAREDSECRETBYTES}.
         * @param publicKey    Public key of size {@link #PUBLICKEYBYTES}.
         * @return True if generated successfully.
         */
        boolean cryptoKemEnc(byte[] cipherText, byte[] sharedSecret, byte[] publicKey);

        /**
         * Decrypt the encapsulated key ciphertext and store the shared secret.
         *
         * @param sharedSecret Shared secret will be populated here of size {@link #SHAREDSECRETBYTES}.
         * @param cipherText   The received ciphertext of size {@link #CIPHERTEXTBYTES}.
         * @param secretKey    Secret key of size {@link #SECRETKEYBYTES}.
         * @return True if decrypted successfully.
         */
        boolean cryptoKemDec(byte[] sharedSecret, byte[] cipherText, byte[] secretKey);

        // XWing

        /**
         * Create the encapsulated key ciphertext and store the shared secret using deterministic X-Wing.
         *
         * @param cipherText   Ciphertext will be populated here of size {@link #XWING_CIPHERTEXTBYTES}.
         * @param sharedSecret Shared secret will be populated here of size {@link #XWING_SHAREDSECRETBYTES}.
         * @param publicKey    Public key of size {@link #XWING_PUBLICKEYBYTES}.
         * @param seed         Seed of size 64.
         * @return True if generated successfully.
         */
        boolean cryptoKemXWingEncDeterministic(byte[] cipherText, byte[] sharedSecret, byte[] publicKey, byte[] seed);
    }

    interface Lazy {

        /**
         * Generate a public and secret key.
         *
         * @return A KeyPair containing a public and secret key.
         */
        KeyPair cryptoKemKeypair() throws SodiumException;

        /**
         * Deterministically generate a public and secret key.
         * Store the seed somewhere if you want to generate these
         * keys again.
         *
         * @param seed A random seed of size {@link #SEEDBYTES}.
         * @return The generated key pair.
         */
        KeyPair cryptoKemKeypair(byte[] seed) throws SodiumException;

        /**
         * Create the encapsulated key ciphertext and store the shared secret.
         *
         * @param publicKey Public key of size {@link #PUBLICKEYBYTES}.
         * @return The encapsulated key.
         */
        EncapsulatedKey cryptoKemEnc(Key publicKey) throws SodiumException;

        /**
         * Decrypt the encapsulated key ciphertext and retrieve the shared secret.
         *
         * @param cipherText The received ciphertext of size {@link #CIPHERTEXTBYTES}.
         * @param secretKey  Secret key of size {@link #SECRETKEYBYTES}.
         * @return The shared secret.
         */
        Key cryptoKemDec(byte[] cipherText, Key secretKey) throws SodiumException;
    }


    final class Checker extends BaseChecker {
        private Checker() {
        }

        public static void checkPublicKey(byte[] key) {
            checkExpectedMemorySize("public key length", key.length, PUBLICKEYBYTES);
        }

        public static void checkSecretKey(byte[] key) {
            checkExpectedMemorySize("secret key length", key.length, SECRETKEYBYTES);
        }

        public static void checkCipherText(byte[] cipherText) {
            checkExpectedMemorySize("cipher text length", cipherText.length, CIPHERTEXTBYTES);
        }

        public static void checkSharedSecret(byte[] sharedSecret) {
            checkExpectedMemorySize("shared secret length", sharedSecret.length, SHAREDSECRETBYTES);
        }

        public static void checkSeed(byte[] seed) {
            checkExpectedMemorySize("seed length", seed.length, SEEDBYTES);
        }

        public static void checkXWingDeterministicSeed(byte[] seed) {
            checkExpectedMemorySize("deterministic seed length", seed.length, 64);
        }
    }
}
