package com.goterl.lazysodium.interfaces;

import com.goterl.lazysodium.exceptions.SodiumException;
import com.goterl.lazysodium.utils.BaseChecker;
import com.goterl.lazysodium.utils.Key;
import com.sun.jna.Structure;

import java.util.Collections;
import java.util.List;

/**
 * HKDF (HMAC-based Extract-and-Expand Key Derivation Function) functions
 */
public interface HKDF {
    int HKDF_SHA256_KEYBYTES = Auth.HMACSHA256_BYTES;
    int HKDF_SHA256_BYTES_MIN = 0;
    int HKDF_SHA256_BYTES_MAX = (0xff * Auth.HMACSHA256_BYTES);
    int HKDF_SHA512_KEYBYTES = Auth.HMACSHA512_BYTES;
    int HKDF_SHA512_BYTES_MIN = 0;
    int HKDF_SHA512_BYTES_MAX = (0xff * Auth.HMACSHA512_BYTES);

    interface Native {
        boolean cryptoKdfHkdfSha256Extract(byte[] prk, byte[] salt, byte[] ikm);

        void cryptoKdfHkdfSha256Keygen(byte[] prk);

        boolean cryptoKdfHkdfSha256Expand(byte[] out, byte[] ctx, byte[] prk);

        boolean cryptoKdfHkdfSha256ExtractInit(Sha256State state, byte[] salt);

        boolean cryptoKdfHkdfSha256ExtractUpdate(Sha256State state, byte[] ikm);

        boolean cryptoKdfHkdfSha256ExtractFinal(Sha256State state, byte[] prk);

        boolean cryptoKdfHkdfSha512Extract(byte[] prk, byte[] salt, byte[] ikm);

        void cryptoKdfHkdfSha512Keygen(byte[] prk);

        boolean cryptoKdfHkdfSha512Expand(byte[] out, byte[] ctx, byte[] prk);

        boolean cryptoKdfHkdfSha512ExtractInit(Sha512State state, byte[] salt);

        boolean cryptoKdfHkdfSha512ExtractUpdate(Sha512State state, byte[] ikm);

        boolean cryptoKdfHkdfSha512ExtractFinal(Sha512State state, byte[] prk);
    }

    interface Lazy {
        Key cryptoKdfHkdfSha256Extract(byte[] salt, byte[] ikm) throws SodiumException;

        Key cryptoKdfHkdfSha256Keygen();

        Key cryptoKdfHkdfSha256Expand(String ctx, Key prk, int outLen) throws SodiumException;

        Key cryptoKdfHkdfSha256ExtractFinal(Sha256State state) throws SodiumException;

        Key cryptoKdfHkdfSha512Extract(byte[] salt, byte[] ikm) throws SodiumException;

        Key cryptoKdfHkdfSha512Keygen();

        Key cryptoKdfHkdfSha512Expand(String ctx, Key prk, int outLen) throws SodiumException;

        Key cryptoKdfHkdfSha512ExtractFinal(Sha512State state) throws SodiumException;
    }

    final class Checker extends BaseChecker {
        private Checker() {
        }

        public static void checkKey256(byte[] key) {
            checkExpectedMemorySize("key length", key.length, HKDF_SHA256_KEYBYTES);
        }

        public static void checkKey512(byte[] key) {
            checkExpectedMemorySize("key length", key.length, HKDF_SHA512_KEYBYTES);
        }
    }

    final class Sha256State extends Structure {
        public Auth.StateHMAC256 state = new Auth.StateHMAC256();

        @Override
        protected List<String> getFieldOrder() {
            return Collections.singletonList("state");
        }
    }

    final class Sha512State extends Structure {
        public Auth.StateHMAC512 state = new Auth.StateHMAC512();

        @Override
        protected List<String> getFieldOrder() {
            return Collections.singletonList("state");
        }
    }
}
