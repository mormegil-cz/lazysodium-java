package com.goterl.lazysodium.interfaces;

import com.goterl.lazysodium.exceptions.SodiumException;
import com.goterl.lazysodium.utils.BaseChecker;
import com.goterl.lazysodium.utils.Key;

/**
 * IP address encryption
 *
 * @see <a href="https://doc.libsodium.org/doc/secret-key_cryptography/ip_address_encryption">Libsodium: IP address encryption</a>
 */
public interface IPCrypt {
    int BYTES = 16;
    int KEYBYTES = 16;
    int ND_KEYBYTES = 16;
    int ND_TWEAKBYTES = 8;
    int ND_INPUTBYTES = 16;
    int ND_OUTPUTBYTES = 24;
    int NDX_KEYBYTES = 32;
    int NDX_TWEAKBYTES = 16;
    int NDX_INPUTBYTES = 16;
    int NDX_OUTPUTBYTES = 32;
    int PFX_KEYBYTES = 32;
    int PFX_BYTES = 16;

    interface Native {
        void cryptoIPCryptKeygen(byte[] key);

        void cryptoIPCryptNDKeygen(byte[] key);

        void cryptoIPCryptNDXKeygen(byte[] key);

        void cryptoIPCryptPFXKeygen(byte[] key);

        void cryptoIPCryptEncrypt(byte[] out, byte[] in, byte[] key);

        void cryptoIPCryptDecrypt(byte[] out, byte[] in, byte[] key);

        void cryptoIPCryptNDEncrypt(byte[] out, byte[] in, byte[] tweak, byte[] key);

        void cryptoIPCryptNDDecrypt(byte[] out, byte[] in, byte[] key);

        void cryptoIPCryptNDXEncrypt(byte[] out, byte[] in, byte[] tweak, byte[] key);

        void cryptoIPCryptNDXDecrypt(byte[] out, byte[] in, byte[] key);

        void cryptoIPCryptPFXEncrypt(byte[] out, byte[] in, byte[] key);

        void cryptoIPCryptPFXDecrypt(byte[] out, byte[] in, byte[] key);
    }

    interface Lazy {
        Key cryptoIPCryptKeygen();

        Key cryptoIPCryptNDKeygen();

        Key cryptoIPCryptNDXKeygen();

        Key cryptoIPCryptPFXKeygen();

        byte[] cryptoIPCryptEncrypt(byte[] in, Key key);

        byte[] cryptoIPCryptDecrypt(byte[] in, Key key);

        byte[] cryptoIPCryptNDEncrypt(byte[] in, byte[] tweak, Key key);

        byte[] cryptoIPCryptNDDecrypt(byte[] in, Key key);

        byte[] cryptoIPCryptNDXEncrypt(byte[] in, byte[] tweak, Key key);

        byte[] cryptoIPCryptNDXDecrypt(byte[] in, Key key);

        byte[] cryptoIPCryptPFXEncrypt(byte[] in, Key key);

        byte[] cryptoIPCryptPFXDecrypt(byte[] in, Key key);
    }

    final class Checker extends BaseChecker {
        private Checker() {
        }

        public static void checkBytes(byte[] bytes) {
            checkExpectedMemorySize("data length", bytes.length, BYTES);
        }

        public static void checkKey(byte[] key) {
            checkExpectedMemorySize("key length", key.length, KEYBYTES);
        }

        public static void checkNDInput(byte[] bytes) {
            checkExpectedMemorySize("input data length", bytes.length, ND_INPUTBYTES);
        }

        public static void checkNDOutput(byte[] bytes) {
            checkExpectedMemorySize("input data length", bytes.length, ND_OUTPUTBYTES);
        }

        public static void checkNDKey(byte[] key) {
            checkExpectedMemorySize("key length", key.length, ND_KEYBYTES);
        }

        public static void checkNDTweak(byte[] tweak) {
            checkExpectedMemorySize("tweak length", tweak.length, ND_TWEAKBYTES);
        }

        public static void checkNDXInput(byte[] bytes) {
            checkExpectedMemorySize("input data length", bytes.length, NDX_INPUTBYTES);
        }

        public static void checkNDXOutput(byte[] bytes) {
            checkExpectedMemorySize("input data length", bytes.length, NDX_OUTPUTBYTES);
        }

        public static void checkNDXKey(byte[] key) {
            checkExpectedMemorySize("key length", key.length, NDX_KEYBYTES);
        }

        public static void checkNDXTweak(byte[] tweak) {
            checkExpectedMemorySize("tweak length", tweak.length, NDX_TWEAKBYTES);
        }

        public static void checkPFXBytes(byte[] bytes) {
            checkExpectedMemorySize("data length", bytes.length, PFX_BYTES);
        }

        public static void checkPFXKey(byte[] key) {
            checkExpectedMemorySize("key length", key.length, PFX_KEYBYTES);
        }
    }
}
