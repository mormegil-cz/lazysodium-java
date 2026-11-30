package com.goterl.lazysodium;

import com.goterl.lazysodium.exceptions.SodiumException;
import com.goterl.lazysodium.interfaces.KeyEncapsulation;
import com.goterl.lazysodium.interfaces.KeyExchange;
import com.goterl.lazysodium.utils.EncapsulatedKey;
import com.goterl.lazysodium.utils.Key;
import com.goterl.lazysodium.utils.KeyPair;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class KeyEncapsulationTest extends BaseTest {
    private KeyEncapsulation.Native keyEncapsulationNative;
    private KeyEncapsulation.Lazy keyEncapsulationLazy;

    @BeforeAll
    public void before() {
        keyEncapsulationNative = lazySodium;
        keyEncapsulationLazy = lazySodium;
    }

    @Test
    public void keygenLazy() throws SodiumException {
        assertNotNull(keyEncapsulationLazy.cryptoKemKeypair());
    }

    @Test
    public void keygenLazyDeterministic() throws SodiumException {
        byte[] seed = lazySodium.randomBytesBuf(KeyExchange.SEEDBYTES);
        final KeyPair keyPair1 = keyEncapsulationLazy.cryptoKemKeypair(seed);
        final KeyPair keyPair2 = keyEncapsulationLazy.cryptoKemKeypair(seed);

        assertEquals(keyPair1.getPublicKey().getAsHexString(), keyPair2.getPublicKey().getAsHexString());
        assertEquals(keyPair1.getSecretKey().getAsHexString(), keyPair2.getSecretKey().getAsHexString());
    }

    @Test
    public void keygenChecks() {
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES - 1], new byte[KeyEncapsulation.SECRETKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES + 1], new byte[KeyEncapsulation.SECRETKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES + 1]));
    }

    @Test
    public void keygenNativeDeterministic() {
        byte[] seed = lazySodium.randomBytesBuf(KeyExchange.SEEDBYTES);
        byte[] publicKey1 = lazySodium.randomBytesBuf(KeyEncapsulation.PUBLICKEYBYTES);
        byte[] secretKey1 = lazySodium.randomBytesBuf(KeyEncapsulation.SECRETKEYBYTES);
        assertTrue(keyEncapsulationNative.cryptoKemSeedKeypair(publicKey1, secretKey1, seed));
        byte[] publicKey2 = lazySodium.randomBytesBuf(KeyEncapsulation.PUBLICKEYBYTES);
        byte[] secretKey2 = lazySodium.randomBytesBuf(KeyEncapsulation.SECRETKEYBYTES);
        assertTrue(keyEncapsulationNative.cryptoKemSeedKeypair(publicKey2, secretKey2, seed));

        assertArrayEquals(publicKey1, publicKey2);
        assertArrayEquals(secretKey1, secretKey2);
    }

    @Test
    public void keygenNativeDeterministicChecks() {
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemSeedKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES - 1], new byte[KeyEncapsulation.SECRETKEYBYTES], new byte[KeyEncapsulation.SEEDBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemSeedKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES + 1], new byte[KeyEncapsulation.SECRETKEYBYTES], new byte[KeyEncapsulation.SEEDBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemSeedKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES - 1], new byte[KeyEncapsulation.SEEDBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemSeedKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES + 1], new byte[KeyEncapsulation.SEEDBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemSeedKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES], new byte[KeyEncapsulation.SEEDBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemSeedKeypair(new byte[KeyEncapsulation.PUBLICKEYBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES], new byte[KeyEncapsulation.SEEDBYTES + 1]));
    }

    @Test
    public void keygenLazyDeterministicChecks() {
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationLazy.cryptoKemKeypair(new byte[KeyEncapsulation.SEEDBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationLazy.cryptoKemKeypair(new byte[KeyEncapsulation.SEEDBYTES + 1]));
    }

    @Test
    public void encDecNative() {
        byte[] publicKey = new byte[KeyEncapsulation.PUBLICKEYBYTES];
        byte[] secretKey = new byte[KeyEncapsulation.SECRETKEYBYTES];
        assertTrue(keyEncapsulationNative.cryptoKemKeypair(publicKey, secretKey));

        byte[] cipherText = new byte[KeyEncapsulation.CIPHERTEXTBYTES];
        byte[] sharedSecretSender = lazySodium.randomBytesBuf(KeyEncapsulation.SHAREDSECRETBYTES);
        assertTrue(keyEncapsulationNative.cryptoKemEnc(cipherText, sharedSecretSender, publicKey));

        byte[] sharedSecretReceiver = lazySodium.randomBytesBuf(KeyEncapsulation.SHAREDSECRETBYTES);
        assertTrue(keyEncapsulationNative.cryptoKemDec(sharedSecretReceiver, cipherText, secretKey));

        assertArrayEquals(sharedSecretSender, sharedSecretReceiver);
    }

    @Test
    public void encChecksNative() {
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemEnc(new byte[KeyEncapsulation.CIPHERTEXTBYTES - 1], new byte[KeyEncapsulation.SHAREDSECRETBYTES], new byte[KeyEncapsulation.PUBLICKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemEnc(new byte[KeyEncapsulation.CIPHERTEXTBYTES + 1], new byte[KeyEncapsulation.SHAREDSECRETBYTES], new byte[KeyEncapsulation.PUBLICKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemEnc(new byte[KeyEncapsulation.CIPHERTEXTBYTES], new byte[KeyEncapsulation.SHAREDSECRETBYTES - 1], new byte[KeyEncapsulation.PUBLICKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemEnc(new byte[KeyEncapsulation.CIPHERTEXTBYTES], new byte[KeyEncapsulation.SHAREDSECRETBYTES + 1], new byte[KeyEncapsulation.PUBLICKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemEnc(new byte[KeyEncapsulation.CIPHERTEXTBYTES], new byte[KeyEncapsulation.SHAREDSECRETBYTES], new byte[KeyEncapsulation.PUBLICKEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemEnc(new byte[KeyEncapsulation.CIPHERTEXTBYTES], new byte[KeyEncapsulation.SHAREDSECRETBYTES], new byte[KeyEncapsulation.PUBLICKEYBYTES + 1]));
    }

    @Test
    public void decChecksNative() {
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemDec(new byte[KeyEncapsulation.SHAREDSECRETBYTES - 1], new byte[KeyEncapsulation.CIPHERTEXTBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemDec(new byte[KeyEncapsulation.SHAREDSECRETBYTES + 1], new byte[KeyEncapsulation.CIPHERTEXTBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemDec(new byte[KeyEncapsulation.SHAREDSECRETBYTES], new byte[KeyEncapsulation.CIPHERTEXTBYTES - 1], new byte[KeyEncapsulation.SECRETKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemDec(new byte[KeyEncapsulation.SHAREDSECRETBYTES], new byte[KeyEncapsulation.CIPHERTEXTBYTES + 1], new byte[KeyEncapsulation.SECRETKEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemDec(new byte[KeyEncapsulation.SHAREDSECRETBYTES], new byte[KeyEncapsulation.CIPHERTEXTBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> keyEncapsulationNative.cryptoKemDec(new byte[KeyEncapsulation.SHAREDSECRETBYTES], new byte[KeyEncapsulation.CIPHERTEXTBYTES], new byte[KeyEncapsulation.SECRETKEYBYTES + 1]));
    }

    @Test
    public void encDecLazy() throws SodiumException {
        final KeyPair keyPair = keyEncapsulationLazy.cryptoKemKeypair();

        final EncapsulatedKey encapsulatedKey = keyEncapsulationLazy.cryptoKemEnc(keyPair.getPublicKey());
        final Key receivedSharedSecret = keyEncapsulationLazy.cryptoKemDec(encapsulatedKey.getCipherText(), keyPair.getSecretKey());

        assertEquals(encapsulatedKey.getSharedSecret().getAsHexString(), receivedSharedSecret.getAsHexString());
    }

    @Test
    public void encLazyFailure() {
        assertThrows(SodiumException.class, () -> keyEncapsulationLazy.cryptoKemEnc(Key.fromBytes(new byte[KeyEncapsulation.PUBLICKEYBYTES])));
    }

    @Test
    public void decLazyFailure() {
        assertThrows(SodiumException.class, () -> keyEncapsulationLazy.cryptoKemDec(new byte[KeyEncapsulation.CIPHERTEXTBYTES], Key.fromBytes(new byte[KeyEncapsulation.SECRETKEYBYTES])));
    }
}
