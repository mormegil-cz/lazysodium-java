package com.goterl.lazysodium;

import com.goterl.lazysodium.exceptions.SodiumException;
import com.goterl.lazysodium.interfaces.IPCrypt;
import com.goterl.lazysodium.utils.Key;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.FieldSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Arrays;
import java.util.Base64;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class IPCryptTest extends BaseTest {
    private static final String[] TEST_IP_ADDRESSES = {"127.0.0.1", "::1", "::", "198.51.100.161", "2001:db8:1945:f2ff:54fa:b73:12d9:2d90", "3fff:779:97a2:2b41:7139:6d2f:29e5:149"};
    private static final String[] ND_TWEAKS = {"AAAAAAAAAAA=", "1234567890a=", "nmoRnvIrZDc="};
    private static final String[] NDX_TWEAKS = {"AAAAAAAAAAAAAAAAAAAAAA==", "1234567890abcdefghijkl==", "kfFNQ-ruGcaVhRfA1NQZ8g=="};

    private static final Base64.Decoder BASE64_DECODER = Base64.getUrlDecoder();

    private IPCrypt.Native ipCryptNative;
    private IPCrypt.Lazy ipCryptLazy;

    private static Stream<Arguments> ipAddressesWithNDTweaks() {
        return Arrays.stream(ND_TWEAKS)
                .flatMap(tweak -> Arrays.stream(TEST_IP_ADDRESSES).map(ipAddress -> Arguments.of(ipAddress, tweak)));
    }

    private static Stream<Arguments> ipAddressesWithNDXTweaks() {
        return Arrays.stream(NDX_TWEAKS)
                .flatMap(tweak -> Arrays.stream(TEST_IP_ADDRESSES).map(ipAddress -> Arguments.of(ipAddress, tweak)));
    }

    @BeforeAll
    public void before() {
        ipCryptNative = lazySodium;
        ipCryptLazy = lazySodium;
    }

    @Test
    public void keygenLazy() {
        final Key key = ipCryptLazy.cryptoIPCryptKeygen();
        assertNotNull(key);
        assertFalse(allZeroes(key.getAsBytes()));
    }

    @Test
    public void keygenNDLazy() {
        final Key key = ipCryptLazy.cryptoIPCryptNDKeygen();
        assertNotNull(key);
        assertFalse(allZeroes(key.getAsBytes()));
    }

    @Test
    public void keygenNDXLazy() {
        final Key key = ipCryptLazy.cryptoIPCryptNDXKeygen();
        assertNotNull(key);
        assertFalse(allZeroes(key.getAsBytes()));
    }

    @Test
    public void keygenPFXLazy() {
        final Key key = ipCryptLazy.cryptoIPCryptPFXKeygen();
        assertNotNull(key);
        assertFalse(allZeroes(key.getAsBytes()));
    }

    @Test
    public void keygenNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptKeygen(new byte[IPCrypt.KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptKeygen(new byte[IPCrypt.KEYBYTES + 1]));
    }

    @Test
    public void keygenNative() {
        final byte[] key = new byte[IPCrypt.KEYBYTES];
        ipCryptNative.cryptoIPCryptKeygen(key);
        assertFalse(allZeroes(key));
    }

    @Test
    public void keygenNDNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDKeygen(new byte[IPCrypt.ND_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDKeygen(new byte[IPCrypt.ND_KEYBYTES + 1]));
    }

    @Test
    public void keygenNDNative() {
        final byte[] key = new byte[IPCrypt.ND_KEYBYTES];
        ipCryptNative.cryptoIPCryptNDKeygen(key);
        assertFalse(allZeroes(key));
    }

    @Test
    public void keygenNDXNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDXKeygen(new byte[IPCrypt.NDX_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDXKeygen(new byte[IPCrypt.NDX_KEYBYTES + 1]));
    }

    @Test
    public void keygenNDXNative() {
        final byte[] key = new byte[IPCrypt.NDX_KEYBYTES];
        ipCryptNative.cryptoIPCryptNDXKeygen(key);
        assertFalse(allZeroes(key));
    }

    @Test
    public void keygenPFXNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXKeygen(new byte[IPCrypt.PFX_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXKeygen(new byte[IPCrypt.PFX_KEYBYTES + 1]));
    }

    @Test
    public void keygenPFXNative() {
        final byte[] key = new byte[IPCrypt.PFX_KEYBYTES];
        ipCryptNative.cryptoIPCryptPFXKeygen(key);
        assertFalse(allZeroes(key));
    }

    @ParameterizedTest
    @FieldSource({"TEST_IP_ADDRESSES"})
    public void encryptDecryptLazy(String ipAddress) throws SodiumException {
        final Key key = ipCryptLazy.cryptoIPCryptKeygen();
        final byte[] encrypted = ipCryptLazy.cryptoIPCryptEncrypt(lazySodium.sodiumIP2Bin(ipAddress), key);
        final byte[] decrypted = ipCryptLazy.cryptoIPCryptDecrypt(encrypted, key);
        assertEquals(ipAddress, lazySodium.sodiumBin2IP(decrypted));
    }

    @Test
    public void cryptoIPCryptEncryptLazyChecks() {
        final Key key = ipCryptLazy.cryptoIPCryptKeygen();
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptEncrypt(new byte[IPCrypt.BYTES - 1], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptEncrypt(new byte[IPCrypt.BYTES + 1], key));
    }

    @Test
    public void cryptoIPCryptDecryptLazyChecks() {
        final Key key = ipCryptLazy.cryptoIPCryptKeygen();
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptDecrypt(new byte[IPCrypt.BYTES - 1], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptDecrypt(new byte[IPCrypt.BYTES + 1], key));
    }

    @Test
    public void cryptoIPCryptEncryptNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptEncrypt(new byte[IPCrypt.BYTES - 1], new byte[IPCrypt.BYTES], new byte[IPCrypt.KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptEncrypt(new byte[IPCrypt.BYTES + 1], new byte[IPCrypt.BYTES], new byte[IPCrypt.KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptEncrypt(new byte[IPCrypt.BYTES], new byte[IPCrypt.BYTES - 1], new byte[IPCrypt.KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptEncrypt(new byte[IPCrypt.BYTES], new byte[IPCrypt.BYTES + 1], new byte[IPCrypt.KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptEncrypt(new byte[IPCrypt.BYTES], new byte[IPCrypt.BYTES], new byte[IPCrypt.KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptEncrypt(new byte[IPCrypt.BYTES], new byte[IPCrypt.BYTES], new byte[IPCrypt.KEYBYTES + 1]));
    }

    @Test
    public void cryptoIPCryptDecryptNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptDecrypt(new byte[IPCrypt.BYTES - 1], new byte[IPCrypt.BYTES], new byte[IPCrypt.KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptDecrypt(new byte[IPCrypt.BYTES + 1], new byte[IPCrypt.BYTES], new byte[IPCrypt.KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptDecrypt(new byte[IPCrypt.BYTES], new byte[IPCrypt.BYTES - 1], new byte[IPCrypt.KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptDecrypt(new byte[IPCrypt.BYTES], new byte[IPCrypt.BYTES + 1], new byte[IPCrypt.KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptDecrypt(new byte[IPCrypt.BYTES], new byte[IPCrypt.BYTES], new byte[IPCrypt.KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptDecrypt(new byte[IPCrypt.BYTES], new byte[IPCrypt.BYTES], new byte[IPCrypt.KEYBYTES + 1]));
    }

    @ParameterizedTest
    @MethodSource("ipAddressesWithNDTweaks")
    public void ndEncryptDecryptLazy(String ipAddress, String tweak) throws SodiumException {
        final Key key = ipCryptLazy.cryptoIPCryptNDKeygen();
        final byte[] encrypted = ipCryptLazy.cryptoIPCryptNDEncrypt(lazySodium.sodiumIP2Bin(ipAddress), BASE64_DECODER.decode(tweak), key);
        final byte[] decrypted = ipCryptLazy.cryptoIPCryptNDDecrypt(encrypted, key);
        assertEquals(ipAddress, lazySodium.sodiumBin2IP(decrypted));
    }

    @Test
    public void cryptoIPCryptNDEncryptLazyChecks() {
        final Key key = ipCryptLazy.cryptoIPCryptNDKeygen();
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES - 1], new byte[IPCrypt.ND_TWEAKBYTES], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES + 1], new byte[IPCrypt.ND_TWEAKBYTES], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_TWEAKBYTES - 1], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_TWEAKBYTES + 1], key));
    }

    @Test
    public void cryptoIPCryptNDDecryptLazyChecks() {
        final Key key = ipCryptLazy.cryptoIPCryptNDKeygen();
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDDecrypt(new byte[IPCrypt.ND_OUTPUTBYTES - 1], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDDecrypt(new byte[IPCrypt.ND_OUTPUTBYTES + 1], key));
    }

    @Test
    public void cryptoIPCryptNDEncryptNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES - 1], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_TWEAKBYTES], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES + 1], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_TWEAKBYTES], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES - 1], new byte[IPCrypt.ND_TWEAKBYTES], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES + 1], new byte[IPCrypt.ND_TWEAKBYTES], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_TWEAKBYTES - 1], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_TWEAKBYTES + 1], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_TWEAKBYTES], new byte[IPCrypt.ND_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDEncrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_TWEAKBYTES], new byte[IPCrypt.ND_KEYBYTES + 1]));
    }

    @Test
    public void cryptoIPCryptNDDecryptNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDDecrypt(new byte[IPCrypt.ND_INPUTBYTES - 1], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDDecrypt(new byte[IPCrypt.ND_INPUTBYTES + 1], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDDecrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES - 1], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDDecrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES + 1], new byte[IPCrypt.ND_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDDecrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptNDDecrypt(new byte[IPCrypt.ND_INPUTBYTES], new byte[IPCrypt.ND_OUTPUTBYTES], new byte[IPCrypt.ND_KEYBYTES + 1]));
    }

    @ParameterizedTest
    @MethodSource("ipAddressesWithNDXTweaks")
    public void ndxEncryptDecryptLazy(String ipAddress, String tweak) throws SodiumException {
        final Key key = ipCryptLazy.cryptoIPCryptNDXKeygen();
        final byte[] encrypted = ipCryptLazy.cryptoIPCryptNDXEncrypt(lazySodium.sodiumIP2Bin(ipAddress), BASE64_DECODER.decode(tweak), key);
        final byte[] decrypted = ipCryptLazy.cryptoIPCryptNDXDecrypt(encrypted, key);
        assertEquals(ipAddress, lazySodium.sodiumBin2IP(decrypted));
    }

    @Test
    public void cryptoIPCryptNDXEncryptLazyChecks() {
        final Key key = ipCryptLazy.cryptoIPCryptNDXKeygen();
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDXEncrypt(new byte[IPCrypt.NDX_INPUTBYTES - 1], new byte[IPCrypt.NDX_TWEAKBYTES], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDXEncrypt(new byte[IPCrypt.NDX_INPUTBYTES + 1], new byte[IPCrypt.NDX_TWEAKBYTES], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDXEncrypt(new byte[IPCrypt.NDX_INPUTBYTES], new byte[IPCrypt.NDX_TWEAKBYTES - 1], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDXEncrypt(new byte[IPCrypt.NDX_INPUTBYTES], new byte[IPCrypt.NDX_TWEAKBYTES + 1], key));
    }

    @Test
    public void cryptoIPCryptNDXDecryptLazyChecks() {
        final Key key = ipCryptLazy.cryptoIPCryptNDXKeygen();
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDDecrypt(new byte[IPCrypt.NDX_OUTPUTBYTES - 1], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptNDDecrypt(new byte[IPCrypt.NDX_OUTPUTBYTES + 1], key));
    }

    @ParameterizedTest
    @FieldSource({"TEST_IP_ADDRESSES"})
    public void pfxEncryptDecryptLazy(String ipAddress) throws SodiumException {
        final Key key = ipCryptLazy.cryptoIPCryptPFXKeygen();
        final byte[] encrypted = ipCryptLazy.cryptoIPCryptPFXEncrypt(lazySodium.sodiumIP2Bin(ipAddress), key);
        final byte[] decrypted = ipCryptLazy.cryptoIPCryptPFXDecrypt(encrypted, key);
        assertEquals(ipAddress, lazySodium.sodiumBin2IP(decrypted));
    }

    @Test
    public void cryptoIPCryptPFXEncryptLazyChecks() {
        final Key key = ipCryptLazy.cryptoIPCryptPFXKeygen();
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptPFXEncrypt(new byte[IPCrypt.PFX_BYTES - 1], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptPFXEncrypt(new byte[IPCrypt.PFX_BYTES + 1], key));
    }

    @Test
    public void cryptoIPCryptPFXDecryptLazyChecks() {
        final Key key = ipCryptLazy.cryptoIPCryptPFXKeygen();
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptPFXDecrypt(new byte[IPCrypt.BYTES - 1], key));
        assertThrows(IllegalArgumentException.class, () -> ipCryptLazy.cryptoIPCryptPFXDecrypt(new byte[IPCrypt.BYTES + 1], key));
    }

    @Test
    public void cryptoIPCryptPFXEncryptNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXEncrypt(new byte[IPCrypt.PFX_BYTES - 1], new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXEncrypt(new byte[IPCrypt.PFX_BYTES + 1], new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXEncrypt(new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_BYTES - 1], new byte[IPCrypt.PFX_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXEncrypt(new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_BYTES + 1], new byte[IPCrypt.PFX_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXEncrypt(new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXEncrypt(new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_KEYBYTES + 1]));
    }

    @Test
    public void cryptoIPCryptPFXDecryptNativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXDecrypt(new byte[IPCrypt.PFX_BYTES - 1], new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXDecrypt(new byte[IPCrypt.PFX_BYTES + 1], new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXDecrypt(new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_BYTES - 1], new byte[IPCrypt.PFX_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXDecrypt(new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_BYTES + 1], new byte[IPCrypt.PFX_KEYBYTES]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXDecrypt(new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> ipCryptNative.cryptoIPCryptPFXDecrypt(new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_BYTES], new byte[IPCrypt.PFX_KEYBYTES + 1]));
    }
}
