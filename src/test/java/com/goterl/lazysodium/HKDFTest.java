package com.goterl.lazysodium;

import com.goterl.lazysodium.exceptions.SodiumException;
import com.goterl.lazysodium.interfaces.HKDF;
import com.goterl.lazysodium.utils.Key;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class HKDFTest extends BaseTest {
    // test vectors (see https://www.rfc-editor.org/info/rfc5869/#appendix-A)
    private static final String TEST_IKM_HEX = "0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B";
    private static final String TEST_SALT_HEX = "000102030405060708090A0B0C";
    private static final String TEST_CTX_HEX = "F0F1F2F3F4F5F6F7F8F9";
    private static final String TEST_PRK_256_HEX = "077709362C2E32DF0DDC3F0DC47BBA6390B6C73BB50F9C3122EC844AD7C2B3E5";
    private static final String TEST_PRK_256_NO_SALT_HEX = "19EF24A32C717B167F33A91D6F648BDF96596776AFDB6377AC434C1C293CCB04";
    private static final String TEST_OKM_256_HEX = "3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865";
    private static final String TEST_OKM_256_NO_INFO_HEX = "8DA4E775A563C18F715F802A063C5A31B8A11F5C5EE1879EC3454E5F3C738D2D9D201395FAA4B61A96C8";

    private static final String TEST_PRK_512_HEX = "665799823737DED04A88E47E54A5890BB2C3D247C7A4254A8E61350723590A26C36238127D8661B88CF80EF802D57E2F7CEBCF1E00E083848BE19929C61B4237";
    private static final String TEST_PRK_512_NO_SALT_HEX = "FD200C4987AC491313BD4A2A13287121247239E11C9EF82802044B66EF357E5B194498D0682611382348572A7B1611DE54764094286320578A863F36562B0DF6";
    private static final String TEST_OKM_512_HEX = "832390086CDA71FB47625BB5CEB168E4C8E26A1A16ED34D9FC7FE92C1481579338DA362CB8D9F925D7CBCCE0DFF7098769CF15959867D571C1715450CB530137";
    private static final String TEST_OKM_512_NO_INFO_HEX = "F5FA02B18298A72A8C23898A8703472C6EB179DC204C03425C970E3B164BF90FFF22D04836D0E2343BACC4E7CB6045FAAA698E0E3B3EB91331306DEF1DB8319E";

    private byte[] TEST_IKM;
    private byte[] TEST_SALT;
    private byte[] TEST_CTX;
    private byte[] TEST_PRK_256;
    private byte[] TEST_PRK_256_NO_SALT;
    private byte[] TEST_PRK_512;
    private byte[] TEST_PRK_512_NO_SALT;

    private HKDF.Lazy hkdfLazy;
    private HKDF.Native hkdfNative;

    @BeforeAll
    public void before() {
        hkdfLazy = lazySodium;
        hkdfNative = lazySodium;

        TEST_IKM = lazySodium.sodiumHex2Bin(TEST_IKM_HEX);
        TEST_SALT = lazySodium.sodiumHex2Bin(TEST_SALT_HEX);
        TEST_CTX = lazySodium.sodiumHex2Bin(TEST_CTX_HEX);
        TEST_PRK_256 = lazySodium.sodiumHex2Bin(TEST_PRK_256_HEX);
        TEST_PRK_256_NO_SALT = lazySodium.sodiumHex2Bin(TEST_PRK_256_NO_SALT_HEX);
        TEST_PRK_512 = lazySodium.sodiumHex2Bin(TEST_PRK_512_HEX);
        TEST_PRK_512_NO_SALT = lazySodium.sodiumHex2Bin(TEST_PRK_512_NO_SALT_HEX);
    }

    @Test
    public void keygen256Native() {
        final byte[] prk = new byte[HKDF.HKDF_SHA256_KEYBYTES];
        hkdfNative.cryptoKdfHkdfSha256Keygen(prk);
        assertFalse(allZeroes(prk));
    }

    @Test
    public void keygen256NativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha256Keygen(new byte[HKDF.HKDF_SHA256_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha256Keygen(new byte[HKDF.HKDF_SHA256_KEYBYTES + 1]));
    }

    @Test
    public void keygen256Lazy() {
        final Key prk = hkdfLazy.cryptoKdfHkdfSha256Keygen();
        assertNotNull(prk);
        assertFalse(allZeroes(prk.getAsBytes()));
    }

    @Test
    public void keygen512Native() {
        final byte[] prk = new byte[HKDF.HKDF_SHA512_KEYBYTES];
        hkdfNative.cryptoKdfHkdfSha512Keygen(prk);
        assertFalse(allZeroes(prk));
    }

    @Test
    public void keygen512NativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha512Keygen(new byte[HKDF.HKDF_SHA512_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha512Keygen(new byte[HKDF.HKDF_SHA512_KEYBYTES + 1]));
    }

    @Test
    public void keygen512Lazy() {
        final Key prk = hkdfLazy.cryptoKdfHkdfSha512Keygen();
        assertNotNull(prk);
        assertFalse(allZeroes(prk.getAsBytes()));
    }

    @Test
    public void extract256Native() {
        final byte[] prk = new byte[HKDF.HKDF_SHA256_KEYBYTES];
        assertTrue(hkdfNative.cryptoKdfHkdfSha256Extract(prk, TEST_SALT, TEST_IKM));
        assertEquals(TEST_PRK_256_HEX, lazySodium.sodiumBin2Hex(prk));
    }

    @Test
    public void extract256NativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha256Extract(new byte[HKDF.HKDF_SHA256_KEYBYTES - 1], TEST_SALT, TEST_IKM));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha256Extract(new byte[HKDF.HKDF_SHA256_KEYBYTES + 1], TEST_SALT, TEST_IKM));
    }

    @Test
    public void extract256Lazy() throws SodiumException {
        final Key prk = hkdfLazy.cryptoKdfHkdfSha256Extract(null, TEST_IKM);
        assertNotNull(prk);
        assertEquals(TEST_PRK_256_NO_SALT_HEX, prk.getAsHexString());
    }

    @Test
    public void expand256Native() {
        final byte[] out = new byte[TEST_OKM_256_HEX.length() / 2];
        assertTrue(hkdfNative.cryptoKdfHkdfSha256Expand(out, TEST_CTX, TEST_PRK_256));
        assertEquals(TEST_OKM_256_HEX, lazySodium.sodiumBin2Hex(out));
    }

    @Test
    public void expand256NativeChecks() {
        final byte[] out = new byte[0];
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha256Expand(out, TEST_CTX, new byte[HKDF.HKDF_SHA256_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha256Expand(out, TEST_CTX, new byte[HKDF.HKDF_SHA256_KEYBYTES + 1]));
    }

    @Test
    public void expand256Lazy() throws SodiumException {
        final Key okm = hkdfLazy.cryptoKdfHkdfSha256Expand("", Key.fromBytes(TEST_PRK_256_NO_SALT), TEST_OKM_256_HEX.length() / 2);
        assertNotNull(okm);
        assertEquals(TEST_OKM_256_NO_INFO_HEX, okm.getAsHexString());
    }

    @Test
    public void extract256StreamingNative() {
        final HKDF.Sha256State state = new HKDF.Sha256State();
        assertTrue(hkdfNative.cryptoKdfHkdfSha256ExtractInit(state, TEST_SALT));
        for (int ofs = 0, chunkLength = 1; ofs < TEST_IKM.length; ofs += chunkLength, chunkLength += 3) {
            assertTrue(hkdfNative.cryptoKdfHkdfSha256ExtractUpdate(state, Arrays.copyOfRange(TEST_IKM, ofs, Math.min(ofs + chunkLength, TEST_IKM.length))));
        }
        final byte[] prk = new byte[HKDF.HKDF_SHA256_KEYBYTES];
        assertTrue(hkdfNative.cryptoKdfHkdfSha256ExtractFinal(state, prk));
        assertEquals(TEST_PRK_256_HEX, lazySodium.sodiumBin2Hex(prk));
    }

    @Test
    public void extract256StreamingNativeChecks() {
        final HKDF.Sha256State state = new HKDF.Sha256State();
        assertTrue(hkdfNative.cryptoKdfHkdfSha256ExtractInit(state, TEST_SALT));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha256ExtractFinal(state, new byte[HKDF.HKDF_SHA256_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha256ExtractFinal(state, new byte[HKDF.HKDF_SHA256_KEYBYTES + 1]));
    }

    @Test
    public void extract256StreamingLazy() throws SodiumException {
        final HKDF.Sha256State state = new HKDF.Sha256State();
        assertTrue(hkdfNative.cryptoKdfHkdfSha256ExtractInit(state, null));
        for (int ofs = 0, chunkLength = 1; ofs < TEST_IKM.length; ofs += chunkLength, chunkLength += 3) {
            assertTrue(hkdfNative.cryptoKdfHkdfSha256ExtractUpdate(state, Arrays.copyOfRange(TEST_IKM, ofs, Math.min(ofs + chunkLength, TEST_IKM.length))));
        }
        final Key prk = hkdfLazy.cryptoKdfHkdfSha256ExtractFinal(state);
        assertNotNull(prk);
        assertEquals(TEST_PRK_256_NO_SALT_HEX, prk.getAsHexString());
    }

    @Test
    public void extract512Native() {
        final byte[] prk = new byte[HKDF.HKDF_SHA512_KEYBYTES];
        assertTrue(hkdfNative.cryptoKdfHkdfSha512Extract(prk, TEST_SALT, TEST_IKM));
        assertEquals(TEST_PRK_512_HEX, lazySodium.sodiumBin2Hex(prk));
    }

    @Test
    public void extract512NativeChecks() {
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha512Extract(new byte[HKDF.HKDF_SHA512_KEYBYTES - 1], TEST_SALT, TEST_IKM));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha512Extract(new byte[HKDF.HKDF_SHA512_KEYBYTES + 1], TEST_SALT, TEST_IKM));
    }

    @Test
    public void extract512Lazy() throws SodiumException {
        final Key prk = hkdfLazy.cryptoKdfHkdfSha512Extract(null, TEST_IKM);
        assertNotNull(prk);
        assertEquals(TEST_PRK_512_NO_SALT_HEX, prk.getAsHexString());
    }

    @Test
    public void expand512Native() {
        final byte[] out = new byte[TEST_OKM_512_HEX.length() / 2];
        assertTrue(hkdfNative.cryptoKdfHkdfSha512Expand(out, TEST_CTX, TEST_PRK_512));
        assertEquals(TEST_OKM_512_HEX, lazySodium.sodiumBin2Hex(out));
    }

    @Test
    public void expand512NativeChecks() {
        final byte[] out = new byte[0];
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha512Expand(out, TEST_CTX, new byte[HKDF.HKDF_SHA512_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha512Expand(out, TEST_CTX, new byte[HKDF.HKDF_SHA512_KEYBYTES + 1]));
    }

    @Test
    public void expand512Lazy() throws SodiumException {
        final Key okm = hkdfLazy.cryptoKdfHkdfSha512Expand("", Key.fromBytes(TEST_PRK_512_NO_SALT), TEST_OKM_512_HEX.length() / 2);
        assertNotNull(okm);
        assertEquals(TEST_OKM_512_NO_INFO_HEX, okm.getAsHexString());
    }

    @Test
    public void extract512StreamingNative() {
        final HKDF.Sha512State state = new HKDF.Sha512State();
        assertTrue(hkdfNative.cryptoKdfHkdfSha512ExtractInit(state, TEST_SALT));
        for (int ofs = 0, chunkLength = 1; ofs < TEST_IKM.length; ofs += chunkLength, chunkLength += 3) {
            assertTrue(hkdfNative.cryptoKdfHkdfSha512ExtractUpdate(state, Arrays.copyOfRange(TEST_IKM, ofs, Math.min(ofs + chunkLength, TEST_IKM.length))));
        }
        final byte[] prk = new byte[HKDF.HKDF_SHA512_KEYBYTES];
        assertTrue(hkdfNative.cryptoKdfHkdfSha512ExtractFinal(state, prk));
        assertEquals(TEST_PRK_512_HEX, lazySodium.sodiumBin2Hex(prk));
    }

    @Test
    public void extract512StreamingNativeChecks() {
        final HKDF.Sha512State state = new HKDF.Sha512State();
        assertTrue(hkdfNative.cryptoKdfHkdfSha512ExtractInit(state, TEST_SALT));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha512ExtractFinal(state, new byte[HKDF.HKDF_SHA512_KEYBYTES - 1]));
        assertThrows(IllegalArgumentException.class, () -> hkdfNative.cryptoKdfHkdfSha512ExtractFinal(state, new byte[HKDF.HKDF_SHA512_KEYBYTES + 1]));
    }

    @Test
    public void extract512StreamingLazy() throws SodiumException {
        final HKDF.Sha512State state = new HKDF.Sha512State();
        assertTrue(hkdfNative.cryptoKdfHkdfSha512ExtractInit(state, null));
        for (int ofs = 0, chunkLength = 1; ofs < TEST_IKM.length; ofs += chunkLength, chunkLength += 3) {
            assertTrue(hkdfNative.cryptoKdfHkdfSha512ExtractUpdate(state, Arrays.copyOfRange(TEST_IKM, ofs, Math.min(ofs + chunkLength, TEST_IKM.length))));
        }
        final Key prk = hkdfLazy.cryptoKdfHkdfSha512ExtractFinal(state);
        assertNotNull(prk);
        assertEquals(TEST_PRK_512_NO_SALT_HEX, prk.getAsHexString());
    }
}
