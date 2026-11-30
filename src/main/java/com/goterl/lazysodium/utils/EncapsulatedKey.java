package com.goterl.lazysodium.utils;

import java.util.Arrays;
import java.util.Objects;

/**
 * Encapsulated shared secret.
 */
public class EncapsulatedKey {
    private final Key sharedSecret;
    private final byte[] cipherText;

    public EncapsulatedKey(Key sharedSecret, byte[] cipherText) {
        this.sharedSecret = sharedSecret;
        this.cipherText = cipherText;
    }

    public Key getSharedSecret() {
        return sharedSecret;
    }

    public byte[] getCipherText() {
        return cipherText;
    }

    @Override
    public boolean equals(Object o) {
        if (o == null || getClass() != o.getClass()) return false;
        EncapsulatedKey that = (EncapsulatedKey) o;
        return Objects.equals(sharedSecret, that.sharedSecret) && Objects.deepEquals(cipherText, that.cipherText);
    }

    @Override
    public int hashCode() {
        return Objects.hash(sharedSecret, Arrays.hashCode(cipherText));
    }
}
