package com.goterl.lazysodium.interfaces;

import com.goterl.lazysodium.exceptions.SodiumException;
import com.sun.jna.Memory;
import com.sun.jna.Pointer;

import java.io.Closeable;

/**
 * Extensible output functions (XOF).
 *
 * @see <a href="https://doc.libsodium.org/doc/hashing/xof">Libsodium: Extensible output functions</a>
 */
public interface XOF {
    int SHAKE128_BLOCKBYTES = 168;
    int SHAKE128_STATEBYTES = 256;
    int SHAKE128_DOMAIN_STANDARD = 0x1F;

    int SHAKE256_BLOCKBYTES = 136;
    int SHAKE256_STATEBYTES = 256;
    int SHAKE256_DOMAIN_STANDARD = 0x1F;

    int TURBOSHAKE128_BLOCKBYTES = 168;
    int TURBOSHAKE128_STATEBYTES = 256;
    int TURBOSHAKE128_DOMAIN_STANDARD = 0x1F;

    int TURBOSHAKE256_BLOCKBYTES = 136;
    int TURBOSHAKE256_STATEBYTES = 256;
    int TURBOSHAKE256_DOMAIN_STANDARD = 0x1F;

    interface Native {
        boolean cryptoXofShake128(byte[] out, byte[] in);

        Shake128State cryptoXofShake128Init();

        Shake128State cryptoXofShake128InitWithDomain(byte domain);

        boolean cryptoXofShake128Update(Shake128State state, byte[] in);

        boolean cryptoXofShake128Squeeze(Shake128State state, byte[] out);

        boolean cryptoXofShake256(byte[] out, byte[] in);

        Shake256State cryptoXofShake256Init();

        Shake256State cryptoXofShake256InitWithDomain(byte domain);

        boolean cryptoXofShake256Update(Shake256State state, byte[] in);

        boolean cryptoXofShake256Squeeze(Shake256State state, byte[] out);

        boolean cryptoXofTurboShake128(byte[] out, byte[] in);

        TurboShake128State cryptoXofTurboShake128Init();

        TurboShake128State cryptoXofTurboShake128InitWithDomain(byte domain);

        boolean cryptoXofTurboShake128Update(TurboShake128State state, byte[] in);

        boolean cryptoXofTurboShake128Squeeze(TurboShake128State state, byte[] out);

        boolean cryptoXofTurboShake256(byte[] out, byte[] in);

        TurboShake256State cryptoXofTurboShake256Init();

        TurboShake256State cryptoXofTurboShake256InitWithDomain(byte domain);

        boolean cryptoXofTurboShake256Update(TurboShake256State state, byte[] in);

        boolean cryptoXofTurboShake256Squeeze(TurboShake256State state, byte[] out);
    }

    interface Lazy {
        byte[] cryptoXofShake128(byte[] in, int outLen) throws SodiumException;

        byte[] cryptoXofShake128Squeeze(Shake128State state, int outLen) throws SodiumException;

        byte[] cryptoXofShake256(byte[] in, int outLen) throws SodiumException;

        byte[] cryptoXofShake256Squeeze(Shake256State state, int outLen) throws SodiumException;

        byte[] cryptoXofTurboShake128(byte[] in, int outLen) throws SodiumException;

        byte[] cryptoXofTurboShake128Squeeze(TurboShake128State state, int outLen) throws SodiumException;

        byte[] cryptoXofTurboShake256(byte[] in, int outLen) throws SodiumException;

        byte[] cryptoXofTurboShake256Squeeze(TurboShake256State state, int outLen) throws SodiumException;
    }

    /**
     * State of a multi-part hashing operation. Allocates a small piece of native memory, so it is {@link Closeable},
     * as you might want to close it explicitly to free the allocated memory. (If not, it should be auto-freed by GC
     * as always.)
     */
    abstract class State implements Closeable {
        /**
         * The whole allocated native memory buffer.
         */
        private final Memory allocatedMemory;
        /**
         * The real buffer used for the state, aligned to the 64-byte boundary.
         */
        private final Memory alignedMemory;

        protected State(int size) {
            // The overprovision is needed to align the memory to 16 bytes.
            this.allocatedMemory = new Memory(size + 15);
            this.alignedMemory = allocatedMemory.align(16);
        }

        /**
         * Native pointer to the state buffer (16-byte aligned).
         */
        public Pointer getPointer() {
            return alignedMemory;
        }

        @Override
        public void close() {
            alignedMemory.close();
            allocatedMemory.close();
        }
    }

    final class Shake128State extends State {
        public Shake128State() {
            super(SHAKE128_STATEBYTES);
        }
    }

    final class Shake256State extends State {
        public Shake256State() {
            super(SHAKE256_STATEBYTES);
        }
    }

    final class TurboShake128State extends State {
        public TurboShake128State() {
            super(TURBOSHAKE128_STATEBYTES);
        }
    }

    final class TurboShake256State extends State {
        public TurboShake256State() {
            super(TURBOSHAKE256_STATEBYTES);
        }
    }
}
