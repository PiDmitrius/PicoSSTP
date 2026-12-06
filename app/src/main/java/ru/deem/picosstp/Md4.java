package ru.deem.picosstp;

/** MD4 message digest, RFC 1320. Required by MS-CHAPv2 and absent from the Android JCA. */
final class Md4 {
    private Md4() {
    }

    static byte[] digest(byte[] message) {
        long bitLength = (long) message.length * 8;
        int paddedLength = ((message.length + 8) / 64 + 1) * 64;
        byte[] block = new byte[paddedLength];
        System.arraycopy(message, 0, block, 0, message.length);
        block[message.length] = (byte) 0x80;
        for (int i = 0; i < 8; i++) {
            block[paddedLength - 8 + i] = (byte) (bitLength >>> (8 * i));
        }

        int a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
        int[] x = new int[16];
        for (int offset = 0; offset < paddedLength; offset += 64) {
            for (int i = 0; i < 16; i++) {
                int p = offset + 4 * i;
                x[i] = (block[p] & 0xff) | (block[p + 1] & 0xff) << 8
                        | (block[p + 2] & 0xff) << 16 | (block[p + 3] & 0xff) << 24;
            }
            int aa = a, bb = b, cc = c, dd = d;

            for (int i = 0; i < 16; i += 4) {
                a = round1(a, b, c, d, x[i], 3);
                d = round1(d, a, b, c, x[i + 1], 7);
                c = round1(c, d, a, b, x[i + 2], 11);
                b = round1(b, c, d, a, x[i + 3], 19);
            }
            for (int i = 0; i < 4; i++) {
                a = round2(a, b, c, d, x[i], 3);
                d = round2(d, a, b, c, x[i + 4], 5);
                c = round2(c, d, a, b, x[i + 8], 9);
                b = round2(b, c, d, a, x[i + 12], 13);
            }
            int[] order = {0, 2, 1, 3};
            for (int i : order) {
                a = round3(a, b, c, d, x[i], 3);
                d = round3(d, a, b, c, x[i + 8], 9);
                c = round3(c, d, a, b, x[i + 4], 11);
                b = round3(b, c, d, a, x[i + 12], 15);
            }

            a += aa;
            b += bb;
            c += cc;
            d += dd;
        }

        java.util.Arrays.fill(block, (byte) 0);
        java.util.Arrays.fill(x, 0);
        byte[] out = new byte[16];
        int[] state = {a, b, c, d};
        for (int i = 0; i < 16; i++) {
            out[i] = (byte) (state[i / 4] >>> (8 * (i % 4)));
        }
        return out;
    }

    private static int round1(int a, int b, int c, int d, int x, int s) {
        return Integer.rotateLeft(a + ((b & c) | (~b & d)) + x, s);
    }

    private static int round2(int a, int b, int c, int d, int x, int s) {
        return Integer.rotateLeft(a + ((b & c) | (b & d) | (c & d)) + x + 0x5a827999, s);
    }

    private static int round3(int a, int b, int c, int d, int x, int s) {
        return Integer.rotateLeft(a + (b ^ c ^ d) + x + 0x6ed9eba1, s);
    }
}
