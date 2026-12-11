"""Pure-Python Keccak-f[1600] model with the exact lane layout used by the Yul generator.

Lane A[x,y] lives at index x + 5*y. Used to (1) check the tables against hashlib
and (2) emit the Solidity/Yul round body in gen_keccak.py.
"""
import hashlib

MASK = (1 << 64) - 1
ROT = [  # ROT[x][y]
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]


def rotl(v, n):
    return ((v << n) | (v >> (64 - n))) & MASK if n else v


def keccak_f(A):
    for rnd in range(24):
        C = [A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20] for x in range(5)]
        D = [C[(x - 1) % 5] ^ rotl(C[(x + 1) % 5], 1) for x in range(5)]
        A = [A[i] ^ D[i % 5] for i in range(25)]
        B = [0] * 25
        for x in range(5):
            for y in range(5):
                B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(A[x + 5 * y], ROT[x][y])
        A = [B[i] ^ ((~B[(i % 5 + 1) % 5 + 5 * (i // 5)]) & B[(i % 5 + 2) % 5 + 5 * (i // 5)]) for i in range(25)]
        A[0] ^= RC[rnd]
    return A


def shake(data, rate, outlen, pad=0x1F):
    A = [0] * 25
    buf = bytearray(data) + bytes([pad])
    while len(buf) % rate:
        buf.append(0)
    buf[-1] |= 0x80
    for off in range(0, len(buf), rate):
        for i in range(rate // 8):
            A[i] ^= int.from_bytes(buf[off + 8 * i: off + 8 * i + 8], "little")
        A = keccak_f(A)
    out = bytearray()
    while True:
        for i in range(rate // 8):
            out += A[i].to_bytes(8, "little")
        if len(out) >= outlen:
            return bytes(out[:outlen])
        A = keccak_f(A)


if __name__ == "__main__":
    for n in (0, 1, 135, 136, 137, 300):
        d = bytes(range(256))[:n] * 1
        assert shake(d, 136, 300) == hashlib.shake_256(d).digest(300)
        assert shake(d, 168, 400) == hashlib.shake_128(d).digest(400)
        assert shake(d, 136, 32, pad=0x06) == hashlib.sha3_256(d).digest()
    print("keccak model OK")
