"""Negacyclic NTT model used to derive the twiddle tables for the Solidity verifiers.

Forward: Cooley-Tukey, natural order in, bit-reversed order out.
Inverse: Gentleman-Sande, bit-reversed in, natural out, scaled by n^-1 separately.
zetas[k] = psi^brv(k) for k = 1..n-1, psi a primitive 2n-th root of unity mod q.
"""


def brv(x, bits):
    return int(format(x, f"0{bits}b")[::-1], 2)


def find_psi(q, n):
    for g in range(2, q):
        psi = pow(g, (q - 1) // (2 * n), q)
        if pow(psi, n, q) == q - 1:
            return psi
    raise ValueError


def tables(q, n, psi=None):
    bits = n.bit_length() - 1
    psi = psi or find_psi(q, n)
    assert pow(psi, n, q) == q - 1
    z = [pow(psi, brv(k, bits), q) for k in range(n)]
    zi = [pow(x, -1, q) for x in z]
    return psi, z, zi


def ntt(a, q, z):
    a = list(a); n = len(a); k = 0; ln = n // 2
    while ln >= 1:
        for start in range(0, n, 2 * ln):
            k += 1; w = z[k]
            for j in range(start, start + ln):
                t = w * a[j + ln] % q
                a[j + ln] = (a[j] - t) % q; a[j] = (a[j] + t) % q
        ln //= 2
    return a


def intt(a, q, zi):
    a = list(a); n = len(a); ln = 1
    while ln < n:
        for start in range(0, n, 2 * ln):
            w = zi[n // (2 * ln) + start // (2 * ln)]  # undo the CT butterfly of the same group
            for j in range(start, start + ln):
                x, y = a[j], a[j + ln]
                a[j] = (x + y) % q; a[j + ln] = (x - y) * w % q
        ln *= 2
    ninv = pow(n, -1, q)
    return [x * ninv % q for x in a]


def negacyclic_mul(a, b, q):
    n = len(a); r = [0] * n
    for i in range(n):
        for j in range(n):
            if i + j < n: r[i + j] += a[i] * b[j]
            else: r[i + j - n] -= a[i] * b[j]
    return [x % q for x in r]


if __name__ == "__main__":
    import random
    for q, n in ((12289, 512), (8380417, 256)):
        psi, z, zi = tables(q, n)
        a = [random.randrange(q) for _ in range(n)]; b = [random.randrange(q) for _ in range(n)]
        p = intt([x * y % q for x, y in zip(ntt(a, q, z), ntt(b, q, z))], q, zi)
        assert p == negacyclic_mul(a, b, q)
        assert intt(ntt(a, q, z), q, zi) == a
        print(q, n, "psi", psi, "ok")
