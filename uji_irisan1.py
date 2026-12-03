"""Irisan 1: primitif RSA + CRT + pembangkitan kunci.
Jangkar: contoh klasik buku teks p=61, q=53."""
import math

from rsaku import KunciPrivat, KunciPublik, buat_kunci, i2osp, \
    os2ip, rsadp, rsaep

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


cek(os2ip(b"\x01\x00") == 256 and i2osp(256, 2) == b"\x01\x00",
    "OS2IP/I2OSP timbal-balik")
try:
    i2osp(256, 1)
    cek(False, "I2OSP meluap harus ditolak")
except Exception:
    cek(True, "I2OSP meluap ditolak")

# Contoh klasik: p=61, q=53 -> n=3233, e=17, d=2753.
pub = KunciPublik(3233, 17)
priv = KunciPrivat(3233, 17, 2753, 61, 53, 2753 % 60, 2753 % 52,
                   pow(53, -1, 61))
cek(rsaep(pub, 65) == 2790, "enkripsi klasik 65 -> 2790")
cek(rsadp(priv, 2790) == 65, "dekripsi CRT 2790 -> 65")
cek(priv.dp == 53 and priv.dq == 49 and priv.qinv == 38,
    "parameter CRT klasik: dP=53 dQ=49 qInv=38")

# Kunci bangkitan sendiri: sifat-sifat kunci yang sah.
k1 = buat_kunci(512)
cek(k1.p * k1.q == k1.n, "p*q == n pada kunci bangkitan")
lam = math.lcm(k1.p - 1, k1.q - 1)
cek((k1.e * k1.d) % lam == 1, "e*d = 1 (mod lambda(n))")
pub1 = k1.publik()
for m in (0, 1, 42, k1.n - 1):
    assert rsadp(k1, rsaep(pub1, m)) == m
cek(True, "putaran enkripsi/dekripsi kunci 512-bit")
# Jalur non-CRT (tanpa p/q) harus memberi hasil sama.
polos = KunciPrivat(k1.n, k1.e, k1.d)
cek(rsadp(polos, rsaep(pub1, 12345)) == 12345,
    "dekripsi tanpa CRT konsisten")

print(f"IRISAN 1 LULUS: {lulus} cek")
