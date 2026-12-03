"""Irisan 2: RSAES/RSASSA PKCS#1 v1.5 — diferensial dua
arah melawan cryptography (kunci tetap 1024-bit)."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, \
    rsa

import rsaku
from rsaku import KunciPrivat, dekripsi_v15, enkripsi_v15, \
    tanda_v15, verifikasi_v15
from uji_bersama import D, DP, DQ, E, N, P, Q, QINV

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


priv = KunciPrivat(N, E, D, P, Q, DP, DQ, QINV)
pub = priv.publik()
ref_priv = rsa.RSAPrivateNumbers(
    P, Q, D, DP, DQ, QINV,
    rsa.RSAPublicNumbers(E, N)).private_key()
ref_pub = ref_priv.public_key()

pesan = b"RSA v1.5 dari nol, diuji dua arah."
# Enkripsi acak: yang dibandingkan adalah putarannya.
c_milikku = enkripsi_v15(pub, pesan)
cek(ref_priv.decrypt(c_milikku, padding.PKCS1v15()) == pesan,
    "enkripsi v1.5-ku terbaca cryptography")
c_ref = ref_pub.encrypt(pesan, padding.PKCS1v15())
cek(dekripsi_v15(priv, c_ref) == pesan,
    "enkripsi v1.5 cryptography terbaca olehku")

# Tanda tangan v1.5 deterministik: harus byte-identik.
t_milikku = tanda_v15(priv, pesan)
t_ref = ref_priv.sign(pesan, padding.PKCS1v15(), hashes.SHA256())
cek(t_milikku == t_ref,
    "tanda tangan v1.5 byte-identik dgn cryptography")
cek(verifikasi_v15(pub, pesan, t_ref),
    "verifikasi-ku menerima tanda tangan cryptography")
try:
    ref_pub.verify(t_milikku, pesan, padding.PKCS1v15(),
                   hashes.SHA256())
    cek(True, "cryptography menerima tanda tanganku")
except InvalidSignature:
    cek(False, "cryptography menerima tanda tanganku")

cek(not verifikasi_v15(pub, pesan + b"!", t_milikku),
    "pesan berubah -> verifikasi gagal")
rusak = bytearray(t_milikku)
rusak[10] ^= 1
cek(not verifikasi_v15(pub, pesan, bytes(rusak)),
    "tanda tangan rusak 1 bit -> gagal")

print(f"IRISAN 2 LULUS: {lulus} cek")
