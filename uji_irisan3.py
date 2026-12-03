"""Irisan 3: RSAES-OAEP + RSASSA-PSS — diferensial dua
arah melawan cryptography + penolakan rusak."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, \
    rsa

import rsaku
from rsaku import GalatRSA, KunciPrivat, dekripsi_oaep, \
    enkripsi_oaep, tanda_pss, verifikasi_pss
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
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)
OAEP_LABEL = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                          algorithm=hashes.SHA256(), label=b"konteks")
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                  salt_length=32)

pesan = b"OAEP dan PSS: enkode modern RSA."
c = enkripsi_oaep(pub, pesan)
cek(ref_priv.decrypt(c, OAEP) == pesan,
    "enkripsi OAEP-ku terbaca cryptography")
c_ref = ref_pub.encrypt(pesan, OAEP)
cek(dekripsi_oaep(priv, c_ref) == pesan,
    "enkripsi OAEP cryptography terbaca olehku")
c_lab = enkripsi_oaep(pub, pesan, label=b"konteks")
cek(ref_priv.decrypt(c_lab, OAEP_LABEL) == pesan,
    "OAEP berlabel cocok dua arah")
try:
    dekripsi_oaep(priv, c_lab, label=b"lain")
    cek(False, "label OAEP salah harus ditolak")
except GalatRSA:
    cek(True, "label OAEP salah ditolak")
rusak = bytearray(c)
rusak[40] ^= 1
try:
    dekripsi_oaep(priv, bytes(rusak))
    cek(False, "ciphertext OAEP rusak harus ditolak")
except GalatRSA:
    cek(True, "ciphertext OAEP rusak 1 bit ditolak")

t = tanda_pss(priv, pesan)
try:
    ref_pub.verify(t, pesan, PSS, hashes.SHA256())
    cek(True, "cryptography menerima tanda tangan PSS-ku")
except InvalidSignature:
    cek(False, "cryptography menerima tanda tangan PSS-ku")
t_ref = ref_priv.sign(pesan, PSS, hashes.SHA256())
cek(verifikasi_pss(pub, pesan, t_ref),
    "verifikasi PSS-ku menerima cryptography")
cek(verifikasi_pss(pub, pesan, t), "PSS putaran sendiri")
cek(not verifikasi_pss(pub, pesan + b"?", t),
    "PSS pesan berubah -> gagal")
rusak = bytearray(t)
rusak[-5] ^= 1
cek(not verifikasi_pss(pub, pesan, bytes(rusak)),
    "PSS rusak 1 bit -> gagal")

print(f"IRISAN 3 LULUS: {lulus} cek")
