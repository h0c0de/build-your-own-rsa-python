"""RSA dari nol mengikuti RFC 8017 (PKCS #1 v2.2).

Semuanya bermuara pada satu fakta aritmetika: untuk
kunci (n, e, d) hasil kali m^(e*d) kongruen m (mod n).
Di atas primitif pangkat modular itu RFC menumpuk skema
enkode — dan sejarah mengajarkan bahwa di enkode itulah
RSA sungguhan patah (serangan Bleichenbacher menarget
parser v1.5, bukan aritmetikanya). Build ini menerapkan
keempat skema enkode standar dengan pemeriksaan ketat.

API:
  KunciPublik(n, e) / KunciPrivat(n, e, d, p, q, dp, dq, qinv)
  buat_kunci(bit=2048, e=65537)
  enkripsi_v15 / dekripsi_v15      (RSAES-PKCS1-v1_5)
  tanda_v15 / verifikasi_v15       (RSASSA-PKCS1-v1_5)
  enkripsi_oaep / dekripsi_oaep    (RSAES-OAEP, SHA-256)
  tanda_pss / verifikasi_pss       (RSASSA-PSS, SHA-256)

Hash memakai hashlib — dinyatakan terbuka; yang dibangun
di sini adalah primitif RSA dan skema enkodanya.
"""
import hashlib
import secrets


class GalatRSA(Exception):
    pass


# ----------------------------------------------------------------
# Konversi & primitif (RFC 8017 §3, §4, §5)
# ----------------------------------------------------------------
def os2ip(data):
    return int.from_bytes(data, "big")


def i2osp(x, panjang):
    if x >= 256 ** panjang:
        raise GalatRSA("integer terlalu besar")
    return x.to_bytes(panjang, "big")


class KunciPublik:
    def __init__(self, n, e):
        self.n, self.e = n, e

    @property
    def k(self):
        return (self.n.bit_length() + 7) // 8


class KunciPrivat:
    def __init__(self, n, e, d, p=None, q=None,
                 dp=None, dq=None, qinv=None):
        self.n, self.e, self.d = n, e, d
        self.p, self.q = p, q
        self.dp, self.dq, self.qinv = dp, dq, qinv

    @property
    def k(self):
        return (self.n.bit_length() + 7) // 8

    def publik(self):
        return KunciPublik(self.n, self.e)


def rsaep(pub, m):
    if not 0 <= m <= pub.n - 1:
        raise GalatRSA("pesan di luar jangkauan")
    return pow(m, pub.e, pub.n)


def rsadp(priv, c):
    if not 0 <= c <= priv.n - 1:
        raise GalatRSA("ciphertext di luar jangkauan")
    if priv.p is not None:
        # Bentuk CRT (Garner): dua pangkat separuh ukuran.
        m1 = pow(c, priv.dp, priv.p)
        m2 = pow(c, priv.dq, priv.q)
        h = (priv.qinv * (m1 - m2)) % priv.p
        return m2 + h * priv.q
    return pow(c, priv.d, priv.n)


rsasp1 = rsadp
rsavp1 = rsaep


# ----------------------------------------------------------------
# Pembangkitan kunci (Miller-Rabin)
# ----------------------------------------------------------------
def _prima_kecil(batas=2000):
    saringan = bytearray(b"\x01") * batas
    saringan[0:2] = b"\x00\x00"
    for i in range(2, int(batas ** 0.5) + 1):
        if saringan[i]:
            saringan[i * i::i] = b"\x00" * len(saringan[i * i::i])
    return [i for i, v in enumerate(saringan) if v]


_PRIMA_KECIL = _prima_kecil()


def _miller_rabin(n, putaran=16):
    if n < 2:
        return False
    for p in _PRIMA_KECIL:
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(putaran):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _prima_acak(bit):
    while True:
        calon = secrets.randbits(bit) | (1 << (bit - 1)) | 1
        if _miller_rabin(calon):
            return calon


def buat_kunci(bit=2048, e=65537):
    """Bangkitkan pasangan kunci RSA `bit`-bit (dua prima)."""
    while True:
        p = _prima_acak(bit // 2)
        q = _prima_acak(bit - bit // 2)
        if p == q:
            continue
        lam = (p - 1) * (q - 1) // _gcd(p - 1, q - 1)
        if _gcd(e, lam) != 1:
            continue
        d = pow(e, -1, lam)
        return KunciPrivat(p * q, e, d, p, q,
                            d % (p - 1), d % (q - 1),
                            pow(q, -1, p))


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a


# ----------------------------------------------------------------
# MGF1 (RFC 8017 §B.2.1) — SHA-256
# ----------------------------------------------------------------
def mgf1(seed, panjang):
    hasil = bytearray()
    for c in range((panjang + 31) // 32):
        hasil += hashlib.sha256(seed + i2osp(c, 4)).digest()
    return bytes(hasil[:panjang])


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# ----------------------------------------------------------------
# RSAES-PKCS1-v1_5 (enkripsi)
# ----------------------------------------------------------------
def enkripsi_v15(pub, pesan):
    k = pub.k
    if len(pesan) > k - 11:
        raise GalatRSA("pesan terlalu panjang")
    ps = bytearray()
    while len(ps) < k - len(pesan) - 3:
        b = secrets.token_bytes(1)
        if b != b"\x00":
            ps += b
    em = b"\x00\x02" + bytes(ps) + b"\x00" + pesan
    return i2osp(rsaep(pub, os2ip(em)), k)


def dekripsi_v15(priv, c_bytes):
    k = priv.k
    if len(c_bytes) != k:
        raise GalatRSA("ciphertext salah panjang")
    em = i2osp(rsadp(priv, os2ip(c_bytes)), k)
    if em[0] != 0 or em[1] != 2:
        raise GalatRSA("enkode v1.5 tidak sah")
    try:
        pisah = em.index(0, 2)
    except ValueError:
        raise GalatRSA("pemisah v1.5 tidak ditemukan")
    if pisah < 10:
        raise GalatRSA("PS v1.5 terlalu pendek")
    return em[pisah + 1:]


# ----------------------------------------------------------------
# RSASSA-PKCS1-v1_5 (tanda tangan, SHA-256)
# ----------------------------------------------------------------
_PREFIX_SHA256 = bytes.fromhex(
    "3031300d060960864801650304020105000420")


def _emsa_v15(pesan, k):
    t = _PREFIX_SHA256 + hashlib.sha256(pesan).digest()
    if k < len(t) + 11:
        raise GalatRSA("kunci terlalu pendek")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def tanda_v15(priv, pesan):
    k = priv.k
    em = _emsa_v15(pesan, k)
    return i2osp(rsasp1(priv, os2ip(em)), k)


def verifikasi_v15(pub, pesan, tanda):
    k = pub.k
    if len(tanda) != k:
        return False
    em = i2osp(rsavp1(pub, os2ip(tanda)), k)
    return em == _emsa_v15(pesan, k)


# ----------------------------------------------------------------
# RSAES-OAEP (SHA-256, MGF1-SHA256)
# ----------------------------------------------------------------
_HLEN = 32


def enkripsi_oaep(pub, pesan, label=b""):
    k = pub.k
    if len(pesan) > k - 2 * _HLEN - 2:
        raise GalatRSA("pesan terlalu panjang")
    lhash = hashlib.sha256(label).digest()
    ps = b"\x00" * (k - len(pesan) - 2 * _HLEN - 2)
    db = lhash + ps + b"\x01" + pesan
    seed = secrets.token_bytes(_HLEN)
    masked_db = _xor(db, mgf1(seed, k - _HLEN - 1))
    masked_seed = _xor(seed, mgf1(masked_db, _HLEN))
    em = b"\x00" + masked_seed + masked_db
    return i2osp(rsaep(pub, os2ip(em)), k)


def dekripsi_oaep(priv, c_bytes, label=b""):
    k = priv.k
    if len(c_bytes) != k or k < 2 * _HLEN + 2:
        raise GalatRSA("ciphertext salah panjang")
    em = i2osp(rsadp(priv, os2ip(c_bytes)), k)
    if em[0] != 0:
        raise GalatRSA("enkode OAEP tidak sah")
    masked_seed = em[1:1 + _HLEN]
    masked_db = em[1 + _HLEN:]
    seed = _xor(masked_seed, mgf1(masked_db, _HLEN))
    db = _xor(masked_db, mgf1(seed, k - _HLEN - 1))
    if db[:_HLEN] != hashlib.sha256(label).digest():
        raise GalatRSA("label OAEP tidak cocok")
    sisa = db[_HLEN:]
    i = 0
    while i < len(sisa) and sisa[i] == 0:
        i += 1
    if i >= len(sisa) or sisa[i] != 1:
        raise GalatRSA("pemisah OAEP tidak ditemukan")
    return sisa[i + 1:]


# ----------------------------------------------------------------
# RSASSA-PSS (SHA-256, MGF1-SHA256, trailer 0xBC)
# ----------------------------------------------------------------
def tanda_pss(priv, pesan, garam=None, slen=32):
    k = priv.k
    em_bits = priv.n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    if garam is None:
        garam = secrets.token_bytes(slen)
    mhash = hashlib.sha256(pesan).digest()
    h = hashlib.sha256(b"\x00" * 8 + mhash + garam).digest()
    ps = b"\x00" * (em_len - slen - _HLEN - 2)
    db = ps + b"\x01" + garam
    masked = bytearray(_xor(db, mgf1(h, em_len - _HLEN - 1)))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    em = bytes(masked) + h + b"\xbc"
    return i2osp(rsasp1(priv, os2ip(em)), k)


def verifikasi_pss(pub, pesan, tanda, slen=32):
    k = pub.k
    if len(tanda) != k:
        return False
    em_bits = pub.n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    try:
        em = i2osp(rsavp1(pub, os2ip(tanda)), em_len)
    except GalatRSA:
        return False
    if len(em) < _HLEN + slen + 2 or em[-1] != 0xBC:
        return False
    masked = em[:em_len - _HLEN - 1]
    h = em[em_len - _HLEN - 1:em_len - 1]
    # Bit-bit teratas maskedDB di luar emBits harus nol.
    kelebihan = 8 * em_len - em_bits
    if masked[0] & ((0xFF << (8 - kelebihan)) & 0xFF):
        return False
    db = bytearray(_xor(masked, mgf1(h, em_len - _HLEN - 1)))
    db[0] &= 0xFF >> (8 * em_len - em_bits)
    i = 0
    while i < len(db) and db[i] == 0:
        i += 1
    if i >= len(db) or db[i] != 1:
        return False
    garam = bytes(db[i + 1:])
    if len(garam) != slen:
        return False
    mhash = hashlib.sha256(pesan).digest()
    h2 = hashlib.sha256(b"\x00" * 8 + mhash + garam).digest()
    return h == h2
