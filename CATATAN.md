# Catatan Build 56 — RSA (RFC 8017)

## Irisan 1 — Primitif dan kunci

Seluruh RSA bermuara pada satu baris: `pow(m, e, n)`.
Yang membuat build ini layak adalah segala di
sekelilingnya — konversi OS2IP/I2OSP yang menolak luapan,
bentuk CRT (dua pangkat separuh modulus + rekombinasi
Garner) yang hasilnya harus identik dengan jalur polos,
dan pembangkitan prima Miller-Rabin dengan saringan
prima kecil di depan. Jangkar klasik p=61, q=53 tetap
yang terbaik untuk menangkap kesalahan CRT: dP=53,
dQ=49, qInv=38 adalah angka kecil yang bisa diperiksa
dengan tangan.

Kunci bangkitan diuji lewat *sifat*, bukan nilai:
p·q = n, e·d ≡ 1 (mod λ(n)), dan putaran pesan di empat
titik tepi (0, 1, 42, n−1).

## Irisan 2 — PKCS#1 v1.5

Tanda tangan v1.5 bersifat deterministik, jadi standarnya
paling keras: byte-identik dengan `cryptography`, bukan
sekadar "terverifikasi". Lulus. Enkripsi v1.5 sebaliknya
acak (PS nonzero acak), jadi yang diuji adalah putaran
dua arah — dan di situlah jebakan historisnya bersemayam:
parser dekripsi yang longgar adalah lubang Bleichenbacher.
Parser di sini menolak terstruktur (tipe blok, pemisah,
panjang PS ≥ 8), tetapi CATATAN README jujur: tanpa
penyeragaman waktu & kesalahan, ini tetap bukan dekriptor
yang aman untuk produksi.

## Irisan 3 — OAEP dan PSS

Dua skema modern berbagi satu mesin: MGF1. OAEP adalah
jaringan Feistel dua putaran atas (seed, DB) — label
di-hash ke dalam DB sehingga label salah gagal tanpa
pesan kesalahan khusus. PSS memindahkan keacakan ke
garam di dalam blok bertopeng; verifikasi merekonstruksi
H′ dari garam yang dipulihkan dan menuntut bit-bit di
luar emBits nol — pemeriksaan kecil yang mudah terlewat
dan justru membedakan verifikator yang setia dari yang
asal jalan. Diferensial dua arah melawan `cryptography`
untuk keduanya, plus baterai rusak-satu-bit, menutup
batch ini tanpa satu pun temuan menyimpang.
