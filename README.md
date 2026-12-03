# Bangun RSA Sendiri (Python, RFC 8017)

RSA dari nol mengikuti RFC 8017 (PKCS #1 v2.2): primitif
RSAEP/RSADP/RSASP1/RSAVP1, pembangkitan kunci dengan
prima Miller-Rabin dan dekripsi CRT, serta keempat skema
enkode standar — enkripsi PKCS#1 v1.5, tanda tangan
PKCS#1 v1.5, OAEP, dan PSS dengan MGF1-SHA256.

Bagian dari seri [build-your-own-x](https://github.com/h0c0de/build-your-own-x)
— build #56. Lihat `CATATAN.md` untuk temuan per irisan
dan `RENCANA.md` untuk pagar penyelesaiannya.

## Isi

- `rsaku.py` — intinya: kelas kunci, primitif, Miller-Rabin
  + `buat_kunci`, MGF1, dan enam fungsi skema
  (`enkripsi_v15`, `dekripsi_v15`, `tanda_v15`,
  `verifikasi_v15`, `enkripsi_oaep`, `dekripsi_oaep`,
  `tanda_pss`, `verifikasi_pss`).
- `uji_irisan1.py` — primitif + CRT + kunci bangkitan
  (9 cek).
- `uji_irisan2.py` — v1.5 dua arah vs `cryptography`
  (7 cek).
- `uji_irisan3.py` — OAEP + PSS dua arah + penolakan
  rusak (10 cek).

## Cara menjalankan

```bash
python3 uji_irisan1.py
# Irisan 2-3 butuh pustaka cryptography sebagai wasit:
python3 uji_irisan2.py
python3 uji_irisan3.py
```

## Contoh pakai

```python
from rsaku import buat_kunci, enkripsi_oaep, dekripsi_oaep

priv = buat_kunci(2048)
pub = priv.publik()
c = enkripsi_oaep(pub, b"halo")
assert dekripsi_oaep(priv, c) == b"halo"
```

## Keputusan lingkup & peringatan

- Hash (SHA-256 untuk DigestInfo/MGF1/OAEP/PSS) memakai
  `hashlib`, dinyatakan terbuka — yang dibangun di sini
  adalah primitif RSA dan skema enkodanya.
- Hanya SHA-256 sebagai hash skema; varian SHA-1/384/512
  tinggal mengganti awalan DigestInfo dan fungsi MGF.
- **Kode belajar, bukan untuk produksi:** dekripsi v1.5
  dan OAEP di sini tidak diperkeras melawan serangan
  kanal-samping/padding-oracle (waktu eksekusi dan pesan
  kesalahan tidak diseragamkan). Jangan pakai untuk data
  nyata.
