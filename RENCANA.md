# Rencana Build 56 — RSA (RFC 8017 / PKCS #1 v2.2)

Panduan: RFC 8017 — primitif RSAEP/RSADP/RSASP1/RSAVP1,
enkode EME-PKCS1-v1_5, EME-OAEP, EMSA-PKCS1-v1_5,
EMSA-PSS, dan MGF1. Pembangkitan kunci: prima acak via
Miller-Rabin. Hash memakai hashlib (dinyatakan terbuka,
pola build #28). Wasit: cryptography (venv build #38).

## Irisan

1. **Primitif + pembangkitan kunci** — I2OSP/OS2IP,
   empat primitif, CRT, Miller-Rabin, buat_kunci. Uji:
   contoh klasik p=61 q=53 (n=3233, e=17, d=2753,
   m=65 -> c=2790) + sifat kunci bangkitan sendiri.
2. **PKCS#1 v1.5** — enkripsi/dekripsi + tanda tangan
   (DigestInfo SHA-256). Uji: diferensial dua arah
   melawan cryptography dgn kunci tetap 1024-bit.
3. **OAEP + PSS** — MGF1-SHA256, label OAEP, garam PSS.
   Uji: diferensial dua arah + penolakan rusak (bit
   terbalik, label salah, hash salah).

## Pagar selesai

- [x] Irisan 1 lulus uji
- [x] Irisan 2 lulus uji
- [x] Irisan 3 lulus uji
- [x] README + CATATAN lengkap
- [x] Total 26 cek, semua lulus
