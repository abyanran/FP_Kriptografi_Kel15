# Final Project Kriptografi: Secure Messaging dengan ECC (ECDH + ECDSA)

Implementasi sederhana **Elliptic Curve Cryptography (ECC)** dari nol menggunakan Python (tanpa library kriptografi eksternal) di atas medan berhingga $GF(p)$ dengan standar kurva **secp256k1** ($y^2 = x^3 + 7 \pmod p$).


## Struktur File
- `ecc.py`: Implementasi inti aritmetika kurva eliptik (*point addition*, *point doubling*, *scalar multiplication* metode *double-and-add*), **ECDH**, **ECDSA**, dan enkripsi pesan berbasis kunci sesi ECDH.
- `app.py`: Aplikasi CLI interaktif untuk simulasi pengiriman pesan aman antara Alice dan Bob, simulasi serangan *tampering* oleh Eve, serta verifikasi contoh perhitungan slide kuliah.
- `test_and_benchmark.py`: Pengujian otomatis (*unit test*), pengujian keamanan (*tampering*, *impersonation*, *forgery*, *brute-force* ECDLP di kurva kecil), serta *benchmark* waktu eksekusi.

## Cara Menjalankan (di Ubuntu WSL)
```bash
cd ~/fp-kriptografi-ecc

# 1. Menjalankan demo interaktif (cocok untuk rekaman video demo)
python3 app.py

# 2. Menjalankan pengujian otomatis dan benchmark (untuk bahan laporan)
python3 test_and_benchmark.py
```

## Ringkasan Skema ECC yang Digunakan
1. **Kurva Eliptik (`secp256k1`)**: $y^2 \equiv x^3 + 7 \pmod p$ dengan $p$ prima 256-bit (setara keamanan AES-128 / RSA-3072).
2. **Pembangkitan Kunci**: Kunci privat $d \in [1, n-1]$ dipilih acak secara kriptografis (`secrets`), lalu kunci publik dihitung $Q = d \cdot G$. Keamanan bergantung pada **ECDLP** (*Elliptic Curve Discrete Logarithm Problem*).
3. **ECDH (*Key Exchange*)**: Alice menghitung $S = d_A \cdot Q_B$ dan Bob menghitung $S = d_B \cdot Q_A$. Karena $d_A(d_B G) = d_B(d_A G)$, keduanya mendapat kunci rahasia yang sama tanpa mengirim kunci lewat jaringan, lalu diturunkan menjadi *session key* dengan SHA-256 (*Confidentiality*).
4. **ECDSA (*Digital Signature*)**: Alice menandatangani pesan dengan kunci privat $d_A$ menghasilkan $(r, s)$. Bob memverifikasi dengan kunci publik $Q_A$ untuk menjamin *Integrity*, *Authentication*, dan *Non-repudiation*.
