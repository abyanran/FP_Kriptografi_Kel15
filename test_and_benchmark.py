"""
test_and_benchmark.py - Pengujian Fungsional, Analisis Keamanan, dan Benchmark ECC
Hasil output skrip ini dapat langsung digunakan untuk bab
"Analisis Keamanan dan Pengujian" pada laporan Final Project.
"""

import time
from ecc import (
    SECP256K1,
    EllipticCurve,
    derive_session_key,
    encrypt_message,
    decrypt_message,
)


def test_slide_examples():
    print("1. Pengujian Kesesuaian dengan Slide Kuliah")
    c11 = EllipticCurve("GF(11)", p=11, a=1, b=6, g=(2, 4), n=13)
    assert c11.point_add((2, 4), (5, 9)) == (8, 8), "P+Q Slide 30 gagal"
    assert c11.point_add((2, 4), (2, 4)) == (5, 9), "2P Slide 31 gagal"
    assert c11.scalar_mult(13, (2, 4)) is None, "13P = O Slide 32 gagal"

    c5 = EllipticCurve("GF(5)", p=5, a=2, b=1, g=(0, 1), n=7)
    pa = c5.scalar_mult(2, c5.g)
    pb = c5.scalar_mult(3, c5.g)
    assert pa == (1, 3) and pb == (3, 3), "Pubkey Slide 39 gagal"
    assert c5.ecdh_shared_secret(2, pb) == (0, 4), "ECDH Alice Slide 39 gagal"
    assert c5.ecdh_shared_secret(3, pa) == (0, 4), "ECDH Bob Slide 39 gagal"
    print("   [PASS] Semua contoh perhitungan pada slide (GF(11) & GF(5)) sesuai 100%.")


def test_ecdh_and_encryption():
    print("2. Pengujian ECDH & Enkripsi Pesan (secp256k1)")
    d_a, q_a = SECP256K1.generate_keypair()
    d_b, q_b = SECP256K1.generate_keypair()

    s_a = SECP256K1.ecdh_shared_secret(d_a, q_b)
    s_b = SECP256K1.ecdh_shared_secret(d_b, q_a)
    assert s_a == s_b, "Shared secret ECDH tidak sama!"

    key_a = derive_session_key(s_a)
    key_b = derive_session_key(s_b)
    assert key_a == key_b

    pesan = "Data rahasia Final Project Kriptografi ECC 2026"
    paket = encrypt_message(key_a, pesan)
    hasil = decrypt_message(key_b, paket)
    assert hasil == pesan
    print("   [PASS] Shared secret identik dan dekripsi pesan berhasil.")


def test_ecdsa_security():
    print("3. Pengujian Keamanan ECDSA (Integritas & Autentikasi)")
    d_alice, q_alice = SECP256K1.generate_keypair()
    _, q_eve = SECP256K1.generate_keypair()

    msg = b"Transfer Rp 1.000.000 ke Bob"
    sig = SECP256K1.ecdsa_sign(d_alice, msg)

    # Kasus A: Tanda tangan valid
    assert SECP256K1.ecdsa_verify(q_alice, msg, sig) is True
    # Kasus B: Pesan diubah (Tampering)
    tampered_msg = b"Transfer Rp 9.000.000 ke Eve"
    assert SECP256K1.ecdsa_verify(q_alice, tampered_msg, sig) is False
    # Kasus C: Diverifikasi dengan kunci publik salah (Impersonation)
    assert SECP256K1.ecdsa_verify(q_eve, msg, sig) is False
    # Kasus D: Tanda tangan dimodifikasi (Forgery)
    fake_sig = ((sig[0] + 1) % SECP256K1.n, sig[1])
    assert SECP256K1.ecdsa_verify(q_alice, msg, fake_sig) is False

    print("   [PASS] Tanda tangan valid diterima; tampering, impersonation, dan forgery ditolak.")


def test_ecdlp_bruteforce_small_curve():
    print("4. Simulasi Serangan ECDLP (Brute-Force pada Kurva Kecil GF(11))")
    c11 = EllipticCurve("GF(11)", p=11, a=1, b=6, g=(2, 4), n=13)
    secret_k = 9
    target_q = c11.scalar_mult(secret_k, c11.g)

    found_k = None
    steps = 0
    for guess in range(1, c11.n):
        steps += 1
        if c11.scalar_mult(guess, c11.g) == target_q:
            found_k = guess
            break

    assert found_k == secret_k
    print(f"   [INFO] Pada kurva kecil (n=13), private key k={found_k} ditemukan dalam {steps} langkah.")
    print("   [INFO] Pada secp256k1 (n ~ 2^256), serangan terbaik (Pollard's rho) butuh ~2^128 operasi.")


def run_benchmark(iterations: int = 10):
    print(f"5. Benchmark Kinerja secp256k1 (rata-rata dari {iterations} kali eksekusi)")
    d_a, q_a = SECP256K1.generate_keypair()
    d_b, q_b = SECP256K1.generate_keypair()
    msg = b"Pesan uji benchmark ECC secp256k1"

    t0 = time.perf_counter()
    for _ in range(iterations):
        SECP256K1.generate_keypair()
    t_keygen = (time.perf_counter() - t0) * 1000 / iterations

    t0 = time.perf_counter()
    for _ in range(iterations):
        SECP256K1.ecdh_shared_secret(d_a, q_b)
    t_ecdh = (time.perf_counter() - t0) * 1000 / iterations

    sigs = []
    t0 = time.perf_counter()
    for _ in range(iterations):
        sigs.append(SECP256K1.ecdsa_sign(d_a, msg))
    t_sign = (time.perf_counter() - t0) * 1000 / iterations

    t0 = time.perf_counter()
    for sig in sigs:
        assert SECP256K1.ecdsa_verify(q_a, msg, sig)
    t_verify = (time.perf_counter() - t0) * 1000 / iterations

    print(f"   Key Generation : {t_keygen:.2f} ms")
    print(f"   ECDH Exchange  : {t_ecdh:.2f} ms")
    print(f"   ECDSA Sign     : {t_sign:.2f} ms")
    print(f"   ECDSA Verify   : {t_verify:.2f} ms")


if __name__ == "__main__":
    print("============================================================")
    print("        PENGUJIAN & BENCHMARK FINAL PROJECT ECC             ")
    print("============================================================")
    test_slide_examples()
    test_ecdh_and_encryption()
    test_ecdsa_security()
    test_ecdlp_bruteforce_small_curve()
    run_benchmark(iterations=10)
    print("\nSemua pengujian selesai dengan sukses!")
