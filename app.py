"""
app.py - Demo Interaktif Final Project Kriptografi: Secure Messaging dengan ECC
Menggunakan:
  1. ECDH  (Elliptic Curve Diffie-Hellman) -> Pertukaran kunci rahasia (Confidentiality)
  2. ECDSA (Elliptic Curve Digital Signature) -> Tanda tangan digital (Integrity, Authentication, Non-repudiation)
Kurva: secp256k1 (y^2 = x^3 + 7 mod p, 256-bit)
"""

from ecc import (
    SECP256K1,
    EllipticCurve,
    derive_session_key,
    encrypt_message,
    decrypt_message,
)


def short_hex(num: int, length: int = 16) -> str:
    h = hex(num)[2:]
    return f"0x{h[:length]}...{h[-8:]}" if len(h) > length + 8 else f"0x{h}"


def demo_slide_verification():
    """Memverifikasi rumus ECC dengan contoh langsung dari slide kuliah."""
    print("\n=== VERIFIKASI CONTOH SLIDE KULIAH ===")

    # Contoh Slide 30 & 31: y^2 = x^3 + x + 6 (mod 11), P = (2, 4), Q = (5, 9)
    c11 = EllipticCurve("Slide-30 (GF(11))", p=11, a=1, b=6, g=(2, 4), n=13)
    p = (2, 4)
    q = (5, 9)
    print(f"[Slide 30] Kurva: y^2 = x^3 + x + 6 (mod 11)")
    print(f"  P + Q = {p} + {q} = {c11.point_add(p, q)}  (Slide: (8, 8))")
    print(f"  2P    = 2 * {p}   = {c11.point_add(p, p)}  (Slide: (5, 9))")
    print(f"  13P   = 13 * {p}  = {c11.scalar_mult(13, p)} (Slide: O / None)")

    # Contoh Slide 39: ECDH pada y^2 = x^3 + 2x + 1 (mod 5), B = (0, 1), a=2, b=3
    c5 = EllipticCurve("Slide-39 (GF(5))", p=5, a=2, b=1, g=(0, 1), n=7)
    pa = c5.scalar_mult(2, c5.g)
    pb = c5.scalar_mult(3, c5.g)
    ka = c5.ecdh_shared_secret(2, pb)
    kb = c5.ecdh_shared_secret(3, pa)
    print(f"\n[Slide 39] ECDH pada y^2 = x^3 + 2x + 1 (mod 5), B = (0, 1)")
    print(f"  Kunci Publik Alice (2B) = {pa}  (Slide: (1, 3))")
    print(f"  Kunci Publik Bob   (3B) = {pb}  (Slide: (3, 3))")
    print(f"  Shared Secret Alice     = {ka}  (Slide: (0, 4))")
    print(f"  Shared Secret Bob       = {kb}  (Slide: (0, 4))")
    print(f"  Cocok? {'YA' if ka == kb == (0, 4) else 'TIDAK'}")


def main():
    curve = SECP256K1
    alice_priv = alice_pub = None
    bob_priv = bob_pub = None
    alice_session = bob_session = None
    last_packet = None
    last_signature = None

    print("============================================================")
    print("  FINAL PROJECT KRIPTOGRAFI - ELLIPTIC CURVE CRYPTOGRAPHY   ")
    print("  Aplikasi Pengiriman Pesan Aman (ECDH + ECDSA / secp256k1) ")
    print("============================================================")

    while True:
        print("\nMenu:")
        print("  1. Generate Pasangan Kunci Alice & Bob")
        print("  2. Pertukaran Kunci Rahasia (ECDH)")
        print("  3. Alice Kirim Pesan Aman ke Bob (Enkripsi + ECDSA Sign)")
        print("  4. Simulasi Serangan Tampering oleh Eve (Ubah Ciphertext)")
        print("  5. Verifikasi Contoh Perhitungan Slide Kuliah (GF(11) & GF(5))")
        print("  0. Keluar")

        choice = input("\nPilih menu [0-5]: ").strip()

        if choice == "1":
            alice_priv, alice_pub = curve.generate_keypair()
            bob_priv, bob_pub = curve.generate_keypair()
            alice_session = bob_session = None
            last_packet = last_signature = None

            print("\n[OK] Pasangan kunci berhasil dibangkitkan pada kurva secp256k1:")
            print(f"  Alice Private Key (dA) : {short_hex(alice_priv)}")
            print(f"  Alice Public Key  (QA) : ({short_hex(alice_pub[0])}, {short_hex(alice_pub[1])})")
            print(f"  Bob   Private Key (dB) : {short_hex(bob_priv)}")
            print(f"  Bob   Public Key  (QB) : ({short_hex(bob_pub[0])}, {short_hex(bob_pub[1])})")

        elif choice == "2":
            if alice_priv is None or bob_priv is None:
                print("\n[!] Jalankan Menu 1 terlebih dahulu untuk membuat kunci.")
                continue

            shared_alice = curve.ecdh_shared_secret(alice_priv, bob_pub)
            shared_bob = curve.ecdh_shared_secret(bob_priv, alice_pub)
            alice_session = derive_session_key(shared_alice)
            bob_session = derive_session_key(shared_bob)

            print("\n[OK] Proses Pertukaran Kunci ECDH:")
            print(f"  Alice hitung S_A = dA * QB -> x = {short_hex(shared_alice[0])}")
            print(f"  Bob   hitung S_B = dB * QA -> x = {short_hex(shared_bob[0])}")
            print(f"  Titik rahasia identik? {'YA (S_A == S_B)' if shared_alice == shared_bob else 'TIDAK'}")
            print(f"  Session Key (SHA-256)  : {alice_session.hex()[:32]}...")

        elif choice == "3":
            if alice_session is None:
                print("\n[!] Jalankan Menu 1 dan Menu 2 terlebih dahulu.")
                continue

            plaintext = input("\nMasukkan pesan dari Alice untuk Bob: ")
            if not plaintext:
                plaintext = "Halo Bob, ini pesan rahasia menggunakan ECC!"

            # Alice mengenkripsi pesan dengan kunci sesi ECDH
            packet = encrypt_message(alice_session, plaintext)
            # Alice menandatangani ciphertext dengan ECDSA (menggunakan private key Alice)
            payload_to_sign = bytes.fromhex(packet["nonce"] + packet["ciphertext"])
            signature = curve.ecdsa_sign(alice_priv, payload_to_sign)

            last_packet = packet
            last_signature = signature

            print("\n--- Pengiriman oleh Alice ---")
            print(f"  Plaintext        : {plaintext}")
            print(f"  Ciphertext (hex) : {packet['ciphertext'][:48]}{'...' if len(packet['ciphertext']) > 48 else ''}")
            print(f"  ECDSA Signature  : r = {short_hex(signature[0])}")
            print(f"                     s = {short_hex(signature[1])}")

            print("\n--- Penerimaan & Verifikasi oleh Bob ---")
            is_valid = curve.ecdsa_verify(alice_pub, payload_to_sign, signature)
            print(f"  Verifikasi ECDSA : {'VALID (asli dari Alice)' if is_valid else 'TIDAK VALID!'}")
            if is_valid:
                decrypted = decrypt_message(bob_session, packet)
                print(f"  Hasil Dekripsi   : {decrypted}")

        elif choice == "4":
            if last_packet is None or last_signature is None:
                print("\n[!] Kirim pesan terlebih dahulu melalui Menu 3.")
                continue

            # Eve memodifikasi 1 byte pada ciphertext di tengah perjalanan
            tampered_ct = bytearray.fromhex(last_packet["ciphertext"])
            tampered_ct[0] ^= 0xFF  # Flip bit pada byte pertama
            tampered_packet = dict(last_packet)
            tampered_packet["ciphertext"] = tampered_ct.hex()

            print("\n--- Simulasi Serangan Tampering oleh Eve ---")
            print(f"  Ciphertext asli  : {last_packet['ciphertext'][:32]}...")
            print(f"  Ciphertext diubah: {tampered_packet['ciphertext'][:32]}...")

            tampered_payload = bytes.fromhex(tampered_packet["nonce"] + tampered_packet["ciphertext"])
            is_valid = curve.ecdsa_verify(alice_pub, tampered_payload, last_signature)
            print(f"\n--- Pengecekan oleh Bob ---")
            print(f"  Verifikasi ECDSA : {'VALID' if is_valid else 'GAGAL! Pesan terdeteksi telah diubah!'}")
            if not is_valid:
                print("  Tindakan Bob     : Pesan ditolak sebelum didekripsi.")

        elif choice == "5":
            demo_slide_verification()

        elif choice == "0":
            print("\nSelesai. Terima kasih!")
            break
        else:
            print("\n[!] Pilihan tidak valid.")


if __name__ == "__main__":
    main()
