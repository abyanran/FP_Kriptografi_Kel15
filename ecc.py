"""
ecc.py - Implementasi Sederhana Elliptic Curve Cryptography (ECC) di atas GF(p)
Mencakup:
  - Aritmetika Kurva Eliptik: Point Addition, Point Doubling, Scalar Multiplication
  - ECDH (Elliptic Curve Diffie-Hellman) untuk pertukaran kunci
  - ECDSA (Elliptic Curve Digital Signature Algorithm) untuk tanda tangan digital
  - Enkripsi & Dekripsi pesan sederhana berbasis kunci sesi ECDH (SHA-256 stream + HMAC)

Tanpa library kriptografi eksternal (hanya Python standard library) agar cara kerja
matematika ECC mudah dipelajari dan dijelaskan.
"""

import hashlib
import hmac
import secrets


class EllipticCurve:
    """Representasi kurva eliptik y^2 = x^3 + a*x + b (mod p)."""

    def __init__(self, name: str, p: int, a: int, b: int, g: tuple, n: int):
        self.name = name
        self.p = p  # Bilangan prima modulus medan berhingga GF(p)
        self.a = a  # Koefisien a
        self.b = b  # Koefisien b
        self.g = g  # Titik basis (base point / generator) G = (x, y)
        self.n = n  # Order dari titik basis G

        # Syarat kurva non-singular: 4a^3 + 27b^2 != 0 (mod p)
        if (4 * a**3 + 27 * b**2) % p == 0:
            raise ValueError("Kurva singular! Syarat 4a^3 + 27b^2 != 0 (mod p) tidak terpenuhi.")

    def is_on_curve(self, point) -> bool:
        """Memeriksa apakah sebuah titik berada pada kurva (None = titik di infinity O)."""
        if point is None:
            return True
        x, y = point
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def point_neg(self, point):
        """Menghitung invers titik: -P = (x, -y mod p)."""
        if point is None:
            return None
        x, y = point
        return (x, (-y) % self.p)

    def point_add(self, p1, p2):
        """Penjumlahan dua titik pada kurva eliptik: P1 + P2."""
        # Elemen netral O: P + O = O + P = P
        if p1 is None:
            return p2
        if p2 is None:
            return p1

        x1, y1 = p1
        x2, y2 = p2

        # Kasus P + (-P) = O
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None

        # Hitung gradien m
        if p1 == p2:
            # Penggandaan titik (Point Doubling): m = (3*x1^2 + a) / (2*y1) mod p
            if y1 == 0:
                return None
            m = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p) % self.p
        else:
            # Penjumlahan titik berbeda: m = (y2 - y1) / (x2 - x1) mod p
            m = (y2 - y1) * pow(x2 - x1, -1, self.p) % self.p

        x3 = (m * m - x1 - x2) % self.p
        y3 = (m * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def scalar_mult(self, k: int, point):
        """
        Perkalian skalar k * P menggunakan algoritma Double-and-Add.
        Kompleksitas: O(log k), jauh lebih cepat daripada penjumlahan berulang.
        """
        if k % self.n == 0 or point is None:
            return None

        if k < 0:
            return self.scalar_mult(-k, self.point_neg(point))

        result = None  # Titik di infinity O
        addend = point

        while k:
            if k & 1:
                result = self.point_add(result, addend)
            addend = self.point_add(addend, addend)
            k >>= 1

        return result

    # --- Pembangkitan Kunci ---
    def generate_keypair(self):
        """Menghasilkan pasangan (private_key, public_key) dengan Q = d * G."""
        private_key = secrets.randbelow(self.n - 1) + 1  # d dalam [1, n-1]
        public_key = self.scalar_mult(private_key, self.g)
        return private_key, public_key

    # --- 1. ECDH (Elliptic Curve Diffie-Hellman) ---
    def ecdh_shared_secret(self, my_private_key: int, peer_public_key: tuple) -> tuple:
        """Menghitung titik kunci rahasia bersama: S = d_saya * Q_lawan."""
        if not self.is_on_curve(peer_public_key) or peer_public_key is None:
            raise ValueError("Kunci publik lawan tidak valid (tidak berada di kurva).")
        return self.scalar_mult(my_private_key, peer_public_key)

    # --- 2. ECDSA (Elliptic Curve Digital Signature Algorithm) ---
    def _hash_message(self, message: bytes) -> int:
        """Hash pesan dengan SHA-256 lalu konversi ke integer mod n."""
        digest = hashlib.sha256(message).digest()
        return int.from_bytes(digest, "big") % self.n

    def ecdsa_sign(self, private_key: int, message: bytes) -> tuple:
        """Membuat tanda tangan digital (r, s) untuk pesan."""
        z = self._hash_message(message)
        while True:
            k = secrets.randbelow(self.n - 1) + 1  # Nonce acak k dalam [1, n-1]
            r_point = self.scalar_mult(k, self.g)
            r = r_point[0] % self.n
            if r == 0:
                continue
            s = (pow(k, -1, self.n) * (z + r * private_key)) % self.n
            if s != 0:
                return (r, s)

    def ecdsa_verify(self, public_key: tuple, message: bytes, signature: tuple) -> bool:
        """Memverifikasi tanda tangan digital (r, s) menggunakan kunci publik pengirim."""
        if not self.is_on_curve(public_key) or public_key is None:
            return False
        r, s = signature
        if not (1 <= r < self.n and 1 <= s < self.n):
            return False

        z = self._hash_message(message)
        w = pow(s, -1, self.n)
        u1 = (z * w) % self.n
        u2 = (r * w) % self.n

        point = self.point_add(
            self.scalar_mult(u1, self.g),
            self.scalar_mult(u2, public_key),
        )
        if point is None:
            return False
        return (point[0] % self.n) == r


# =====================================================================
# Parameter Standar Kurva secp256k1 (256-bit, standar industri/Bitcoin)
# Persamaan: y^2 = x^3 + 7 (mod p)
# =====================================================================
SECP256K1 = EllipticCurve(
    name="secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    g=(
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
)


# =====================================================================
# Enkripsi & Dekripsi Simetris Sederhana Menggunakan Kunci Sesi ECDH
# =====================================================================
def derive_session_key(shared_point: tuple) -> bytes:
    """Menurunkan kunci simetris 256-bit dari koordinat x titik rahasia ECDH."""
    x_bytes = shared_point[0].to_bytes(32, "big")
    return hashlib.sha256(b"ECDH-SESSION-KEY:" + x_bytes).digest()


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Membangkitkan keystream dari SHA-256(key || nonce || counter)."""
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])


def encrypt_message(session_key: bytes, plaintext: str) -> dict:
    """Mengenkripsi teks dengan stream cipher SHA-256 + autentikasi HMAC-SHA256."""
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    ks = _keystream(session_key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, ks))
    tag = hmac.new(session_key, nonce + ciphertext, hashlib.sha256).hexdigest()
    return {
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
        "hmac": tag,
    }


def decrypt_message(session_key: bytes, packet: dict) -> str:
    """Memverifikasi HMAC lalu mendekripsi ciphertext menjadi teks asli."""
    nonce = bytes.fromhex(packet["nonce"])
    ciphertext = bytes.fromhex(packet["ciphertext"])
    expected_tag = hmac.new(session_key, nonce + ciphertext, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_tag, packet["hmac"]):
        raise ValueError("Autentikasi HMAC gagal! Pesan telah dimodifikasi atau kunci salah.")

    ks = _keystream(session_key, nonce, len(ciphertext))
    plaintext_bytes = bytes(a ^ b for a, b in zip(ciphertext, ks))
    return plaintext_bytes.decode("utf-8")
