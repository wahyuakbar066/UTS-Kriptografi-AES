"""
=============================================================
  APLIKASI ENKRIPSI FILE TXT MENGGUNAKAN AES (MODE CBC)
  Library: pycryptodome
  Materi : DES dan AES - Implementasi AES menggunakan Python
=============================================================
"""

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
import os

# ─── KONSTANTA ───────────────────────────────────────────
BLOCK_SIZE = 16   # AES block size = 128 bit


# ─── FUNGSI BANTU ────────────────────────────────────────

def derive_key(password: str) -> bytes:
    """
    Menghasilkan kunci AES 256-bit dari password menggunakan SHA-256.
    SHA-256 menghasilkan 32 byte = 256 bit, sesuai AES-256.
    """
    hasher = SHA256.new()
    hasher.update(password.encode("utf-8"))
    return hasher.digest()   # 32 bytes


def pad(data: bytes) -> bytes:
    """
    PKCS#7 Padding – menambah byte agar panjang data
    merupakan kelipatan BLOCK_SIZE (16 byte).
    Contoh: data 13 byte → tambah 3 byte bernilai 0x03.
    """
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len] * pad_len)


def unpad(data: bytes) -> bytes:
    """
    Menghapus padding PKCS#7 setelah dekripsi.
    """
    pad_len = data[-1]
    return data[:-pad_len]


# ─── ENKRIPSI ────────────────────────────────────────────

def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    """
    Mengenkripsi file TXT menggunakan AES-256-CBC.

    Struktur file terenkripsi:
    ┌──────────────┬──────────────────────────────┐
    │  IV (16 byte)│  Ciphertext (N × 16 byte)    │
    └──────────────┴──────────────────────────────┘

    Langkah:
    1. Baca plaintext dari file.
    2. Turunkan kunci 256-bit dari password (SHA-256).
    3. Bangkitkan IV acak 16 byte.
    4. Buat objek AES dengan mode CBC.
    5. Terapkan padding PKCS#7 pada plaintext.
    6. Enkripsi → ciphertext.
    7. Simpan IV + ciphertext ke file output.
    """
    key = derive_key(password)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    iv = get_random_bytes(BLOCK_SIZE)           # IV acak setiap sesi
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext))

    with open(output_path, "wb") as f:
        f.write(iv + ciphertext)                # simpan IV di depan

    print(f"[✓] Enkripsi berhasil!")
    print(f"    Input  : {input_path}  ({len(plaintext)} byte)")
    print(f"    Output : {output_path} ({os.path.getsize(output_path)} byte)")
    print(f"    IV     : {iv.hex()}")


# ─── DEKRIPSI ────────────────────────────────────────────

def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    """
    Mendekripsi file yang telah dienkripsi dengan encrypt_file().

    Langkah:
    1. Baca file terenkripsi.
    2. Pisahkan IV (16 byte pertama) dan ciphertext.
    3. Turunkan kunci 256-bit dari password (SHA-256).
    4. Buat objek AES dengan mode CBC + IV yang sama.
    5. Dekripsi → plaintext + padding.
    6. Hapus padding → plaintext asli.
    7. Simpan ke file output.
    """
    key = derive_key(password)

    with open(input_path, "rb") as f:
        raw = f.read()

    iv          = raw[:BLOCK_SIZE]              # ambil IV
    ciphertext  = raw[BLOCK_SIZE:]              # sisanya ciphertext

    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext))

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"[✓] Dekripsi berhasil!")
    print(f"    Input  : {input_path}  ({os.path.getsize(input_path)} byte)")
    print(f"    Output : {output_path} ({len(plaintext)} byte)")


# ─── MAIN ────────────────────────────────────────────────

def main():
    print("=" * 55)
    print("  ENKRIPSI FILE TXT  –  AES-256-CBC  –  pycryptodome")
    print("=" * 55)

    # ── Buat file TXT contoh ──────────────────────────────
    sample_text = (
        "Ini adalah file rahasia.\n"
        "Berisi informasi penting yang harus dilindungi.\n"
        "AES (Advanced Encryption Standard) menjamin kerahasiaannya.\n"
        "Dibuat untuk tugas implementasi AES menggunakan Python.\n"
    )
    with open("pesan_asli.txt", "w") as f:
        f.write(sample_text)
    print("\n[+] File 'pesan_asli.txt' dibuat.")
    

    password = "RahasiaBanget123!"

    # ── Enkripsi ──────────────────────────────────────────
    print("\n--- PROSES ENKRIPSI ---")
    encrypt_file("pesan_asli.txt", "pesan_enkripsi.enc", password)

    # ── Tampilkan isi file terenkripsi ───────────────────
    with open("pesan_enkripsi.enc", "rb") as f:
        enc_bytes = f.read()
    print(f"    Preview (hex): {enc_bytes[:48].hex()} ...")

    # ── Dekripsi ──────────────────────────────────────────
    print("\n--- PROSES DEKRIPSI ---")
    decrypt_file("pesan_enkripsi.enc", "pesan_hasil.txt", password)

    # ── Verifikasi ────────────────────────────────────────
    with open("pesan_hasil.txt", "r") as f:
        hasil = f.read()
    print(f"\n[+] Isi file hasil dekripsi:\n{'-'*40}\n{hasil}{'-'*40}")

    match = (sample_text == hasil)
    print(f"\n[{'✓' if match else '✗'}] Verifikasi: plaintext {'COCOK' if match else 'TIDAK COCOK'} dengan hasil dekripsi.")
    print("\n" + "=" * 55)


if __name__ == "__main__":
    main()