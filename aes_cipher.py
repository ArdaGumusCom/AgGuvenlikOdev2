"""
AES Şifreleme - YBS202 Ağ Güvenliği Ödev 2
Favori yazılım dili: Python
Kütüphane: pycryptodome (pip install pycryptodome)
"""

import base64
import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


# AES-256 için anahtar uzunluğu 32 byte, blok boyutu 16 byte
KEY_SIZE = 32   # 256 bit
BLOCK_SIZE = 16  # 128 bit blok


def encrypt(text: str, key: bytes = None) -> dict:
    """
    Verilen metni AES-256-CBC algoritması ile şifreler.
    Sonuç Base64 olarak döndürülür.

    Args:
        text (str): Şifrelenecek düz metin
        key (bytes, optional): 32 byte AES anahtarı. Verilmezse rastgele üretilir.

    Returns:
        dict: {
            'cipher_text': str  - Base64 şifreli metin,
            'key': str          - Base64 anahtar (32 byte),
            'iv': str           - Base64 başlatma vektörü (16 byte)
        }
    """
    if key is None:
        key = get_random_bytes(KEY_SIZE)

    # Her şifreleme işlemi için rastgele IV (Initialization Vector)
    iv = get_random_bytes(BLOCK_SIZE)

    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = pad(text.encode('utf-8'), BLOCK_SIZE)
    encrypted_bytes = cipher.encrypt(padded_data)

    return {
        'cipher_text': base64.b64encode(encrypted_bytes).decode('utf-8'),
        'key': base64.b64encode(key).decode('utf-8'),
        'iv': base64.b64encode(iv).decode('utf-8')
    }


def decrypt(cipher_text: str, key: str, iv: str) -> str:
    """
    AES-256-CBC ile şifrelenmiş Base64 metni çözer.

    Args:
        cipher_text (str): Base64 şifreli metin
        key (str): Base64 anahtar
        iv (str): Base64 başlatma vektörü

    Returns:
        str: Çözülmüş düz metin
    """
    key_bytes = base64.b64decode(key)
    iv_bytes = base64.b64decode(iv)
    cipher_data = base64.b64decode(cipher_text)

    cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
    decrypted_padded = cipher.decrypt(cipher_data)
    decrypted = unpad(decrypted_padded, BLOCK_SIZE)

    return decrypted.decode('utf-8')


# ── Test ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    test_cases = [
        "Hello World",
        "YBS202 Ag Guvenligi",
        "Merhaba Dunya! Bu bir AES testi.",
        "Short",
        "A" * 100,  # Uzun metin testi
    ]

    print("=" * 65)
    print("         AES-256-CBC ŞİFRELEME - TEST SONUÇLARI")
    print("=" * 65)

    all_passed = True
    for original in test_cases:
        result = encrypt(original)
        decrypted = decrypt(result['cipher_text'], result['key'], result['iv'])
        passed = decrypted == original
        all_passed = all_passed and passed

        display_cipher = result['cipher_text'][:40] + "..." if len(result['cipher_text']) > 40 else result['cipher_text']

        print(f"\nOrijinal      : {original[:50]}{'...' if len(original) > 50 else ''}")
        print(f"Şifreli(B64)  : {display_cipher}")
        print(f"Anahtar(B64)  : {result['key'][:20]}...")
        print(f"IV(B64)       : {result['iv']}")
        print(f"Çözülmüş      : {decrypted[:50]}{'...' if len(decrypted) > 50 else ''}")
        print(f"Doğrulama     : {'✓ BAŞARILI' if passed else '✗ BAŞARISIZ'}")

    # Sabit anahtar testi
    print("\n--- Sabit Anahtar Testi ---")
    fixed_key = get_random_bytes(KEY_SIZE)
    msg1 = "Sabit anahtar ile test 1"
    msg2 = "Sabit anahtar ile test 2"
    enc1 = encrypt(msg1, fixed_key)
    enc2 = encrypt(msg2, fixed_key)
    dec1 = decrypt(enc1['cipher_text'], enc1['key'], enc1['iv'])
    dec2 = decrypt(enc2['cipher_text'], enc2['key'], enc2['iv'])
    p1 = dec1 == msg1
    p2 = dec2 == msg2
    all_passed = all_passed and p1 and p2
    print(f"Test 1: {'✓' if p1 else '✗'} | Test 2: {'✓' if p2 else '✗'}")
    print(f"Not: Aynı anahtar, farklı IV → farklı şifreli metin: {enc1['cipher_text'][:20]} ≠ {enc2['cipher_text'][:20]}")

    print("\n" + "=" * 65)
    print(f"Tüm Testler: {'✓ BAŞARILI' if all_passed else '✗ BAŞARISIZ'}")
    print("=" * 65)
