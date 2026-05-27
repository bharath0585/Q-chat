from Crypto.Cipher import AES
import os
import base64

class AESGCM:
    @staticmethod
    def encrypt(key_hex, plaintext):
        """Encrypt plaintext using AES-256-GCM.
        key_hex: hex string of the key (should be 32 bytes for AES-256)
        Returns (ciphertext_b64, nonce_b64, tag_b64)
        """
        # Convert key from hex to bytes; if key is shorter, pad or hash it (in real QKD, it's raw bits)
        key = bytes.fromhex(key_hex) if len(key_hex) == 64 else key_hex.encode()[:32]
        if len(key) < 32:
            key = key.ljust(32, b'\0')[:32]   # pad to 32 bytes

        cipher = AES.new(key, AES.MODE_GCM)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
        return base64.b64encode(ciphertext).decode('utf-8'), base64.b64encode(cipher.nonce).decode('utf-8'), base64.b64encode(tag).decode('utf-8')

    @staticmethod
    def decrypt(key_hex, ciphertext_b64, nonce_b64, tag_b64):
        """Decrypt and verify."""
        key = bytes.fromhex(key_hex) if len(key_hex) == 64 else key_hex.encode()[:32]
        if len(key) < 32:
            key = key.ljust(32, b'\0')[:32]
        ciphertext = base64.b64decode(ciphertext_b64)
        nonce = base64.b64decode(nonce_b64)
        tag = base64.b64decode(tag_b64)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        return plaintext.decode('utf-8')