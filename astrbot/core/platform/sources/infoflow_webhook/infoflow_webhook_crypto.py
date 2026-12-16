"""InfoFlow custom-robot callback signing and AES decryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class InfoFlowCryptoError(ValueError):
    """Invalid signature, key, or encrypted payload."""


class InfoFlowCallbackCrypto:
    """Verify and decrypt InfoFlow custom-robot callbacks.

    The scheme is the familiar WeCom-style envelope: SHA1 over sorted
    ``token/timestamp/nonce/ciphertext`` and AES-CBC with a 32-byte key
    derived from ``EncodingAESKey``. The decrypted payload starts with
    16 random bytes, a four-byte big-endian length, then the JSON body.
    """

    def __init__(self, token: str, encoding_aes_key: str) -> None:
        if not token:
            raise InfoFlowCryptoError("callback token is required")
        if not encoding_aes_key:
            raise InfoFlowCryptoError("EncodingAESKey is required")
        try:
            self._key = base64.b64decode(encoding_aes_key + "=")
        except Exception as exc:
            raise InfoFlowCryptoError("EncodingAESKey is not valid base64") from exc
        if len(self._key) != 32:
            raise InfoFlowCryptoError("EncodingAESKey must decode to 32 bytes")
        self._token = token

    def signature(self, timestamp: str, nonce: str, ciphertext: str) -> str:
        """Return the SHA1 callback signature for one ciphertext.

        Args:
            timestamp: Callback timestamp query value.
            nonce: Callback nonce query value.
            ciphertext: Encrypted body or ``echostr`` value.

        Returns:
            Lower-case hexadecimal SHA1 signature.
        """
        parts = sorted([self._token, str(timestamp), str(nonce), str(ciphertext)])
        return hashlib.sha1("".join(parts).encode("utf-8")).hexdigest()

    def verify(
        self,
        signature: str,
        timestamp: str,
        nonce: str,
        ciphertext: str,
    ) -> None:
        """Validate a callback signature in constant time.

        Args:
            signature: Signature from the callback query string.
            timestamp: Callback timestamp query value.
            nonce: Callback nonce query value.
            ciphertext: Encrypted body or ``echostr`` value.

        Raises:
            InfoFlowCryptoError: The signature does not match.
        """
        expected = self.signature(timestamp, nonce, ciphertext)
        if not signature or not hmac.compare_digest(expected, signature):
            raise InfoFlowCryptoError("callback signature mismatch")

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt one callback ciphertext.

        Args:
            ciphertext: Base64 encrypted payload.

        Returns:
            Decrypted UTF-8 JSON or ``echostr`` text.

        Raises:
            InfoFlowCryptoError: The payload is malformed or padding is invalid.
        """
        try:
            raw = base64.b64decode(ciphertext)
        except Exception as exc:
            raise InfoFlowCryptoError("callback ciphertext is not base64") from exc
        if not raw or len(raw) % 16:
            raise InfoFlowCryptoError("callback ciphertext has invalid length")
        decryptor = Cipher(
            algorithms.AES(self._key), modes.CBC(self._key[:16])
        ).decryptor()
        plain = decryptor.update(raw) + decryptor.finalize()
        pad = plain[-1]
        if not 1 <= pad <= 32 or pad > len(plain):
            raise InfoFlowCryptoError("callback padding is invalid")
        plain = plain[:-pad]
        if len(plain) < 20:
            raise InfoFlowCryptoError("callback plaintext is too short")
        length = int.from_bytes(plain[16:20], "big")
        if length < 0 or 20 + length > len(plain):
            raise InfoFlowCryptoError("callback plaintext length is invalid")
        try:
            return plain[20 : 20 + length].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InfoFlowCryptoError("callback plaintext is not UTF-8") from exc

    def encrypt(self, text: str) -> str:
        """Encrypt a payload for tests or local callback verification.

        Args:
            text: Plaintext JSON or ``echostr`` value.

        Returns:
            Base64 ciphertext compatible with :meth:`decrypt`.
        """
        body = text.encode("utf-8")
        plain = secrets.token_bytes(16) + len(body).to_bytes(4, "big") + body
        pad = 32 - len(plain) % 32
        plain += bytes([pad]) * pad
        encryptor = Cipher(
            algorithms.AES(self._key), modes.CBC(self._key[:16])
        ).encryptor()
        return base64.b64encode(encryptor.update(plain) + encryptor.finalize()).decode()
