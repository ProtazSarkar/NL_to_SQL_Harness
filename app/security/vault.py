"""Ephemeral in-memory Fernet credential vault (zero disk persistence)."""

from __future__ import annotations

import threading

from cryptography.fernet import Fernet


class CredentialVault:
    """Encrypts sensitive DB URLs in memory using a per-process ephemeral key."""

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or Fernet.generate_key()
        self._fernet = Fernet(self._key)
        self._store: dict[str, bytes] = {}
        self._lock = threading.RLock()

    def encrypt(self, plaintext: str) -> bytes:
        return self._fernet.encrypt(plaintext.encode("utf-8"))

    def decrypt(self, ciphertext: bytes) -> str:
        return self._fernet.decrypt(ciphertext).decode("utf-8")

    def store(self, connection_id: str, plaintext: str) -> None:
        with self._lock:
            self._store[connection_id] = self.encrypt(plaintext)

    def retrieve(self, connection_id: str) -> str:
        with self._lock:
            token = self._store.get(connection_id)
            if token is None:
                raise KeyError(f"No credentials found for connection '{connection_id}'.")
            return self.decrypt(token)

    def shred(self, connection_id: str) -> None:
        with self._lock:
            self._store.pop(connection_id, None)

    def active_count(self) -> int:
        with self._lock:
            return len(self._store)
