# MIT License © 2025 Motohiro Suzuki
"""
crypto/kem.py

Stage155: KEM abstraction + Stage157B: REAL ML-KEM (Kyber) backend via ctypes.

IMPORTANT:
- Handshake requires client/server to derive the SAME shared_secret from ct.
- toy_kem guarantees this deterministically (ss = SHA256(ct)).
- Stage157B introduces REAL ML-KEM (Kyber) with an internal keypair held by the server.

Design:
- For ML-KEM:
  - Server generates (pk,sk) once per handshake (ephemeral) and sends pk in CHLO? -> not in current wire.
  - BUT current Stage155 wire does NOT carry KEM public key in CHLO/SHLO design.
  - Therefore, to keep Stage155 wire unchanged, we use "server-local KEM" model:
    - Server encapsulates using its own fresh pk and includes ct in SHLO as before,
      but client must be able to decapsulate => client needs sk, which it doesn't have.
  => So we MUST embed the public key in SHLO (or CHLO) to make ML-KEM work.

Conclusion:
- Stage157B requires a minimal wire extension:
  - Include server_kem_pk in SHLO (alongside server_sig_pk).
  - Client uses server_kem_pk to encapsulate OR server uses client_kem_pk. Either way needs pk on wire.

We will do the smallest change that keeps Stage155 handshake structure:
- Client sends "client_kem_pk" in CHLO (as var field).
- Server encapsulates to that pk; client decaps with its sk.

This keeps "kem_ct" in SHLO and preserves the rest of the protocol.

To implement this with minimal disturbance:
- Provide KEM backend that supports keypair(), encapsulate_to(pk), decapsulate_with(sk, ct).
- toy_kem ignores pk/sk and remains deterministic.
"""

from __future__ import annotations

import os
import hashlib
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class KemResult:
    shared_secret: bytes
    encapsulated: bytes


@dataclass(frozen=True)
class KemKeyPair:
    public_key: bytes
    secret_key: bytes


class KemBackend:
    name: str

    def keypair(self) -> KemKeyPair:
        raise NotImplementedError

    def encapsulate_to(self, peer_public_key: bytes) -> KemResult:
        raise NotImplementedError

    def decapsulate_with(self, my_secret_key: bytes, encapsulated: bytes) -> bytes:
        raise NotImplementedError


class _ToyKEM(KemBackend):
    def __init__(self) -> None:
        self.name = "toy_kem"

    def keypair(self) -> KemKeyPair:
        # not used; return random
        pk = os.urandom(32)
        sk = os.urandom(32)
        return KemKeyPair(public_key=pk, secret_key=sk)

    def encapsulate_to(self, peer_public_key: bytes) -> KemResult:
        # ignore pk; deterministic from ct
        ct = os.urandom(32)
        ss = hashlib.sha256(ct).digest()
        return KemResult(shared_secret=ss, encapsulated=ct)

    def decapsulate_with(self, my_secret_key: bytes, encapsulated: bytes) -> bytes:
        ct = bytes(encapsulated)
        return hashlib.sha256(ct).digest()


class _MLKEM(KemBackend):
    """
    REAL ML-KEM(Kyber) via ctypes. Fail-closed at construction time.
    """
    def __init__(self) -> None:
        self.name = "mlkem"
        from crypto.pqc_mlkem_ctypes import MLKEMCTypes  # local import
        self._pqc = MLKEMCTypes()

    def keypair(self) -> KemKeyPair:
        pk, sk = self._pqc.keypair()
        return KemKeyPair(public_key=pk, secret_key=sk)

    def encapsulate_to(self, peer_public_key: bytes) -> KemResult:
        ss, ct = self._pqc.encapsulate(peer_public_key)
        return KemResult(shared_secret=ss, encapsulated=ct)

    def decapsulate_with(self, my_secret_key: bytes, encapsulated: bytes) -> bytes:
        return self._pqc.decapsulate(my_secret_key, encapsulated)


class _StubKEM(KemBackend):
    """
    Compatibility stub (NOT secure, NOT matching). Do not use for handshake.
    """
    def __init__(self, name: str) -> None:
        self.name = name

    def keypair(self) -> KemKeyPair:
        return KemKeyPair(public_key=os.urandom(32), secret_key=os.urandom(32))

    def encapsulate_to(self, peer_public_key: bytes) -> KemResult:
        ss = os.urandom(32)
        ct = os.urandom(32)
        return KemResult(shared_secret=ss, encapsulated=ct)

    def decapsulate_with(self, my_secret_key: bytes, encapsulated: bytes) -> bytes:
        return os.urandom(32)


def get_kem_backend(name: str) -> KemBackend:
    n = name.strip().lower()
    if n in ("toy_kem", "toy", "deterministic"):
        return _ToyKEM()
    if n in ("mlkem", "ml-kem", "kyber", "kyber768", "mlkem768"):
        return _MLKEM()
    return _StubKEM(n)
