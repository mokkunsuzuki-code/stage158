# MIT License © 2025 Motohiro Suzuki
"""
crypto/sig_backends.py

Stage157A:
- Replace stub signature for "dilithium / ml-dsa-65 family" with a REAL PQC backend via ctypes.
- Keep ed25519 as before (real if cryptography available; optional stub fallback).
- Keep generic HMAC stub only for explicitly-stub algorithms (or unknowns),
  BUT NOT for dilithium/ml-dsa in Stage157A (fail-closed).

Backends:
- ed25519: real if cryptography exists, else fallback stub (for dev convenience)
- dilithium / ml-dsa-65: REAL via ctypes (required; fail-closed if missing)
- sphincs+: still stub boundary here (Stage157A only targets Dilithium family)
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import hmac
import hashlib


@dataclass(frozen=True)
class SigKeyPair:
    public_key: bytes
    secret_key: bytes


class SigBackend:
    name: str

    def keypair(self) -> SigKeyPair:
        raise NotImplementedError

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        raise NotImplementedError

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        raise NotImplementedError


class _HmacStubSig(SigBackend):
    """
    NOTE (stub):
    Public key == secret key (NOT secure).
    Use only for "boundary modeling" and ONLY when explicitly selected.
    """

    def __init__(self, name: str) -> None:
        self.name = name

    def keypair(self) -> SigKeyPair:
        sk = os.urandom(32)
        pk = sk
        return SigKeyPair(public_key=pk, secret_key=sk)

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        return hmac.new(sk, msg, hashlib.sha256).digest()

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        exp = hmac.new(pk, msg, hashlib.sha256).digest()
        return hmac.compare_digest(exp, sig)


class _Ed25519Sig(SigBackend):
    """
    Ed25519:
    - Uses cryptography if available.
    - If cryptography is missing, fallback to stub to keep dev runnable.
      (This is not used in Stage157A default runners, which use dilithium.)
    """

    def __init__(self) -> None:
        self.name = "ed25519"
        self._ok = False
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
                Ed25519PublicKey,
            )
            self.Ed25519PrivateKey = Ed25519PrivateKey
            self.Ed25519PublicKey = Ed25519PublicKey
            self._ok = True
        except Exception:
            self._ok = False

        if not self._ok:
            self._stub = _HmacStubSig("ed25519_stub")

    def keypair(self) -> SigKeyPair:
        if not self._ok:
            return self._stub.keypair()

        sk = self.Ed25519PrivateKey.generate()
        pk = sk.public_key()
        return SigKeyPair(
            public_key=pk.public_bytes_raw(),
            secret_key=sk.private_bytes_raw(),
        )

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        if not self._ok:
            return self._stub.sign(sk, msg)

        sk_obj = self.Ed25519PrivateKey.from_private_bytes(sk)
        return sk_obj.sign(msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        if not self._ok:
            return self._stub.verify(pk, msg, sig)

        try:
            pk_obj = self.Ed25519PublicKey.from_public_bytes(pk)
            pk_obj.verify(sig, msg)
            return True
        except Exception:
            return False


class _DilithiumSig(SigBackend):
    """
    Stage157A REAL PQC signature (Dilithium / ML-DSA-65 family) via ctypes.

    Fail-closed:
    - If shared library is missing/unloadable => RuntimeError (no stub fallback).
    """

    def __init__(self, name: str = "dilithium") -> None:
        self.name = name
        from crypto.pqc_dilithium_ctypes import DilithiumCTypes  # local import
        self._pqc = DilithiumCTypes()

    def keypair(self) -> SigKeyPair:
        pk, sk = self._pqc.keypair()
        return SigKeyPair(public_key=pk, secret_key=sk)

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        return self._pqc.sign(sk=sk, msg=msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        return self._pqc.verify(pk=pk, msg=msg, sig=sig)


def get_sig_backend(name: str) -> SigBackend:
    n = name.strip().lower()

    # --- REAL PQC: Dilithium / ML-DSA-65 family (Stage157A target) ---
    # Accept common aliases.
    if n in (
        "dilithium",
        "ml-dsa",
        "ml-dsa-65",
        "mldsa",
        "mldsa65",
        "dilithium2",
        "dilithium3",
        "dilithium5",
    ):
        # Fail-closed if not available.
        return _DilithiumSig("dilithium")

    # --- Ed25519 ---
    if n == "ed25519":
        return _Ed25519Sig()

    # --- Still stub boundary (Stage157B/C will replace later if desired) ---
    if n in ("sphincs+", "sphincs", "sphincsplus"):
        return _HmacStubSig("sphincs+_stub")

    # Default: explicit stub (boundary only)
    return _HmacStubSig(n)
