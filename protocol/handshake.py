# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
import json
import base64
from dataclasses import dataclass
from typing import Optional

from crypto.kdf import hkdf_sha256
from qsp_core.keysource_e91 import E91KeySource


HS_CHLO = "CHLO"
HS_SHLO = "SHLO"

HKDF_SALT = b"QSP-157C"
HKDF_INFO = b"qsp-session-key-v1"


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode())


def dump(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


def load(b: bytes) -> dict:
    return json.loads(b.decode())


def new_session_id() -> str:
    return str(int.from_bytes(os.urandom(8), "big"))


def derive_session_key(kem_ss: bytes, qkd_key: Optional[bytes], key_len: int) -> bytes:
    ikm = kem_ss if qkd_key is None else kem_ss + qkd_key
    return hkdf_sha256(
        ikm=ikm,
        salt=HKDF_SALT,
        info=HKDF_INFO,
        length=key_len,
    )


@dataclass
class HandshakeResult:
    session_id: str
    epoch: int
    session_key: bytes


# =========================
# Client
# =========================

async def client_handshake(io, cfg) -> HandshakeResult:
    sig = cfg.suite.get_sig(cfg.sig_alg)
    kem = cfg.suite.get_kem(cfg.kem_alg)

    body = dump({"t": HS_CHLO, "cn": b64e(os.urandom(16))})
    signature = sig.sign(body)

    await io.send_handshake(
        dump({
            "t": HS_CHLO,
            "spk": b64e(sig.public_key_bytes()),
            "sig": b64e(signature),
        })
    )

    shlo = load(await io.recv_handshake())
    if shlo["t"] != HS_SHLO:
        raise RuntimeError("expected SHLO")

    kem_ss = kem.decap(b64d(shlo["ct"]))

    qkd_key = None
    if cfg.enable_qkd and shlo.get("qkd"):
        qkd_key = b64d(shlo["qkd"]["k"])

    sk = derive_session_key(kem_ss, qkd_key, cfg.key_len)
    return HandshakeResult(shlo["sid"], 1, sk)


# =========================
# Server
# =========================

async def server_handshake(io, cfg) -> HandshakeResult:
    sig = cfg.suite.get_sig(cfg.sig_alg)
    kem = cfg.suite.get_kem(cfg.kem_alg)

    chlo = load(await io.recv_handshake())
    if chlo["t"] != HS_CHLO:
        raise RuntimeError("expected CHLO")

    ct, kem_ss = kem.encap()

    qkd_key = None
    qkd_info = None

    if cfg.enable_qkd:
        rep = E91KeySource(seed=cfg.qkd_seed).generate(bits=cfg.key_len * 8)
        qkd_key = rep.raw_key
        qkd_info = {
            "k": b64e(qkd_key),
            "qber": rep.qber,
            "chsh": rep.chsh_s,
        }

    sid = new_session_id()

    await io.send_handshake(
        dump({
            "t": HS_SHLO,
            "sid": sid,
            "ct": b64e(ct),
            "qkd": qkd_info,
        })
    )

    sk = derive_session_key(kem_ss, qkd_key, cfg.key_len)
    return HandshakeResult(sid, 1, sk)
