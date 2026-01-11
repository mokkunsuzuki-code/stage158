# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from protocol.handshake import client_handshake, server_handshake
from protocol.errors import HandshakeError


class ProtocolCore:
    """
    Stage157C Protocol Core
    """

    def __init__(self, cfg):
        self.cfg = cfg

    async def client_handshake(self, io):
        try:
            return await client_handshake(io, self.cfg)
        except Exception as e:
            raise HandshakeError("client handshake failed") from e

    async def server_handshake(self, io):
        try:
            return await server_handshake(io, self.cfg)
        except Exception as e:
            raise HandshakeError("server handshake failed") from e
