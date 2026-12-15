"""Minimal TLS context helper shim."""
from __future__ import annotations
import ssl

class HostSecuritySentinel:
    @staticmethod
    def build_tls_context() -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    @staticmethod
    def create_hardened_ssl_context(*, verify_cert: bool = True) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if not verify_cert:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx
