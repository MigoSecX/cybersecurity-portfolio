"""Basic, non-intrusive TLS checks: a handful of ordinary handshakes."""
from __future__ import annotations

import socket
import ssl
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from cryptography import x509
from sectools_common import ToolError, base_parser, emit, finding, run, setup_logging

VERSIONS = ("TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3")


def _context(verify: bool, cafile: str | None = None) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=cafile)
    if not verify:  # only used to inspect what the server presents
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _handshake(host: str, port: int, context: ssl.SSLContext, timeout: float) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return {"version": tls.version(), "cipher": (tls.cipher() or ("",))[0],
                    "der": tls.getpeercert(binary_form=True)}


def probe_version(host: str, port: int, name: str, timeout: float) -> str:
    """Return 'accepted', 'not negotiated' or 'untestable' for one protocol version."""
    context = _context(verify=False)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.set_ciphers("ALL:@SECLEVEL=0")  # lets OpenSSL 3 offer legacy versions
            version = getattr(ssl.TLSVersion, name)
            context.minimum_version = context.maximum_version = version
    except (ssl.SSLError, ValueError):
        return "untestable"
    try:
        _handshake(host, port, context, timeout)
    except ssl.SSLError as exc:
        return "untestable" if "NO_PROTOCOLS_AVAILABLE" in str(exc) else "not negotiated"
    except OSError:
        return "not negotiated"
    return "accepted"


def certificate_info(der: bytes, now: datetime | None = None) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(entry.value) for entry in san]
    except x509.ExtensionNotFound:
        names = []
    now = now or datetime.now(timezone.utc)
    return {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
            "names": names, "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "days_remaining": (cert.not_valid_after_utc - now).days,
            "expired": now > cert.not_valid_after_utc, "not_yet_valid": now < cert.not_valid_before_utc}


def analyze(host: str, port: int, timeout: float, cafile: str | None = None,
            warn_days: int = 30) -> dict[str, Any]:
    try:
        context = _context(False)
        session = _handshake(host, port, context, timeout)
        cert = certificate_info(session.pop("der"))
    except (OSError, ValueError, UnicodeError) as exc:
        raise ToolError(f"TLS handshake with {host}:{port} failed: {type(exc).__name__}") from exc
    try:
        verifier = _context(True, cafile)
    except (OSError, ssl.SSLError) as exc:
        raise ToolError(f"cannot load CA file: {exc}") from exc
    try:
        _handshake(host, port, verifier, timeout)
        verification = {"trusted_and_hostname_matches": True, "error": None}
    except ssl.SSLCertVerificationError as exc:
        verification = {"trusted_and_hostname_matches": False, "error": exc.verify_message}
    except OSError as exc:
        verification = {"trusted_and_hostname_matches": None, "error": type(exc).__name__}
    versions = {name: probe_version(host, port, name, timeout) for name in VERSIONS}

    findings = []
    if verification["trusted_and_hostname_matches"] is False:
        findings.append(finding("CERT-VERIFY", "high", "Certificate verification failed",
                                str(verification["error"]),
                                "Serve a trusted chain whose SAN covers the hostname."))
    if cert["expired"]:
        findings.append(finding("CERT-EXPIRED", "high", "Certificate expired", cert["not_after"], "Renew."))
    elif cert["days_remaining"] < warn_days:
        findings.append(finding("CERT-EXPIRING", "low", "Certificate expires soon", cert["not_after"],
                                "Check automated renewal."))
    for legacy in ("TLSv1", "TLSv1_1"):
        if versions[legacy] == "accepted":
            findings.append(finding("LEGACY-TLS", "medium", f"{legacy} accepted",
                                    "Deprecated by RFC 8996.", "Require TLS 1.2 or later."))
    return {"host": host, "port": port, "negotiated": session, "certificate": cert,
            "verification": verification, "versions": versions, "findings": findings}


def _main(argv: Sequence[str] | None) -> int:
    parser = base_parser("tls-analyzer", "Inspect TLS on one authorized host.")
    parser.add_argument("host")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--cafile", type=Path, help="trust this CA bundle (labs, private PKI)")
    parser.add_argument("--warn-days", type=int, default=30)
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    if not 0 < args.port < 65536:
        parser.error("--port must be 1-65535")
    if not args.host or "/" in args.host or args.host.startswith("-"):
        raise ToolError("host must be a hostname or IP address, not a URL")
    cafile = str(args.cafile) if args.cafile else None
    emit(analyze(args.host, args.port, args.timeout, cafile, args.warn_days), args, "TLS analysis")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run(_main, argv)
