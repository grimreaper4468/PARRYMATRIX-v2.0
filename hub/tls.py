"""Local certificate authority and the hub's server certificate.

`parry init` creates one CA per laptop (<data>/tls/ca.crt + ca.key, the key readable by this user only) and a
server certificate for localhost, 127.0.0.1, ::1 and this machine's name. `parry serve --share` re-issues the
server certificate when the LAN address is not in it yet. Teammates check the fingerprint `parry serve --share`
prints, or import ca.crt once. Bring your own (e.g. mkcert) with PARRY_TLS_CERT / PARRY_TLS_KEY.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import socket
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .config import write_private

CA_DAYS = 3650
SERVER_DAYS = 397


def _key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def fingerprint(cert_path: Path) -> str:
    der = x509.load_pem_x509_certificate(Path(cert_path).read_bytes()).public_bytes(serialization.Encoding.DER)
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def ensure_ca(tls_dir: Path, force: bool = False) -> tuple[Path, Path]:
    crt, key = tls_dir / "ca.crt", tls_dir / "ca.key"
    if crt.exists() and key.exists() and not force:
        return crt, key
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PARRY hub (local)"),
                      x509.NameAttribute(NameOID.COMMON_NAME, f"PARRY local CA ({socket.gethostname()[:40]})")])
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(_now() - dt.timedelta(minutes=5))
         .not_valid_after(_now() + dt.timedelta(days=CA_DAYS))
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                      key_encipherment=False, data_encipherment=False, key_agreement=False,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
         .sign(k, hashes.SHA256()))
    write_private(key, _key_pem(k))
    write_private(crt, c.public_bytes(serialization.Encoding.PEM))
    return crt, key


def cert_sans(cert_path: Path) -> set[str]:
    try:
        c = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        ext = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return {str(v) for v in ext.get_values_for_type(x509.IPAddress)} | set(ext.get_values_for_type(x509.DNSName))
    except Exception:
        return set()


def cert_expires(cert_path: Path) -> dt.datetime | None:
    try:
        c = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        return c.not_valid_after_utc
    except Exception:
        return None


def issue_server_cert(tls_dir: Path, cert_path: Path, key_path: Path, extra_ips: list[str] | None = None,
                      extra_names: list[str] | None = None) -> Path:
    ca_crt, ca_key = ensure_ca(tls_dir)
    ca = x509.load_pem_x509_certificate(ca_crt.read_bytes())
    cak = serialization.load_pem_private_key(ca_key.read_bytes(), password=None)
    k = ec.generate_private_key(ec.SECP256R1())
    host = socket.gethostname() or "localhost"
    names = list(dict.fromkeys(["localhost", host, *(extra_names or [])]))
    ips = list(dict.fromkeys(["127.0.0.1", "::1", *(extra_ips or [])]))
    san = [x509.DNSName(n) for n in names if n] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    c = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
         .issuer_name(ca.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(_now() - dt.timedelta(minutes=5)).not_valid_after(_now() + dt.timedelta(days=SERVER_DAYS))
         .add_extension(x509.SubjectAlternativeName(san), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                      data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()), critical=False)
         .sign(cak, hashes.SHA256()))
    write_private(key_path, _key_pem(k))
    write_private(cert_path, c.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
    return cert_path


def ensure_server_cert(tls_dir: Path, cert_path: Path, key_path: Path, need_ips: list[str] | None = None) -> bool:
    """Issue (or re-issue) the server cert if missing, expiring within 30 days, or lacking an address. True if issued."""
    need = set(need_ips or [])
    if cert_path.exists() and key_path.exists():
        exp = cert_expires(cert_path)
        if exp and exp - _now() > dt.timedelta(days=30) and need <= cert_sans(cert_path):
            return False
        keep = [s for s in cert_sans(cert_path) if _is_ip(s)]
        need |= {s for s in keep if s not in ("127.0.0.1", "::1")}
    issue_server_cert(tls_dir, cert_path, key_path, sorted(need))
    return True


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False
