"""Cryptographic primitives for ECDSA P-256 CA, client certs, CRLs, and PKCS#12."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@dataclass(frozen=True)
class CertificateMetadata:
    subject_cn: str
    serial_hex: str
    fingerprint_sha256: str
    not_before: datetime
    not_after: datetime
    cert_pem: str


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def generate_ec_p256_key() -> ec.EllipticCurvePrivateKey:
    """Always generate ECDSA P-256 (prime256v1 / secp256r1) keys."""
    return ec.generate_private_key(ec.SECP256R1())


def serial_to_hex(serial: int) -> str:
    hex_str = f"{serial:X}"
    if len(hex_str) % 2:
        hex_str = f"0{hex_str}"
    return hex_str


def hex_to_serial(serial_hex: str) -> int:
    return int(serial_hex.replace(":", "").strip(), 16)


def format_fingerprint(digest_bytes: bytes) -> str:
    return ":".join(f"{b:02X}" for b in digest_bytes)


def cert_fingerprint_sha256(cert: x509.Certificate) -> str:
    return format_fingerprint(cert.fingerprint(hashes.SHA256()))


def extract_cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if attrs:
        return str(attrs[0].value)
    return ""


def cert_to_metadata(cert: x509.Certificate) -> CertificateMetadata:
    return CertificateMetadata(
        subject_cn=extract_cn(cert.subject),
        serial_hex=serial_to_hex(cert.serial_number),
        fingerprint_sha256=cert_fingerprint_sha256(cert),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        cert_pem=cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    )


def sanitize_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip()).strip("-._")
    return cleaned[:64] or "device"


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def private_key_to_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def load_private_key_pem(pem_text: str | bytes) -> ec.EllipticCurvePrivateKey:
    raw = pem_text.encode("ascii") if isinstance(pem_text, str) else pem_text
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("CA private key is not an EC private key")
    return key


def load_certificate_pem(pem_text: str | bytes) -> x509.Certificate:
    raw = pem_text.encode("ascii") if isinstance(pem_text, str) else pem_text
    return x509.load_pem_x509_certificate(raw)


def split_pem_certificates(pem_bundle: str) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    marker = "-----END CERTIFICATE-----"
    for chunk in pem_bundle.split(marker):
        chunk = chunk.strip()
        if "-----BEGIN CERTIFICATE-----" in chunk:
            certs.append(load_certificate_pem(f"{chunk}\n{marker}\n"))
    return certs


MAX_CN_LENGTH = 64


def _validate_cn(raw_cn: str, label: str) -> str:
    cn = raw_cn.strip()
    if not cn:
        raise ValueError(f"{label} must not be empty")
    if len(cn) > MAX_CN_LENGTH:
        raise ValueError(f"{label} must be {MAX_CN_LENGTH} characters or fewer (RFC 5280)")
    return cn


def create_ca(
    common_name: str,
    validity_days: int = 7300,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Create a Python 3.13+ VERIFY_X509_STRICT-compliant ECDSA P-256 Client CA."""
    cn = _validate_cn(common_name, "CA Common Name")

    ca_key = generate_ec_p256_key()
    now = utc_now()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return ca_key, ca_cert


def sign_client_public_key(
    *,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    subject: x509.Name,
    public_key: object,
    validity_days: int = 3650,
) -> x509.Certificate:
    """Sign a client leaf certificate with strict clientAuth X.509v3 extensions."""
    now = utc_now()
    ca_expiry = ca_cert.not_valid_after_utc
    if ca_expiry <= now:
        raise ValueError("Client CA has expired; rotate the CA before issuing new certificates")
    leaf_expiry = min(now + timedelta(days=validity_days), ca_expiry)
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value

    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(public_key)  # type: ignore[arg-type]
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(leaf_expiry)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),  # type: ignore[arg-type]
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )


def issue_local_client_cert(
    *,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    device_name: str,
    validity_days: int = 3650,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Generate an ephemeral ECDSA P-256 key and signed client certificate."""
    cn = _validate_cn(device_name, "Device name")
    key = generate_ec_p256_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = sign_client_public_key(
        ca_key=ca_key,
        ca_cert=ca_cert,
        subject=subject,
        public_key=key.public_key(),
        validity_days=validity_days,
    )
    return key, cert


def create_csr(device_name: str) -> tuple[ec.EllipticCurvePrivateKey, str]:
    """Generate an ephemeral ECDSA P-256 key and PKCS#10 CSR PEM."""
    cn = _validate_cn(device_name, "Device name")
    key = generate_ec_p256_key()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .sign(key, hashes.SHA256())
    )
    return key, csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


def build_p12(
    *,
    friendly_name: str,
    private_key: ec.EllipticCurvePrivateKey,
    leaf_cert: x509.Certificate,
    ca_certs: list[x509.Certificate] | None,
    password: str,
    legacy_encryption: bool = False,
) -> bytes:
    """Build a password-protected PKCS#12 (.p12) bundle including leaf + CA chain."""
    if not password or not password.strip():
        raise ValueError(
            "A non-empty PKCS#12 password is required for iOS/macOS/Android compatibility"
        )
    password_bytes = password.encode("utf-8")
    if legacy_encryption:
        encryption: serialization.KeySerializationEncryption = (
            serialization.PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(50000)
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())
            .build(password_bytes)
        )
    else:
        encryption = serialization.BestAvailableEncryption(password_bytes)
    return pkcs12.serialize_key_and_certificates(
        name=friendly_name.strip().encode("utf-8"),
        key=private_key,
        cert=leaf_cert,
        cas=ca_certs or None,
        encryption_algorithm=encryption,
    )


def build_crl(
    *,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    revoked_entries: list[tuple[str, datetime]],
    validity_days: int = 30,
    crl_number: int = 1,
) -> tuple[x509.CertificateRevocationList, bytes, datetime]:
    """Sign a fresh X.509v2 CRL containing all revoked local-CA serial numbers."""
    now = utc_now()
    last_update = now - timedelta(minutes=5)
    next_update = now + timedelta(days=validity_days)

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(last_update)
        .next_update(next_update)
    )
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
        critical=False,
    ).add_extension(
        x509.CRLNumber(max(1, int(crl_number))),
        critical=False,
    )

    for serial_hex, revoked_at in revoked_entries:
        revoked_cert = (
            x509.RevokedCertificateBuilder()
            .serial_number(hex_to_serial(serial_hex))
            .revocation_date(revoked_at)
            .build()
        )
        builder = builder.add_revoked_certificate(revoked_cert)

    crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    crl_pem = crl.public_bytes(serialization.Encoding.PEM)
    return crl, crl_pem, next_update
