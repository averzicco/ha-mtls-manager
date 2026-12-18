"""Cryptographic, PKCS#12, and Python 3.13+ VERIFY_X509_STRICT + CRL tests."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

from custom_components.mtls_manager.crypto import (
    build_crl,
    build_p12,
    create_ca,
    issue_local_client_cert,
    serial_to_hex,
    utc_now,
)


def _create_server_cert(ca_key: ec.EllipticCurvePrivateKey, ca_cert: x509.Certificate):
    key = ec.generate_private_key(ec.SECP256R1())
    now = utc_now()
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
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
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _run_memory_tls_handshake(
    server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext
) -> None:
    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(c_in, c_out, server_side=False, server_hostname="localhost")
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)

    c_done = s_done = False
    for _ in range(32):
        if not c_done:
            try:
                client.do_handshake()
                c_done = True
            except ssl.SSLWantReadError:
                pass
        data = c_out.read()
        if data:
            s_in.write(data)

        if not s_done:
            try:
                server.do_handshake()
                s_done = True
            except ssl.SSLWantReadError:
                pass
        data = s_out.read()
        if data:
            c_in.write(data)

        if c_done and s_done:
            return
    raise AssertionError("TLS handshake did not complete")


def test_ca_and_leaf_x509_extensions() -> None:
    ca_key, ca_cert = create_ca("Test HA Client CA")
    assert isinstance(ca_key.curve, ec.SECP256R1)
    assert isinstance(ca_cert.signature_hash_algorithm, hashes.SHA256)
    # Default CA validity is 20 years (7300 days)
    assert (ca_cert.not_valid_after_utc - ca_cert.not_valid_before_utc).days >= 7299

    # RFC 5280 64-char CN enforcement
    with pytest.raises(ValueError, match="64 characters"):
        create_ca("A" * 65)
    with pytest.raises(ValueError, match="64 characters"):
        issue_local_client_cert(ca_key=ca_key, ca_cert=ca_cert, device_name="B" * 65)

    # Leaf expiry is clamped to issuing CA's expiry
    short_ca_key, short_ca_cert = create_ca("Short CA", validity_days=30)
    _, clamped_leaf = issue_local_client_cert(
        ca_key=short_ca_key, ca_cert=short_ca_cert, device_name="Clamped Phone", validity_days=365
    )
    assert clamped_leaf.not_valid_after_utc <= short_ca_cert.not_valid_after_utc

    # CRL includes monotonic CRLNumber extension (RFC 5280 §5.2.3)
    crl, _, _ = build_crl(
        ca_key=ca_key, ca_cert=ca_cert, revoked_entries=[], crl_number=7
    )
    crl_num = crl.extensions.get_extension_for_class(x509.CRLNumber).value
    assert crl_num.crl_number == 7

    bc = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical is True and bc.value.ca is True

    ku = ca_cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku.critical is True and ku.value.key_cert_sign is True and ku.value.crl_sign is True

    dev_key, dev_cert = issue_local_client_cert(
        ca_key=ca_key, ca_cert=ca_cert, device_name="My iPhone"
    )
    assert isinstance(dev_key.curve, ec.SECP256R1)
    assert dev_cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    leaf_ku = dev_cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert leaf_ku.critical is True and leaf_ku.value.digital_signature is True
    leaf_eku = dev_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert ExtendedKeyUsageOID.CLIENT_AUTH in list(leaf_eku.value)


def test_p12_roundtrip_and_non_empty_password() -> None:
    ca_key, ca_cert = create_ca("Test CA")
    dev_key, dev_cert = issue_local_client_cert(
        ca_key=ca_key, ca_cert=ca_cert, device_name="Pixel 10"
    )

    with pytest.raises(ValueError, match="non-empty"):
        build_p12(
            friendly_name="Pixel 10",
            private_key=dev_key,
            leaf_cert=dev_cert,
            ca_certs=[ca_cert],
            password="",
        )

    p12_bytes = build_p12(
        friendly_name="Pixel 10",
        private_key=dev_key,
        leaf_cert=dev_cert,
        ca_certs=[ca_cert],
        password="correct-horse-battery",
    )
    loaded_key, loaded_cert, loaded_cas = pkcs12.load_key_and_certificates(
        p12_bytes, b"correct-horse-battery"
    )
    assert isinstance(loaded_key, ec.EllipticCurvePrivateKey)
    assert isinstance(loaded_key.curve, ec.SECP256R1)
    assert loaded_cert == dev_cert
    assert loaded_cas == [ca_cert]

    legacy_p12 = build_p12(
        friendly_name="Old Android",
        private_key=dev_key,
        leaf_cert=dev_cert,
        ca_certs=[ca_cert],
        password="legacy-password",
        legacy_encryption=True,
    )
    l_key, l_cert, l_cas = pkcs12.load_key_and_certificates(legacy_p12, b"legacy-password")
    assert isinstance(l_key, ec.EllipticCurvePrivateKey)
    assert l_cert == dev_cert
    assert l_cas == [ca_cert]


def test_strict_python_tls_handshake_and_crl_revocation(tmp_path: Path) -> None:
    ca_key, ca_cert = create_ca("Strict TLS CA")
    srv_key, srv_cert = _create_server_cert(ca_key, ca_cert)
    dev_key, dev_cert = issue_local_client_cert(
        ca_key=ca_key, ca_cert=ca_cert, device_name="Strict Phone"
    )

    ca_pem = tmp_path / "client-ca.pem"
    crl_pem = tmp_path / "client-crl.pem"
    srv_cert_path = tmp_path / "server.pem"
    srv_key_path = tmp_path / "server.key"
    dev_cert_path = tmp_path / "client.pem"
    dev_key_path = tmp_path / "client.key"

    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    dev_cert_path.write_bytes(dev_cert.public_bytes(serialization.Encoding.PEM))
    dev_key_path.write_bytes(
        dev_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    _, crl_bytes, _ = build_crl(ca_key=ca_key, ca_cert=ca_cert, revoked_entries=[])
    crl_pem.write_bytes(crl_bytes)

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(srv_cert_path), str(srv_key_path))
    server_ctx.load_verify_locations(cafile=str(ca_pem))
    server_ctx.load_verify_locations(cafile=str(crl_pem))
    server_ctx.verify_mode = ssl.CERT_REQUIRED
    server_ctx.verify_flags |= ssl.VERIFY_X509_STRICT | ssl.VERIFY_CRL_CHECK_LEAF

    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.load_verify_locations(cafile=str(ca_pem))
    client_ctx.load_cert_chain(str(dev_cert_path), str(dev_key_path))
    client_ctx.verify_flags |= ssl.VERIFY_X509_STRICT

    _run_memory_tls_handshake(server_ctx, client_ctx)

    _, crl_bytes_revoked, _ = build_crl(
        ca_key=ca_key,
        ca_cert=ca_cert,
        revoked_entries=[(serial_to_hex(dev_cert.serial_number), utc_now())],
    )
    crl_pem.write_bytes(crl_bytes_revoked)

    server_ctx_revoked = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx_revoked.load_cert_chain(str(srv_cert_path), str(srv_key_path))
    server_ctx_revoked.load_verify_locations(cafile=str(ca_pem))
    server_ctx_revoked.load_verify_locations(cafile=str(crl_pem))
    server_ctx_revoked.verify_mode = ssl.CERT_REQUIRED
    server_ctx_revoked.verify_flags |= ssl.VERIFY_X509_STRICT | ssl.VERIFY_CRL_CHECK_LEAF

    with pytest.raises(ssl.SSLCertVerificationError, match="revoked"):
        _run_memory_tls_handshake(server_ctx_revoked, client_ctx)
