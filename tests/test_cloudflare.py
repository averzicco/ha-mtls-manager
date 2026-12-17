"""Cloudflare Managed Client Certificates backend tests (mocked aiohttp server)."""

from __future__ import annotations

from pathlib import Path

from aiohttp import ClientSession, web
from aiohttp.test_utils import TestServer
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
import pytest

from custom_components.mtls_manager.cloudflare import CloudflareClient, CloudflareError
from custom_components.mtls_manager.const import (
    CONF_CF_API_TOKEN,
    CONF_CF_ZONE_ID,
    CONF_SSL_DIR,
)
from custom_components.mtls_manager.crypto import create_ca, sign_client_public_key
from custom_components.mtls_manager.manager import MtlsManager

from .conftest import InMemoryStore


async def test_cloudflare_issue_and_revoke(tmp_path: Path, socket_enabled) -> None:
    cf_ca_key, cf_ca_cert = create_ca("Mock Cloudflare Managed CA")
    calls: list[tuple[str, str]] = []

    async def handle_issue(request: web.Request) -> web.Response:
        calls.append(("POST", request.path))
        body = await request.json()
        csr = x509.load_pem_x509_csr(body["csr"].encode("ascii"))
        leaf = sign_client_public_key(
            ca_key=cf_ca_key,
            ca_cert=cf_ca_cert,
            subject=csr.subject,
            public_key=csr.public_key(),
            validity_days=body["validity_days"],
        )
        return web.json_response(
            {
                "success": True,
                "result": {
                    "id": "cf-cert-999",
                    "certificate": leaf.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                },
            }
        )

    async def handle_revoke(request: web.Request) -> web.Response:
        calls.append(("DELETE", request.path))
        return web.json_response({"success": True, "result": {"id": "cf-cert-999"}})

    mock_cf = web.Application()
    mock_cf.router.add_post("/zones/zone-123/client_certificates", handle_issue)
    mock_cf.router.add_delete("/zones/zone-123/client_certificates/cf-cert-999", handle_revoke)

    async with TestServer(mock_cf) as server, ClientSession() as session:
        cf_client = CloudflareClient(session, "zone-123", "secret-token")
        cf_client.BASE_URL = str(server.make_url("")).rstrip("/")

        manager = MtlsManager(
            store=InMemoryStore(),
            config={
                CONF_SSL_DIR: str(tmp_path / "ssl"),
                CONF_CF_ZONE_ID: "zone-123",
                CONF_CF_API_TOKEN: "secret-token",
            },
            cloudflare_client=cf_client,
        )
        await manager.async_load()

        device, p12_bytes, filename = await manager.async_issue_device(
            name="CF iPad",
            password="cf-password",
            validity_days=365,
            backend="cloudflare",
        )
        assert filename == "CF-iPad.p12"
        assert device["cf_cert_id"] == "cf-cert-999"
        key, cert, _ = pkcs12.load_key_and_certificates(p12_bytes, b"cf-password")
        assert key is not None and cert is not None

        revoked = await manager.async_revoke_device(device["id"])
        assert revoked["status"] == "revoked"

    assert ("POST", "/zones/zone-123/client_certificates") in calls
    assert ("DELETE", "/zones/zone-123/client_certificates/cf-cert-999") in calls


async def test_cloudflare_error_propagates(tmp_path: Path, socket_enabled) -> None:
    async def handle_err(_request: web.Request) -> web.Response:
        return web.json_response(
            {"success": False, "errors": [{"message": "Invalid token"}]},
            status=403,
        )

    mock_cf = web.Application()
    mock_cf.router.add_post("/zones/zone-123/client_certificates", handle_err)

    async with TestServer(mock_cf) as server, ClientSession() as session:
        cf_client = CloudflareClient(session, "zone-123", "bad-token")
        cf_client.BASE_URL = str(server.make_url("")).rstrip("/")

        manager = MtlsManager(
            store=InMemoryStore(),
            config={
                CONF_SSL_DIR: str(tmp_path / "ssl"),
                CONF_CF_ZONE_ID: "zone-123",
                CONF_CF_API_TOKEN: "bad-token",
            },
            cloudflare_client=cf_client,
        )
        await manager.async_load()

        with pytest.raises(CloudflareError, match="Invalid token"):
            await manager.async_issue_device(
                name="CF Fail",
                password="cf-password",
                validity_days=365,
                backend="cloudflare",
            )


async def test_cloudflare_sync_imports_existing_and_updates_revocations(
    tmp_path: Path, socket_enabled
) -> None:
    cf_ca_key, cf_ca_cert = create_ca("Mock Cloudflare Managed CA")
    _, cert_active = sign_client_public_key_pair(cf_ca_key, cf_ca_cert, "Dashboard Phone")
    _, cert_revoked = sign_client_public_key_pair(cf_ca_key, cf_ca_cert, "Old Tablet")

    remote_state = [
        {
            "id": "cf-existing-1",
            "status": "active",
            "common_name": "Dashboard Phone",
            "certificate": cert_active.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        },
        {
            "id": "cf-existing-2",
            "status": "revoked",
            "common_name": "Old Tablet",
            "certificate": cert_revoked.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        },
    ]

    async def handle_list(_request: web.Request) -> web.Response:
        return web.json_response(
            {
                "success": True,
                "result": remote_state,
                "result_info": {"page": 1, "total_pages": 1},
            }
        )

    mock_cf = web.Application()
    mock_cf.router.add_get("/zones/zone-123/client_certificates", handle_list)

    async with TestServer(mock_cf) as server, ClientSession() as session:
        cf_client = CloudflareClient(session, "zone-123", "secret-token")
        cf_client.BASE_URL = str(server.make_url("")).rstrip("/")

        manager = MtlsManager(
            store=InMemoryStore(),
            config={
                CONF_SSL_DIR: str(tmp_path / "ssl"),
                CONF_CF_ZONE_ID: "zone-123",
                CONF_CF_API_TOKEN: "secret-token",
            },
            cloudflare_client=cf_client,
        )
        # Initial load auto-syncs existing Cloudflare certs
        await manager.async_load()
        devices = manager.list_devices()
        assert len(devices) == 2
        by_cf_id = {d["cf_cert_id"]: d for d in devices}
        assert by_cf_id["cf-existing-1"]["name"] == "Dashboard Phone"
        assert by_cf_id["cf-existing-1"]["status"] == "active"
        assert by_cf_id["cf-existing-2"]["status"] == "revoked"

        # Simulate revocation in Cloudflare Dashboard, then re-sync
        remote_state[0]["status"] = "revoked"
        summary = await manager.async_sync_cloudflare_devices()
        assert summary == {"added": 0, "updated": 1, "total_remote": 2}
        by_cf_id_after = {d["cf_cert_id"]: d for d in manager.list_devices()}
        assert by_cf_id_after["cf-existing-1"]["status"] == "revoked"


def sign_client_public_key_pair(ca_key, ca_cert, cn: str):
    from custom_components.mtls_manager.crypto import issue_local_client_cert

    return issue_local_client_cert(ca_key=ca_key, ca_cert=ca_cert, device_name=cn)
