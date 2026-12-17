"""MtlsManager lifecycle, secret hygiene, CRL isolation, and HTTP view security tests."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

from custom_components.mtls_manager.const import (
    CONF_CA_COMMON_NAME,
    CONF_CRL_VALIDITY_DAYS,
    CONF_DEFAULT_VALIDITY_DAYS,
    CONF_SSL_DIR,
    DOMAIN,
)
from custom_components.mtls_manager.http_views import ALL_VIEWS
from custom_components.mtls_manager.manager import MtlsManager

from .conftest import InMemoryStore


def _build_aiohttp_app(manager: MtlsManager, *, is_admin: bool = True) -> web.Application:
    hass = SimpleNamespace(data={DOMAIN: {"manager": manager}})

    @web.middleware
    async def inject_user(request: web.Request, handler):
        request["hass_user"] = SimpleNamespace(is_admin=is_admin)
        return await handler(request)

    app = web.Application(middlewares=[inject_user])
    app["hass"] = hass

    for view_cls in ALL_VIEWS:
        view = view_cls()

        def _wrap(fn):
            async def _handler(req: web.Request) -> web.Response:
                return await fn(req, **req.match_info)

            return _handler

        if hasattr(view, "get"):
            app.router.add_get(view.url, _wrap(view.get))
        if hasattr(view, "post"):
            app.router.add_post(view.url, _wrap(view.post))
    return app


async def test_manager_and_http_views_full_lifecycle(tmp_path: Path, socket_enabled) -> None:
    store = InMemoryStore()
    ssl_dir = tmp_path / "ssl"
    updates: list[int] = []

    manager = MtlsManager(
        store=store,
        config={
            CONF_SSL_DIR: str(ssl_dir),
            CONF_CA_COMMON_NAME: "Home Test CA",
            CONF_DEFAULT_VALIDITY_DAYS: 3650,
            CONF_CRL_VALIDITY_DAYS: 30,
        },
        on_update=lambda: updates.append(1),
    )
    await manager.async_load()

    app = _build_aiohttp_app(manager, is_admin=True)
    async with TestClient(TestServer(app)) as client:
        # 1. Init CA
        resp = await client.post("/api/mtls_manager/ca/init", json={"common_name": "My Home CA"})
        assert resp.status == 200
        ca_data = (await resp.json())["ca"]
        assert ca_data["subject_cn"] == "My Home CA"
        assert "key_pem" not in ca_data  # Never leak private key!

        # Verify ssl_dir files never contain private keys
        assert (ssl_dir / "client-ca.pem").is_file()
        assert (ssl_dir / "client-crl.pem").is_file()
        assert b"PRIVATE KEY" not in (ssl_dir / "client-ca.pem").read_bytes()
        assert b"PRIVATE KEY" not in (ssl_dir / "client-crl.pem").read_bytes()

        # 2. Issue device .p12 (blank password & malformed inputs rejected with 400)
        bad = await client.post(
            "/api/mtls_manager/devices",
            json={"name": "Watch", "password": " ", "validity_days": 365, "backend": "local"},
        )
        assert bad.status == 400

        bad_json = await client.post("/api/mtls_manager/devices", data="not-json")
        assert bad_json.status == 400

        bad_days = await client.post(
            "/api/mtls_manager/devices",
            json={"name": "Watch", "password": "secret", "validity_days": None},
        )
        assert bad_days.status == 400

        bad_id = await client.post("/api/mtls_manager/devices/not-an-int/revoke")
        assert bad_id.status == 400

        bad_pem_id = await client.get("/api/mtls_manager/devices/not-an-int/cert.pem")
        assert bad_pem_id.status == 400

        ok = await client.post(
            "/api/mtls_manager/devices",
            json={
                "name": "Alex iPhone",
                "password": "my-secret-password",
                "validity_days": 3650,
                "backend": "local",
            },
        )
        assert ok.status == 200
        assert ok.headers["Content-Type"] == "application/x-pkcs12"
        assert ok.headers["Cache-Control"] == "no-store"
        p12_bytes = await ok.read()
        key, cert, cas = pkcs12.load_key_and_certificates(p12_bytes, b"my-secret-password")
        assert key is not None and cert is not None and cas and len(cas) == 1

        # Verify device private key is NEVER saved in HA Store
        assert store.data is not None
        assert len(store.data["devices"]) == 1
        assert "PRIVATE KEY" not in str(store.data["devices"][0])

        # 3. Pinned exports
        pems_resp = await client.get("/api/mtls_manager/export/pinned-certs.pem")
        assert "BEGIN CERTIFICATE" in await pems_resp.text()

        # 4. Revoke device -> updates CRL immediately
        dev_id = ok.headers["X-Device-Id"]
        rev = await client.post(f"/api/mtls_manager/devices/{dev_id}/revoke")
        assert rev.status == 200
        crl = x509.load_pem_x509_crl((ssl_dir / "client-crl.pem").read_bytes())
        assert cert.serial_number in [r.serial_number for r in crl]

        # 5. Rotate CA requires explicit confirmation, replaces CA, and keeps new CRL clean
        no_conf = await client.post("/api/mtls_manager/ca/rotate", json={"confirm": False})
        assert no_conf.status == 400

        old_ca_bytes = (ssl_dir / "client-ca.pem").read_bytes()
        rot = await client.post(
            "/api/mtls_manager/ca/rotate",
            json={"common_name": "Rotated CA", "confirm": True},
        )
        assert rot.status == 200
        assert (ssl_dir / "client-ca.pem").read_bytes() != old_ca_bytes

        # Refresh CRL after rotation: old-CA revoked serial must NOT leak into new CA's CRL
        ref = await client.post("/api/mtls_manager/ca/refresh_crl")
        assert ref.status == 200
        new_crl = x509.load_pem_x509_crl((ssl_dir / "client-crl.pem").read_bytes())
        assert list(new_crl) == []


async def test_non_admin_is_rejected_and_all_views_require_auth(
    tmp_path: Path, socket_enabled
) -> None:
    assert all(view_cls.requires_auth is True for view_cls in ALL_VIEWS)

    manager = MtlsManager(
        store=InMemoryStore(),
        config={CONF_SSL_DIR: str(tmp_path / "ssl")},
    )
    await manager.async_load()
    app = _build_aiohttp_app(manager, is_admin=False)
    async with TestClient(TestServer(app)) as client:
        resp = await client.get("/api/mtls_manager/status")
        assert resp.status == 403
        resp2 = await client.post("/api/mtls_manager/ca/init", json={})
        assert resp2.status == 403


async def test_readonly_ssl_dir_returns_clear_400(tmp_path: Path, socket_enabled) -> None:
    ro_dir = tmp_path / "ro_ssl"
    ro_dir.mkdir()
    ro_dir.chmod(0o555)
    try:
        manager = MtlsManager(
            store=InMemoryStore(),
            config={CONF_SSL_DIR: str(ro_dir)},
        )
        await manager.async_load()
        app = _build_aiohttp_app(manager, is_admin=True)
        async with TestClient(TestServer(app)) as client:
            resp = await client.post("/api/mtls_manager/ca/init", json={"common_name": "Test CA"})
            assert resp.status == 400
            body = await resp.json()
            assert "/config/ssl" in body["error"]
    finally:
        ro_dir.chmod(0o755)


def test_versions_stay_in_sync() -> None:
    """Prevent version drift across manifest.json, const.py, and pyproject.toml."""
    import json
    import tomllib

    from custom_components.mtls_manager.const import VERSION

    repo_root = Path(__file__).resolve().parents[1]
    manifest = json.loads(
        (repo_root / "custom_components" / "mtls_manager" / "manifest.json").read_text(
            encoding="utf-8"
        )
    )
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    assert manifest["version"] == VERSION == pyproject["project"]["version"]


async def test_next_expiring_device_and_legacy_p12(tmp_path: Path) -> None:
    """get_next_expiring_device returns soonest active device and legacy_p12 builds valid bundle."""
    from cryptography.hazmat.primitives.serialization import pkcs12

    manager = MtlsManager(
        store=InMemoryStore(),
        config={CONF_SSL_DIR: str(tmp_path)},
    )
    await manager.async_load()
    assert manager.get_next_expiring_device() is None

    await manager.async_init_ca("Expiry Test CA", rotate=False)
    dev_long, _, _ = await manager.async_issue_device(
        name="Long Cert", password="pw1", validity_days=365
    )
    dev_short, legacy_bytes, _ = await manager.async_issue_device(
        name="Short Cert", password="pw2", validity_days=10, legacy_p12=True
    )
    key, cert, _ = pkcs12.load_key_and_certificates(legacy_bytes, b"pw2")
    assert key is not None and cert is not None

    nxt = manager.get_next_expiring_device()
    assert nxt is not None
    assert nxt[0]["id"] == dev_short["id"]
    assert 8 <= nxt[1] <= 10

    await manager.async_revoke_device(dev_short["id"])
    nxt_after = manager.get_next_expiring_device()
    assert nxt_after is not None
    assert nxt_after[0]["id"] == dev_long["id"]
    assert nxt_after[1] >= 360
