"""Admin-only HTTP API views for mTLS Client CA Manager."""

from __future__ import annotations

from typing import Any

from aiohttp import web

from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant

from .cloudflare import CloudflareAuthError, CloudflareError
from .const import DOMAIN
from .crypto import sanitize_filename
from .manager import MtlsManager


def _get_manager(hass: HomeAssistant) -> MtlsManager | None:
    domain_data = hass.data.get(DOMAIN)
    if not isinstance(domain_data, dict):
        return None
    return domain_data.get("manager")


def _trigger_reauth(hass: HomeAssistant) -> None:
    domain_data = hass.data.get(DOMAIN)
    if isinstance(domain_data, dict):
        entry = domain_data.get("entry")
        if entry is not None and hasattr(entry, "async_start_reauth"):
            entry.async_start_reauth(hass)


def _require_admin(request: web.Request) -> web.Response | None:
    user = request.get("hass_user")
    if user is None or not getattr(user, "is_admin", False):
        return web.json_response({"error": "Administrator privileges required"}, status=403)
    return None


async def _read_json_dict(
    request: web.Request, *, allow_empty: bool = False
) -> tuple[dict[str, Any] | None, web.Response | None]:
    if allow_empty and not request.can_read_body:
        return {}, None
    try:
        raw = await request.json()
    except Exception:
        return None, web.json_response({"error": "Invalid JSON payload"}, status=400)
    if not isinstance(raw, dict):
        return None, web.json_response({"error": "JSON body must be an object"}, status=400)
    return raw, None


def _parse_int(value: Any, name: str) -> tuple[int | None, web.Response | None]:
    if isinstance(value, bool):
        return None, web.json_response({"error": f"Invalid integer for {name}"}, status=400)
    try:
        return int(value), None
    except (TypeError, ValueError):
        return None, web.json_response({"error": f"Invalid integer for {name}"}, status=400)


class MtlsStatusView(HomeAssistantView):
    url = "/api/mtls_manager/status"
    name = "api:mtls_manager:status"
    requires_auth = True

    async def get(self, request: web.Request) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.json_response({"error": "Integration not loaded"}, status=503)
        return web.json_response(await mgr.async_get_status())


class MtlsCaInitView(HomeAssistantView):
    url = "/api/mtls_manager/ca/init"
    name = "api:mtls_manager:ca_init"
    requires_auth = True

    async def post(self, request: web.Request) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.json_response({"error": "Integration not loaded"}, status=503)
        body, err = await _read_json_dict(request, allow_empty=True)
        if err is not None:
            return err
        assert body is not None
        cn = str(body.get("common_name", "")).strip() or None
        try:
            ca = await mgr.async_init_ca(cn, rotate=False)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except OSError as exc:
            return web.json_response(
                {
                    "error": (
                        f"Cannot write SSL files to {mgr.ssl_dir}: {exc.strerror or exc}. "
                        "Update SSL output directory to /config/ssl in integration options."
                    )
                },
                status=400,
            )
        return web.json_response({"ca": ca})


class MtlsCaRotateView(HomeAssistantView):
    url = "/api/mtls_manager/ca/rotate"
    name = "api:mtls_manager:ca_rotate"
    requires_auth = True

    async def post(self, request: web.Request) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.json_response({"error": "Integration not loaded"}, status=503)
        body, err = await _read_json_dict(request, allow_empty=False)
        if err is not None:
            return err
        assert body is not None
        if body.get("confirm") is not True:
            return web.json_response(
                {"error": "Explicit confirmation required to rotate CA"}, status=400
            )
        cn = str(body.get("common_name", "")).strip() or None
        try:
            ca = await mgr.async_init_ca(cn, rotate=True)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except OSError as exc:
            return web.json_response(
                {
                    "error": (
                        f"Cannot write SSL files to {mgr.ssl_dir}: {exc.strerror or exc}. "
                        "Update SSL output directory to /config/ssl in integration options."
                    )
                },
                status=400,
            )
        return web.json_response({"ca": ca})


class MtlsCaRefreshCrlView(HomeAssistantView):
    url = "/api/mtls_manager/ca/refresh_crl"
    name = "api:mtls_manager:ca_refresh_crl"
    requires_auth = True

    async def post(self, request: web.Request) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.json_response({"error": "Integration not loaded"}, status=503)
        try:
            next_update = await mgr.async_refresh_crl()
        except OSError as exc:
            return web.json_response(
                {
                    "error": (
                        f"Cannot write CRL to {mgr.ssl_dir}: {exc.strerror or exc}. "
                        "Update SSL output directory to /config/ssl in integration options."
                    )
                },
                status=400,
            )
        if next_update is None:
            return web.json_response({"error": "Client CA is not initialized"}, status=400)
        return web.json_response({"crl_next_update": next_update.isoformat()})


class MtlsCaDownloadView(HomeAssistantView):
    url = "/api/mtls_manager/ca/download.pem"
    name = "api:mtls_manager:ca_download"
    requires_auth = True

    async def get(self, request: web.Request) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.Response(text="Integration not loaded", status=503)
        ca = mgr.get_public_ca()
        if not ca:
            return web.Response(text="Client CA not initialized", status=404)
        return web.Response(
            text=ca["cert_pem"],
            content_type="application/x-pem-file",
            headers={
                "Content-Disposition": 'attachment; filename="client-ca.pem"',
                "Cache-Control": "no-store",
            },
        )


class MtlsDevicesView(HomeAssistantView):
    url = "/api/mtls_manager/devices"
    name = "api:mtls_manager:devices"
    requires_auth = True

    async def post(self, request: web.Request) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.json_response({"error": "Integration not loaded"}, status=503)
        body, err = await _read_json_dict(request, allow_empty=False)
        if err is not None:
            return err
        assert body is not None

        raw_days = body.get("validity_days", mgr.default_validity_days)
        validity_days, days_err = _parse_int(raw_days, "validity_days")
        if days_err is not None:
            return days_err
        assert validity_days is not None

        try:
            device, p12_bytes, filename = await mgr.async_issue_device(
                name=str(body.get("name", "")),
                password=str(body.get("password", "")),
                validity_days=validity_days,
                backend=str(body.get("backend", "local")),
                legacy_p12=bool(body.get("legacy_p12", False)),
            )
        except CloudflareAuthError as exc:
            _trigger_reauth(request.app["hass"])
            return web.json_response({"error": str(exc)}, status=401)
        except (ValueError, CloudflareError) as exc:
            return web.json_response({"error": str(exc)}, status=400)

        return web.Response(
            body=p12_bytes,
            content_type="application/x-pkcs12",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
                "X-Device-Id": str(device["id"]),
                "X-Device-Fingerprint": device["fingerprint_sha256"],
            },
        )


class MtlsDeviceRevokeView(HomeAssistantView):
    url = "/api/mtls_manager/devices/{device_id}/revoke"
    name = "api:mtls_manager:device_revoke"
    requires_auth = True

    async def post(self, request: web.Request, device_id: str) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.json_response({"error": "Integration not loaded"}, status=503)
        parsed_id, id_err = _parse_int(device_id, "device_id")
        if id_err is not None:
            return id_err
        assert parsed_id is not None

        try:
            dev = await mgr.async_revoke_device(parsed_id)
        except KeyError as exc:
            return web.json_response({"error": str(exc)}, status=404)
        except CloudflareAuthError as exc:
            _trigger_reauth(request.app["hass"])
            return web.json_response({"error": str(exc)}, status=401)
        except (ValueError, CloudflareError) as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except OSError as exc:
            return web.json_response(
                {
                    "error": (
                        f"Cannot write CRL to {mgr.ssl_dir}: {exc.strerror or exc}. "
                        "Update SSL output directory to /config/ssl in integration options."
                    )
                },
                status=400,
            )
        return web.json_response({"device": dev})


class MtlsDevicePemView(HomeAssistantView):
    url = "/api/mtls_manager/devices/{device_id}/cert.pem"
    name = "api:mtls_manager:device_pem"
    requires_auth = True

    async def get(self, request: web.Request, device_id: str) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.Response(text="Integration not loaded", status=503)
        parsed_id, id_err = _parse_int(device_id, "device_id")
        if id_err is not None:
            return id_err
        assert parsed_id is not None

        dev = mgr.get_device(parsed_id)
        if not dev:
            return web.Response(text="Device not found", status=404)
        fname = f"{sanitize_filename(dev['name'])}.pem"
        return web.Response(
            text=dev["cert_pem"],
            content_type="application/x-pem-file",
            headers={
                "Content-Disposition": f'attachment; filename="{fname}"',
                "Cache-Control": "no-store",
            },
        )


class MtlsPinnedPemsView(HomeAssistantView):
    url = "/api/mtls_manager/export/pinned-certs.pem"
    name = "api:mtls_manager:export_pems"
    requires_auth = True

    async def get(self, request: web.Request) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.Response(text="Integration not loaded", status=503)
        return web.Response(
            text=mgr.export_pinned_pems(),
            content_type="application/x-pem-file",
            headers={
                "Content-Disposition": 'attachment; filename="pinned-client-certs.pem"',
                "Cache-Control": "no-store",
            },
        )


class MtlsPinnedFingerprintsView(HomeAssistantView):
    url = "/api/mtls_manager/export/pinned-fingerprints.txt"
    name = "api:mtls_manager:export_fingerprints"
    requires_auth = True

    async def get(self, request: web.Request) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.Response(text="Integration not loaded", status=503)
        return web.Response(
            text=mgr.export_pinned_fingerprints(),
            content_type="text/plain",
            headers={
                "Content-Disposition": 'attachment; filename="pinned-client-fingerprints.txt"',
                "Cache-Control": "no-store",
            },
        )


class MtlsCloudflareSyncView(HomeAssistantView):
    url = "/api/mtls_manager/cloudflare/sync"
    name = "api:mtls_manager:cloudflare_sync"
    requires_auth = True

    async def post(self, request: web.Request) -> web.Response:
        if denied := _require_admin(request):
            return denied
        mgr = _get_manager(request.app["hass"])
        if mgr is None:
            return web.json_response({"error": "Integration not loaded"}, status=503)
        try:
            summary = await mgr.async_sync_cloudflare_devices()
        except CloudflareAuthError as exc:
            _trigger_reauth(request.app["hass"])
            return web.json_response({"error": str(exc)}, status=401)
        except (ValueError, CloudflareError) as exc:
            return web.json_response({"error": str(exc)}, status=400)
        return web.json_response(summary)


ALL_VIEWS: list[type[HomeAssistantView]] = [
    MtlsStatusView,
    MtlsCaInitView,
    MtlsCaRotateView,
    MtlsCaRefreshCrlView,
    MtlsCaDownloadView,
    MtlsDevicesView,
    MtlsDeviceRevokeView,
    MtlsDevicePemView,
    MtlsPinnedPemsView,
    MtlsPinnedFingerprintsView,
    MtlsCloudflareSyncView,
]
