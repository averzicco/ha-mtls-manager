"""Core manager for mTLS Client CA, device certificates, CRLs, and Cloudflare."""

from __future__ import annotations

import asyncio
from datetime import datetime
import logging
from pathlib import Path
from typing import Any, Callable

from .cloudflare import CloudflareClient, CloudflareError
from .const import (
    CA_MODE_BOTH,
    CA_MODE_CLOUDFLARE,
    CA_MODE_LOCAL,
    CONF_CA_COMMON_NAME,
    CONF_CA_MODE,
    CONF_CF_API_TOKEN,
    CONF_CF_ZONE_ID,
    CONF_CRL_VALIDITY_DAYS,
    CONF_DEFAULT_VALIDITY_DAYS,
    CONF_SSL_DIR,
    DEFAULT_CA_COMMON_NAME,
    DEFAULT_CA_MODE,
    DEFAULT_CA_VALIDITY_DAYS,
    DEFAULT_CRL_VALIDITY_DAYS,
    DEFAULT_VALIDITY_DAYS,
)
from .crypto import (
    atomic_write_bytes,
    build_crl,
    build_p12,
    cert_to_metadata,
    create_ca,
    create_csr,
    issue_local_client_cert,
    load_certificate_pem,
    load_private_key_pem,
    private_key_to_pem,
    sanitize_filename,
    split_pem_certificates,
    utc_now,
)

_LOGGER = logging.getLogger(__name__)


def _empty_state() -> dict[str, Any]:
    return {
        "ca": None,
        "next_device_id": 1,
        "devices": [],
    }


class MtlsManager:
    """Manages private CA state in HA .storage and public PEM/CRL files in ssl_dir."""

    def __init__(
        self,
        *,
        store: Any,
        config: dict[str, Any],
        cloudflare_client: CloudflareClient | None = None,
        run_in_executor: Callable[..., Any] | None = None,
        on_update: Callable[[], None] | None = None,
    ) -> None:
        self._store = store
        self._config = dict(config)
        self._cloudflare = cloudflare_client
        self._run_in_executor = run_in_executor
        self._on_update = on_update
        self._lock = asyncio.Lock()
        self._state: dict[str, Any] = _empty_state()

    # --- Configuration Properties ---

    @property
    def ssl_dir(self) -> Path:
        return Path(self._config.get(CONF_SSL_DIR, "/config/ssl"))

    @property
    def ssl_ca_path(self) -> Path:
        return self.ssl_dir / "client-ca.pem"

    @property
    def ssl_crl_path(self) -> Path:
        return self.ssl_dir / "client-crl.pem"

    @property
    def ca_common_name(self) -> str:
        return str(self._config.get(CONF_CA_COMMON_NAME) or DEFAULT_CA_COMMON_NAME).strip()

    @property
    def default_validity_days(self) -> int:
        return max(
            1,
            min(3650, int(self._config.get(CONF_DEFAULT_VALIDITY_DAYS, DEFAULT_VALIDITY_DAYS))),
        )

    @property
    def crl_validity_days(self) -> int:
        return max(
            1,
            min(365, int(self._config.get(CONF_CRL_VALIDITY_DAYS, DEFAULT_CRL_VALIDITY_DAYS))),
        )

    @property
    def ca_mode(self) -> str:
        raw = self._config.get(CONF_CA_MODE)
        if raw in (CA_MODE_LOCAL, CA_MODE_CLOUDFLARE, CA_MODE_BOTH):
            return str(raw)
        if (
            self._cloudflare is not None
            and str(self._config.get(CONF_CF_ZONE_ID, "")).strip()
            and str(self._config.get(CONF_CF_API_TOKEN, "")).strip()
        ):
            return CA_MODE_BOTH
        return DEFAULT_CA_MODE

    @property
    def local_ca_enabled(self) -> bool:
        return self.ca_mode in (CA_MODE_LOCAL, CA_MODE_BOTH)

    @property
    def cloudflare_enabled(self) -> bool:
        return (
            self.ca_mode in (CA_MODE_CLOUDFLARE, CA_MODE_BOTH)
            and self._cloudflare is not None
            and bool(
                str(self._config.get(CONF_CF_ZONE_ID, "")).strip()
                and str(self._config.get(CONF_CF_API_TOKEN, "")).strip()
            )
        )

    # --- Lifecycle & Persistence ---

    async def _exec(self, func: Callable[..., Any], *args: Any) -> Any:
        if self._run_in_executor is not None:
            return await self._run_in_executor(func, *args)
        return func(*args)

    async def async_load(self) -> None:
        stored = await self._store.async_load()
        if isinstance(stored, dict):
            self._state = {
                "ca": stored.get("ca"),
                "next_device_id": int(stored.get("next_device_id", 1)),
                "devices": list(stored.get("devices", [])),
            }
        else:
            self._state = _empty_state()
        if self.local_ca_enabled:
            await self.async_sync_ssl_files()
        if self.cloudflare_enabled:
            try:
                await self.async_sync_cloudflare_devices()
            except Exception:
                _LOGGER.warning(
                    "Initial Cloudflare client certificate sync failed; use Sync button to retry",
                    exc_info=True,
                )

    async def _async_save(self) -> None:
        await self._store.async_save(self._state)
        if self._on_update is not None:
            self._on_update()

    # --- Read-Only Views (Never Expose Private Key) ---

    def get_public_ca(self) -> dict[str, Any] | None:
        ca = self._state.get("ca")
        if not ca:
            return None
        return {
            "subject_cn": ca["subject_cn"],
            "serial_hex": ca["serial_hex"],
            "fingerprint_sha256": ca["fingerprint_sha256"],
            "not_before": ca["not_before"],
            "not_after": ca["not_after"],
            "cert_pem": ca["cert_pem"],
            "crl_next_update": ca.get("crl_next_update"),
            "created_at": ca["created_at"],
        }

    def list_devices(self) -> list[dict[str, Any]]:
        return [dict(d) for d in reversed(self._state["devices"])]

    def get_device(self, device_id: int) -> dict[str, Any] | None:
        for d in self._state["devices"]:
            if int(d["id"]) == int(device_id):
                return dict(d)
        return None

    def get_next_expiring_device(self) -> tuple[dict[str, Any], int] | None:
        """Return (device, days_remaining) for the soonest-expiring active visible device."""
        now = utc_now()
        soonest: tuple[dict[str, Any], int] | None = None
        for dev in self.list_visible_devices():
            if dev.get("status") != "active" or not dev.get("expires_at"):
                continue
            try:
                expires = datetime.fromisoformat(dev["expires_at"])
            except ValueError:
                continue
            days = max(0, int((expires - now).total_seconds() // 86400))
            if soonest is None or days < soonest[1]:
                soonest = (dev, days)
        return soonest

    async def async_get_status(self) -> dict[str, Any]:
        """Return status without blocking the event loop on filesystem checks."""
        if self.local_ca_enabled:
            ca_exists, crl_exists = await self._exec(
                lambda: (self.ssl_ca_path.is_file(), self.ssl_crl_path.is_file())
            )
        else:
            ca_exists, crl_exists = False, False
        return self._build_status(ssl_ca_exists=ca_exists, ssl_crl_exists=crl_exists)

    def get_status(self) -> dict[str, Any]:
        ca_exists = self.ssl_ca_path.is_file() if self.local_ca_enabled else False
        crl_exists = self.ssl_crl_path.is_file() if self.local_ca_enabled else False
        return self._build_status(ssl_ca_exists=ca_exists, ssl_crl_exists=crl_exists)

    def _build_status(self, *, ssl_ca_exists: bool, ssl_crl_exists: bool) -> dict[str, Any]:
        devices = self.list_devices()
        active_count = sum(1 for d in devices if d["status"] == "active")
        return {
            "ca_mode": self.ca_mode,
            "local_ca_enabled": self.local_ca_enabled,
            "ca": self.get_public_ca() if self.local_ca_enabled else None,
            "devices": devices,
            "active_count": active_count,
            "ssl_dir": str(self.ssl_dir),
            "ssl_ca_path": str(self.ssl_ca_path),
            "ssl_crl_path": str(self.ssl_crl_path),
            "ssl_ca_exists": ssl_ca_exists,
            "ssl_crl_exists": ssl_crl_exists,
            "ca_common_name": self.ca_common_name,
            "default_validity_days": self.default_validity_days,
            "crl_validity_days": self.crl_validity_days,
            "cloudflare_enabled": self.cloudflare_enabled,
        }

    # --- CA & CRL Operations ---

    async def async_init_ca(
        self, common_name: str | None = None, *, rotate: bool = False
    ) -> dict[str, Any]:
        if not self.local_ca_enabled:
            raise ValueError("Local Client CA is disabled in integration options")
        async with self._lock:
            if self._state.get("ca") and not rotate:
                raise ValueError("Client CA is already initialized. Use Rotate CA to replace it.")

            cn = (common_name or self.ca_common_name).strip()
            if rotate:
                now_iso = utc_now().isoformat()
                for dev in self._state["devices"]:
                    if dev["backend"] == "local" and dev["status"] == "active":
                        dev["status"] = "revoked"
                        dev["revoked_at"] = dev.get("revoked_at") or now_iso

            ca_key, ca_cert = await self._exec(create_ca, cn, DEFAULT_CA_VALIDITY_DAYS)
            meta = cert_to_metadata(ca_cert)
            ca_key_pem = private_key_to_pem(ca_key)

            _, crl_bytes, next_update = await self._exec(
                lambda: build_crl(
                    ca_key=ca_key,
                    ca_cert=ca_cert,
                    revoked_entries=[],
                    validity_days=self.crl_validity_days,
                    crl_number=1,
                )
            )

            await self._exec(
                atomic_write_bytes, self.ssl_ca_path, meta.cert_pem.encode("ascii"), 0o644
            )
            await self._exec(atomic_write_bytes, self.ssl_crl_path, crl_bytes, 0o644)

            self._state["ca"] = {
                "subject_cn": meta.subject_cn,
                "serial_hex": meta.serial_hex,
                "fingerprint_sha256": meta.fingerprint_sha256,
                "not_before": meta.not_before.isoformat(),
                "not_after": meta.not_after.isoformat(),
                "cert_pem": meta.cert_pem,
                "key_pem": ca_key_pem,  # Stored ONLY in HA private .storage
                "crl_number": 1,
                "crl_next_update": next_update.isoformat(),
                "created_at": utc_now().isoformat(),
            }
            await self._async_save()
            public_ca = self.get_public_ca()
            assert public_ca is not None
            return public_ca

    async def async_refresh_crl(self) -> datetime | None:
        async with self._lock:
            return await self._async_refresh_crl_locked()

    async def _async_refresh_crl_locked(self) -> datetime | None:
        ca = self._state.get("ca")
        if not ca or not ca.get("key_pem"):
            return None

        ca_key = load_private_key_pem(ca["key_pem"])
        ca_cert = load_certificate_pem(ca["cert_pem"])
        active_ca_fp = ca["fingerprint_sha256"]

        # Only emit revoked serials belonging to the current active CA
        revoked_entries: list[tuple[str, datetime]] = []
        for dev in self._state["devices"]:
            if dev["backend"] != "local" or dev["status"] != "revoked":
                continue
            dev_ca_fp = dev.get("ca_fingerprint")
            if dev_ca_fp is not None and dev_ca_fp != active_ca_fp:
                continue
            rev_iso = dev.get("revoked_at") or utc_now().isoformat()
            revoked_entries.append((dev["serial_hex"], datetime.fromisoformat(rev_iso)))

        next_crl_number = int(ca.get("crl_number", 0)) + 1
        _, crl_bytes, next_update = await self._exec(
            lambda: build_crl(
                ca_key=ca_key,
                ca_cert=ca_cert,
                revoked_entries=revoked_entries,
                validity_days=self.crl_validity_days,
                crl_number=next_crl_number,
            )
        )
        await self._exec(atomic_write_bytes, self.ssl_crl_path, crl_bytes, 0o644)
        ca["crl_number"] = next_crl_number
        ca["crl_next_update"] = next_update.isoformat()
        await self._async_save()
        return next_update

    async def async_sync_ssl_files(self) -> None:
        """Ensure ssl_dir/client-ca.pem and client-crl.pem exist and match state."""
        async with self._lock:
            ca = self._state.get("ca")
            if not ca:
                return
            expected = ca["cert_pem"].encode("ascii")

            def _ensure_ca_file() -> None:
                if not self.ssl_ca_path.is_file() or self.ssl_ca_path.read_bytes() != expected:
                    atomic_write_bytes(self.ssl_ca_path, expected, 0o644)

            await self._exec(_ensure_ca_file)
            await self._async_refresh_crl_locked()

    # --- Device Issuance & Revocation ---

    async def async_issue_device(
        self,
        *,
        name: str,
        password: str,
        validity_days: int | None = None,
        backend: str = "local",
        legacy_p12: bool = False,
    ) -> tuple[dict[str, Any], bytes, str]:
        device_name = name.strip()
        if not device_name:
            raise ValueError("Device name is required")
        if not password or not password.strip():
            raise ValueError(
                "A non-empty .p12 password is required (iOS/macOS reject empty passphrases)"
            )
        days = validity_days if validity_days is not None else self.default_validity_days
        if days < 1 or days > 3650:
            raise ValueError("Validity must be between 1 and 3650 days")

        if backend == "local":
            if not self.local_ca_enabled:
                raise ValueError("Local Client CA is disabled in integration options")
            async with self._lock:
                ca = self._state.get("ca")
                if not ca or not ca.get("key_pem"):
                    raise ValueError("Local Client CA is not initialized yet")
                ca_key = load_private_key_pem(ca["key_pem"])
                ca_cert = load_certificate_pem(ca["cert_pem"])
                ca_fp = ca["fingerprint_sha256"]

                def _issue() -> tuple[Any, bytes]:
                    dev_key, leaf_cert = issue_local_client_cert(
                        ca_key=ca_key,
                        ca_cert=ca_cert,
                        device_name=device_name,
                        validity_days=days,
                    )
                    p12 = build_p12(
                        friendly_name=device_name,
                        private_key=dev_key,
                        leaf_cert=leaf_cert,
                        ca_certs=[ca_cert],
                        password=password,
                        legacy_encryption=legacy_p12,
                    )
                    return cert_to_metadata(leaf_cert), p12

                meta, p12_bytes = await self._exec(_issue)
                device = self._append_device_locked(
                    name=device_name,
                    backend="local",
                    meta=meta,
                    cf_cert_id=None,
                    ca_fingerprint=ca_fp,
                )
                await self._async_save()

        elif backend == "cloudflare":
            if not self.cloudflare_enabled or self._cloudflare is None:
                raise ValueError(
                    "Cloudflare backend is not configured (set Zone ID and API Token in integration options)"
                )
            dev_key, csr_pem = await self._exec(create_csr, device_name)
            cf_result = await self._cloudflare.issue_client_certificate(
                csr_pem=csr_pem, validity_days=days
            )
            certs = split_pem_certificates(cf_result.cert_pem)
            if not certs:
                raise CloudflareError("Cloudflare returned an unparseable certificate")
            leaf_cert = certs[0]
            chain_certs = certs[1:] or None
            p12_bytes = await self._exec(
                lambda: build_p12(
                    friendly_name=device_name,
                    private_key=dev_key,
                    leaf_cert=leaf_cert,
                    ca_certs=chain_certs,
                    password=password,
                    legacy_encryption=legacy_p12,
                )
            )
            meta = cert_to_metadata(leaf_cert)
            async with self._lock:
                device = self._append_device_locked(
                    name=device_name,
                    backend="cloudflare",
                    meta=meta,
                    cf_cert_id=cf_result.cf_cert_id,
                    ca_fingerprint=None,
                )
                await self._async_save()
        else:
            raise ValueError(f"Unsupported backend: {backend}")

        filename = f"{sanitize_filename(device_name)}.p12"
        return device, p12_bytes, filename

    def _append_device_locked(
        self,
        *,
        name: str,
        backend: str,
        meta: Any,
        cf_cert_id: str | None,
        ca_fingerprint: str | None,
    ) -> dict[str, Any]:
        dev_id = int(self._state["next_device_id"])
        self._state["next_device_id"] = dev_id + 1
        record = {
            "id": dev_id,
            "name": name,
            "backend": backend,
            "serial_hex": meta.serial_hex,
            "fingerprint_sha256": meta.fingerprint_sha256,
            "cert_pem": meta.cert_pem,
            "cf_cert_id": cf_cert_id,
            "ca_fingerprint": ca_fingerprint,
            "issued_at": meta.not_before.isoformat(),
            "expires_at": meta.not_after.isoformat(),
            "status": "active",
            "revoked_at": None,
        }
        self._state["devices"].append(record)
        return dict(record)

    async def async_revoke_device(self, device_id: int) -> dict[str, Any]:
        target = self.get_device(device_id)
        if not target:
            raise KeyError(f"Device {device_id} not found")
        if target["status"] == "revoked":
            return target

        if target["backend"] == "cloudflare" and target.get("cf_cert_id"):
            if not self.cloudflare_enabled or self._cloudflare is None:
                raise ValueError("Cloudflare backend is not configured; cannot revoke remote cert")
            await self._cloudflare.revoke_client_certificate(target["cf_cert_id"])

        async with self._lock:
            updated: dict[str, Any] | None = None
            for dev in self._state["devices"]:
                if int(dev["id"]) == int(device_id):
                    dev["status"] = "revoked"
                    dev["revoked_at"] = dev.get("revoked_at") or utc_now().isoformat()
                    updated = dict(dev)
                    break
            if updated is None:
                raise KeyError(f"Device {device_id} not found")

            if updated["backend"] == "local":
                await self._async_refresh_crl_locked()
            else:
                await self._async_save()
            return updated

    async def async_sync_cloudflare_devices(self) -> dict[str, int]:
        """Fetch existing Cloudflare Client Certificates and merge into local state."""
        if not self.cloudflare_enabled or self._cloudflare is None:
            raise ValueError(
                "Cloudflare backend is not configured (set Zone ID and API Token in integration options)"
            )

        remote_certs = await self._cloudflare.list_client_certificates()
        added = 0
        updated = 0

        async with self._lock:
            by_cf_id: dict[str, dict[str, Any]] = {
                str(d["cf_cert_id"]): d
                for d in self._state["devices"]
                if d.get("backend") == "cloudflare" and d.get("cf_cert_id")
            }

            for rc in remote_certs:
                norm_status = "active" if rc.status == "active" else "revoked"
                existing = by_cf_id.get(rc.cf_cert_id)
                if existing is not None:
                    if existing["status"] != norm_status:
                        existing["status"] = norm_status
                        if norm_status == "revoked" and not existing.get("revoked_at"):
                            existing["revoked_at"] = utc_now().isoformat()
                        elif norm_status == "active":
                            existing["revoked_at"] = None
                        updated += 1
                    continue

                certs = split_pem_certificates(rc.cert_pem)
                if not certs:
                    continue
                meta = cert_to_metadata(certs[0])
                name = (
                    rc.common_name
                    or meta.subject_cn
                    or f"Cloudflare-{rc.cf_cert_id[:8]}"
                )
                dev = self._append_device_locked(
                    name=name,
                    backend="cloudflare",
                    meta=meta,
                    cf_cert_id=rc.cf_cert_id,
                    ca_fingerprint=None,
                )
                if norm_status == "revoked":
                    for stored in self._state["devices"]:
                        if stored["id"] == dev["id"]:
                            stored["status"] = "revoked"
                            stored["revoked_at"] = utc_now().isoformat()
                            break
                added += 1

            if added or updated:
                await self._async_save()

        return {"added": added, "updated": updated, "total_remote": len(remote_certs)}

    def list_visible_devices(self) -> list[dict[str, Any]]:
        """Return devices belonging to currently enabled CA backend(s)."""
        return [
            d
            for d in self.list_devices()
            if (d["backend"] == "local" and self.local_ca_enabled)
            or (d["backend"] == "cloudflare" and self.cloudflare_enabled)
        ]

    def export_pinned_pems(self) -> str:
        active = [d for d in self.list_visible_devices() if d["status"] == "active"]
        return "\n".join(d["cert_pem"].strip() for d in active) + ("\n" if active else "")

    def export_pinned_fingerprints(self) -> str:
        active = [d for d in self.list_visible_devices() if d["status"] == "active"]
        lines = [f"{d['fingerprint_sha256']}  # {d['name']} ({d['backend']})" for d in active]
        return "\n".join(lines) + ("\n" if lines else "")
