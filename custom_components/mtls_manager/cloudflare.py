"""Cloudflare Managed Client Certificates API client using aiohttp."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import aiohttp


class CloudflareError(RuntimeError):
    """Raised when the Cloudflare Client Certificates API returns an error."""


class CloudflareAuthError(CloudflareError):
    """Raised when Cloudflare rejects authentication or permissions (401/403)."""


@dataclass(frozen=True)
class CloudflareCertResult:
    cf_cert_id: str
    cert_pem: str


@dataclass(frozen=True)
class CloudflareListedCert:
    cf_cert_id: str
    cert_pem: str
    status: str  # "active" | "revoked" | "pending_revocation" | ...
    common_name: str
    serial_number: str
    issued_on: str
    expires_on: str


def _extract_error_msg(data: dict[str, Any], resp: aiohttp.ClientResponse) -> str:
    errors = data.get("errors") or []
    return (
        "; ".join(
            str(e.get("message", ""))
            for e in errors
            if isinstance(e, dict) and e.get("message")
        )
        or resp.reason
        or f"HTTP {resp.status}"
    )


class CloudflareClient:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(
        self,
        session: aiohttp.ClientSession,
        zone_id: str,
        api_token: str,
    ) -> None:
        self._session = session
        self.zone_id = zone_id.strip()
        self.api_token = api_token.strip()

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_token}",
            "Content-Type": "application/json",
        }

    async def _parse_json(self, resp: aiohttp.ClientResponse) -> dict[str, Any]:
        try:
            data = await resp.json()
        except Exception as exc:
            raise CloudflareError(
                f"Cloudflare API returned non-JSON response (HTTP {resp.status})"
            ) from exc
        if not isinstance(data, dict):
            raise CloudflareError(f"Cloudflare API returned unexpected JSON (HTTP {resp.status})")
        return data

    def _raise_for_error(self, data: dict[str, Any], resp: aiohttp.ClientResponse, prefix: str) -> None:
        if resp.status in (401, 403):
            raise CloudflareAuthError(f"Cloudflare authentication error: {_extract_error_msg(data, resp)}")
        if resp.status >= 400 or not data.get("success"):
            raise CloudflareError(f"{prefix}: {_extract_error_msg(data, resp)}")

    async def verify_credentials(self) -> None:
        """Verify Zone ID and API Token permissions with a lightweight GET."""
        url = (
            f"{self.BASE_URL}/zones/{quote(self.zone_id, safe='')}"
            "/client_certificates?per_page=1&page=1"
        )
        try:
            async with self._session.get(
                url, headers=self._headers(), timeout=aiohttp.ClientTimeout(total=15)
            ) as resp:
                data = await self._parse_json(resp)
                self._raise_for_error(data, resp, "Cloudflare API error")
        except aiohttp.ClientError as exc:
            raise CloudflareError(f"Could not connect to Cloudflare API: {exc}") from exc

    async def list_client_certificates(self) -> list[CloudflareListedCert]:
        """List all client certificates in the Cloudflare zone (paginated)."""
        certs: list[CloudflareListedCert] = []
        page = 1
        max_pages = 20

        while page <= max_pages:
            url = (
                f"{self.BASE_URL}/zones/{quote(self.zone_id, safe='')}"
                f"/client_certificates?status=all&per_page=50&page={page}"
            )
            async with self._session.get(
                url, headers=self._headers(), timeout=aiohttp.ClientTimeout(total=30)
            ) as resp:
                data = await self._parse_json(resp)
                self._raise_for_error(data, resp, "Cloudflare list error")

                items = data.get("result") or []
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    cf_id = str(item.get("id", "")).strip()
                    cert_pem = str(item.get("certificate", "")).strip()
                    if not cf_id or not cert_pem:
                        continue
                    certs.append(
                        CloudflareListedCert(
                            cf_cert_id=cf_id,
                            cert_pem=cert_pem,
                            status=str(item.get("status", "active")).lower(),
                            common_name=str(item.get("common_name", "")).strip(),
                            serial_number=str(item.get("serial_number", "")).strip(),
                            issued_on=str(item.get("issued_on", "")).strip(),
                            expires_on=str(item.get("expires_on", "")).strip(),
                        )
                    )

                result_info = data.get("result_info") or {}
                total_pages = int(result_info.get("total_pages") or 1)
                if page >= total_pages or not items:
                    break
                page += 1

        return certs

    async def issue_client_certificate(
        self,
        *,
        csr_pem: str,
        validity_days: int,
    ) -> CloudflareCertResult:
        url = f"{self.BASE_URL}/zones/{quote(self.zone_id, safe='')}/client_certificates"
        payload = {"csr": csr_pem, "validity_days": int(validity_days)}

        async with self._session.post(
            url, headers=self._headers(), json=payload, timeout=aiohttp.ClientTimeout(total=30)
        ) as resp:
            data = await self._parse_json(resp)
            self._raise_for_error(data, resp, "Cloudflare API error")
            result = data.get("result") or {}
            if not result.get("certificate"):
                raise CloudflareError("Cloudflare API returned no certificate")
            return CloudflareCertResult(
                cf_cert_id=str(result.get("id", "")),
                cert_pem=str(result["certificate"]),
            )

    async def revoke_client_certificate(self, cf_cert_id: str) -> None:
        if not cf_cert_id:
            raise CloudflareError("Missing Cloudflare certificate ID")
        url = (
            f"{self.BASE_URL}/zones/{quote(self.zone_id, safe='')}"
            f"/client_certificates/{quote(cf_cert_id, safe='')}"
        )

        async with self._session.delete(
            url, headers=self._headers(), timeout=aiohttp.ClientTimeout(total=30)
        ) as resp:
            data = await self._parse_json(resp)
            self._raise_for_error(data, resp, "Cloudflare revocation error")
