"""Cloudflare Managed Client Certificates API client using aiohttp."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote

import aiohttp


class CloudflareError(RuntimeError):
    """Raised when the Cloudflare Client Certificates API returns an error."""


@dataclass(frozen=True)
class CloudflareCertResult:
    cf_cert_id: str
    cert_pem: str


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
            try:
                data = await resp.json()
            except Exception as exc:
                raise CloudflareError(
                    f"Cloudflare API returned non-JSON response (HTTP {resp.status})"
                ) from exc

            result = data.get("result") or {}
            if resp.status >= 400 or not data.get("success") or not result.get("certificate"):
                errors = data.get("errors") or []
                msg = "; ".join(
                    str(e.get("message", ""))
                    for e in errors
                    if isinstance(e, dict) and e.get("message")
                ) or resp.reason or f"HTTP {resp.status}"
                raise CloudflareError(f"Cloudflare API error: {msg}")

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
            try:
                data = await resp.json()
            except Exception as exc:
                raise CloudflareError(
                    f"Cloudflare API returned non-JSON response (HTTP {resp.status})"
                ) from exc

            if resp.status >= 400 or not data.get("success"):
                errors = data.get("errors") or []
                msg = "; ".join(
                    str(e.get("message", ""))
                    for e in errors
                    if isinstance(e, dict) and e.get("message")
                ) or resp.reason or f"HTTP {resp.status}"
                raise CloudflareError(f"Cloudflare revocation error: {msg}")
