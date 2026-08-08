#!/usr/bin/env python3
"""Cloudflare zone IP Access Rules client (stdlib only)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class CloudflareError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class CloudflareClient:
    def __init__(self, api_token: str, zone_id: str, timeout: float = 30.0):
        self.api_token = api_token.strip()
        self.zone_id = zone_id.strip()
        self.timeout = timeout
        self.base = (
            f"https://api.cloudflare.com/client/v4/zones/{self.zone_id}"
            f"/firewall/access_rules/rules"
        )

    def _request(
        self,
        method: str,
        url: str,
        body: dict | None = None,
        retries: int = 3,
    ) -> dict[str, Any]:
        data = None
        headers = {
            "Authorization": f"Bearer {self.api_token}",
            "Content-Type": "application/json",
        }
        if body is not None:
            data = json.dumps(body).encode("utf-8")

        last_err: Exception | None = None
        for attempt in range(retries):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    payload = json.loads(raw) if raw else {}
                    if not payload.get("success", True):
                        errors = payload.get("errors") or payload
                        raise CloudflareError(f"API error: {errors}", status=resp.status)
                    return payload
            except urllib.error.HTTPError as e:
                raw = e.read().decode("utf-8", "replace")
                last_err = CloudflareError(
                    f"HTTP {e.code}: {raw[:500]}", status=e.code
                )
                if e.code in (429, 500, 502, 503, 504) and attempt + 1 < retries:
                    time.sleep(2 ** attempt)
                    continue
                raise last_err from e
            except urllib.error.URLError as e:
                last_err = CloudflareError(f"network error: {e}")
                if attempt + 1 < retries:
                    time.sleep(2 ** attempt)
                    continue
                raise last_err from e
        raise last_err or CloudflareError("unknown request failure")

    def list_rules(self, page_size: int = 100) -> list[dict[str, Any]]:
        rules: list[dict[str, Any]] = []
        page = 1
        while True:
            qs = urllib.parse.urlencode({"page": page, "per_page": page_size})
            payload = self._request("GET", f"{self.base}?{qs}")
            batch = payload.get("result") or []
            rules.extend(batch)
            info = payload.get("result_info") or {}
            total = int(info.get("total_count") or len(rules))
            if len(rules) >= total or not batch:
                break
            page += 1
        return rules

    def block_ip(self, ip: str, notes: str) -> str:
        """Create a block rule; return rule id."""
        body = {
            "mode": "block",
            "configuration": {"target": "ip", "value": ip},
            "notes": notes,
        }
        payload = self._request("POST", self.base, body=body)
        result = payload.get("result") or {}
        rule_id = result.get("id")
        if not rule_id:
            raise CloudflareError(f"create returned no id: {payload}")
        return str(rule_id)

    def unblock_rule(self, rule_id: str) -> None:
        self._request("DELETE", f"{self.base}/{rule_id}")
