"""
Zero-dependency Python 3.10+ reference client for KeroGuard `/kg/siteverify`.
Enforces 1.5s timeout, canonical `form_hash` (PROTOCOL_V1 §4.4), and per-action failOpen/failClosed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import urllib.error
import urllib.request
from typing import Any


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compute_form_schema_hash(action: str, field_names: list[str]) -> str:
    unique = sorted({n for n in field_names if n and not n.startswith("kg_")})
    canonical = f"kg:schema:v1|{action}|" + "\n".join(unique)
    return _b64url(hashlib.sha256(canonical.encode("utf-8")).digest())


def compute_form_hash(action: str, fields: dict[str, str]) -> str:
    keys = sorted(k for k in fields if k and not k.startswith("kg_"))
    parts = [f"kg:form:v1|{action}|"]
    for k in keys:
        val = fields[k].replace("\r\n", "\n")
        parts.append(f"{k}={val}\0")
    return _b64url(hashlib.sha256("".join(parts).encode("utf-8")).digest())


def site_verify(
    *,
    hub_url: str,
    site_secret: str,
    token: str,
    expected_action: str,
    expected_origin: str,
    fields: dict[str, str] | None = None,
    fail_open: bool = False,
    timeout_sec: float = 1.5,
) -> dict[str, Any]:
    if not token:
        return {"valid": False, "verdict": "deny", "error": "missing_token"}

    payload = {
        "v": 1,
        "token": token,
        "expectedAction": expected_action,
        "expectedOrigin": expected_origin,
        "formHash": compute_form_hash(expected_action, fields) if fields is not None else None,
        "formSchemaHash": compute_form_schema_hash(expected_action, list(fields.keys())) if fields is not None else None,
    }

    req = urllib.request.Request(
        f"{hub_url.rstrip('/')}/kg/siteverify",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {site_secret}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=min(1.5, timeout_sec)) as resp:
            if resp.status != 200:
                raise urllib.error.URLError(f"HTTP {resp.status}")
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return {
            "valid": False,
            "verdict": "allow" if fail_open else "deny",
            "failOpenTriggered": fail_open,
            "error": "hub_unavailable",
        }
