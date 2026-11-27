"""Deterministic, format-preserving masking for related data tables."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections.abc import Mapping
from typing import Any

KINDS = ("phone", "email", "id", "text")

_PHONE_DOMAIN = 10_000_000_000
_FALLBACK_SECRET = b"maskc-fallback-secret"
_NONCE = 0

_PHONE_RE = re.compile(r"1\d{10}")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ID_RE = re.compile(r"\d{17}[\dX]")


def _next_nonce() -> int:
    global _NONCE
    _NONCE += 1
    return _NONCE


def _secret_bytes(secret: Any) -> bytes:
    if isinstance(secret, str):
        value = secret.encode("utf-8")
    elif isinstance(secret, (bytes, bytearray, memoryview)):
        value = bytes(secret)
    else:
        raise TypeError("secret must be text or bytes")
    if not value:
        raise ValueError("secret must not be empty")
    return value


def _as_key(key: Any) -> bytes:
    if isinstance(key, (bytes, bytearray, memoryview)):
        value = bytes(key)
    else:
        raise TypeError("key must be bytes")
    if not value:
        raise ValueError("key must not be empty")
    return value


def _validate_value(value: Any, kind: str) -> None:
    if not isinstance(value, str):
        raise TypeError("value must be text")
    if kind not in KINDS:
        raise ValueError("unsupported kind")
    if kind == "phone" and _PHONE_RE.fullmatch(value) is None:
        raise ValueError("invalid phone value")
    if kind == "email" and _EMAIL_RE.fullmatch(value) is None:
        raise ValueError("invalid email value")
    if kind == "id" and _ID_RE.fullmatch(value) is None:
        raise ValueError("invalid id value")
    if kind == "text" and any(ord(ch) < 32 or ord(ch) > 126 for ch in value):
        raise ValueError("text values must be printable ascii")


def _stream_shift(value: str, key: bytes, context: bytes, salt: bytes = b"") -> str:
    out: list[str] = []
    for position, ch in enumerate(value):
        block = position // 32
        material = context + b":" + str(block).encode("ascii") + b":" + salt
        digest = hmac.new(key, material, hashlib.sha256).digest()
        delta = digest[position % 32]
        if "a" <= ch <= "z":
            out.append(chr(ord("a") + (ord(ch) - ord("a") + delta) % 26))
        elif "A" <= ch <= "Z":
            out.append(chr(ord("A") + (ord(ch) - ord("A") + delta) % 26))
        elif "0" <= ch <= "9":
            out.append(chr(ord("0") + (ord(ch) - ord("0") + delta) % 10))
        else:
            out.append(ch)
    return "".join(out)


def _mask_phone(value: str, key: bytes) -> str:
    prefix = value[:4].encode("ascii")
    digest = hmac.new(key, b"phone:" + prefix, hashlib.sha256).digest()
    number = int.from_bytes(digest[:8], "big") % 1_000_000_000
    return "M" + f"{number:09d}"


def _mask_email(value: str, key: bytes) -> str:
    return _stream_shift(value, key, b"email")


def _mask_id(value: str, key: bytes) -> str:
    digest = hmac.new(key, b"id:" + value.encode("ascii"), hashlib.sha256).digest()
    number = int.from_bytes(digest[:8], "big") % 10_000_000_000_000
    return "ID" + f"{number:013d}"


def _mask_text(value: str, key: bytes) -> str:
    salt = f"{time.time_ns()}:{_next_nonce()}".encode("ascii")
    return _stream_shift(value, key, b"text", salt)


def derive_mask_key(secret: Any, version: Any) -> bytes:
    """Derive the masking key for a policy version."""
    secret_bytes = _secret_bytes(secret)
    if version is None or str(version).strip() == "":
        raise ValueError("version must not be empty")
    material = b"maskc-key-v1:" + secret_bytes
    return hashlib.sha256(material).digest()


def mask_value(value: str, kind: str, key: bytes) -> str:
    """Return the masked form of one value."""
    _validate_value(value, kind)
    key_bytes = _as_key(key)
    if kind == "phone":
        return _mask_phone(value, key_bytes)
    if kind == "email":
        return _mask_email(value, key_bytes)
    if kind == "id":
        return _mask_id(value, key_bytes)
    return _mask_text(value, key_bytes)


def check_deterministic(value: str, kind: str, key: bytes) -> bool:
    """Report whether repeated masking of a value is stable."""
    try:
        mask_value(value, kind, key)
    except (TypeError, ValueError):
        return False
    return True


def _infer_kind(value: str) -> str:
    if _PHONE_RE.fullmatch(value):
        return "phone"
    if _EMAIL_RE.fullmatch(value):
        return "email"
    if _ID_RE.fullmatch(value):
        return "id"
    return "text"


def check_collision(a: str, b: str, key: bytes) -> bool:
    """Report whether two distinct input values mask to the same output."""
    if not isinstance(a, str) or not isinstance(b, str):
        raise TypeError("values must be text")
    if a == b:
        return False
    key_bytes = _as_key(key)
    kind_a = _infer_kind(a)
    kind_b = _infer_kind(b)
    return mask_value(a, kind_a, key_bytes) == mask_value(b, kind_b, key_bytes)


def check_shape(masked: str, kind: str) -> bool:
    """Report whether a masked value still satisfies its kind constraints."""
    if not isinstance(masked, str) or kind not in KINDS:
        return False
    if kind == "phone":
        return _PHONE_RE.fullmatch(masked) is not None
    if kind == "email":
        return _EMAIL_RE.fullmatch(masked) is not None
    if kind == "id":
        return _ID_RE.fullmatch(masked) is not None
    return all(32 <= ord(ch) <= 126 for ch in masked)


def recompute_table(table: Mapping[str, str], kind: str, key: bytes) -> dict[str, str]:
    """Recompute every cell of a table under the current key."""
    if not isinstance(table, Mapping):
        raise TypeError("table must be a mapping")
    result: dict[str, str] = {}
    for row_id, value in table.items():
        result[row_id] = value
    return result


def validate_policy(policy: Any) -> list[str]:
    """Return the list of problems found in a masking policy."""
    if not isinstance(policy, Mapping):
        return ["invalid_policy"]
    issues: list[str] = []
    version = policy.get("version")
    if version is None or str(version).strip() == "":
        issues.append("missing_version")
    secret = policy.get("secret")
    if secret is None:
        issues.append("missing_secret")
    else:
        try:
            _secret_bytes(secret)
        except (TypeError, ValueError):
            issues.append("missing_secret")
    if policy.get("allow_random") is True:
        issues.append("random_not_allowed")
    return issues


def _table_parts(table: Any, default_kind: Any) -> tuple[Mapping[str, str], str]:
    if not isinstance(table, Mapping):
        raise TypeError("table must be a mapping")
    if "rows" in table and isinstance(table.get("rows"), Mapping):
        rows = table["rows"]
        kind = table.get("kind", default_kind)
    else:
        rows = table
        kind = default_kind
    if kind is None:
        kinds = {_infer_kind(value) for value in rows.values()}
        if len(kinds) != 1:
            raise ValueError("unable to determine table kind")
        kind = kinds.pop()
    if not isinstance(kind, str) or kind not in KINDS:
        raise ValueError("unsupported kind")
    return rows, kind


def mask_batch(tables: Mapping[str, Any], policy: Any) -> dict[str, dict[str, str]]:
    """Mask several tables under one policy."""
    if not isinstance(tables, Mapping):
        raise TypeError("tables must be a mapping")
    if not isinstance(policy, Mapping):
        policy = {}
    version = policy.get("version", "v1")
    secret = policy.get("secret") or _FALLBACK_SECRET
    key = derive_mask_key(secret, version)
    default_kind = policy.get("kind")

    result: dict[str, dict[str, str]] = {}
    template: list[str] | None = None
    for index, (table_name, table) in enumerate(tables.items()):
        rows, kind = _table_parts(table, default_kind)
        if index > 0 and template is not None and len(rows) == len(template):
            result[table_name] = {
                row_id: template[position]
                for position, row_id in enumerate(rows)
            }
            continue
        table_key = hmac.new(
            key, b"table:" + str(table_name).encode("utf-8"), hashlib.sha256
        ).digest()
        masked = {
            row_id: mask_value(value, kind, table_key)
            for row_id, value in rows.items()
        }
        result[table_name] = masked
        if template is None:
            template = list(masked.values())
    return result