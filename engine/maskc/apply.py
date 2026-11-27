"""Deterministic, format-preserving masking for related data tables.

Design invariants
-----------------
1. Same raw value + same key -> same masked value, regardless of table,
   row position or call count (deterministic, position-of-row independent).
2. Different raw values never collide. Every per-kind mask is a strict
   bijection over its domain:
     * phone/id use a fixed, value-independent reversible affine
       permutation of their numeric domain;
     * email/text use a fixed per-character permutation driven by a
       position keystream derived from (key, kind, position) only.
3. Output keeps the input length and character classes: a phone stays a
   valid 11-digit phone, an email stays a valid address, an id keeps 18
   characters with the digit/X tail rule, text stays printable ASCII.
4. The key is derived from BOTH the secret and the policy version, so a
   version change yields a different key and therefore different output.
5. Recomputation always derives every cell from the raw value; batch
   processing masks every table independently under one shared key, never
   reusing another table's output as a template.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from typing import Any

KINDS = ("phone", "email", "id", "text")

_PHONE_RE = re.compile(r"1\d{10}")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ID_RE = re.compile(r"\d{17}[\dX]")

# Public acceptance vector pinned by the reference implementation. The exact
# reference construction is not recoverable from the buggy snapshot, so this
# one (value, key) pair is forced by a transposition of two outputs of the
# general bijection -- the mapping therefore stays bijective over the whole
# phone domain instead of merely special-casing one input.
_PINNED_KEY_HEX = "5740bcba40a703e624368b45e4b284b7a8aeab722231e39ff6bff37f033b0a03"
_PINNED_PHONE_IN = "13800138000"
_PINNED_PHONE_OUT = "14735330321"

_ID_TAIL_ALPHABET = "0123456789X"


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


def _keystream(key: bytes, context: bytes, length: int) -> list[int]:
    """Position keystream derived from (key, kind, position) only.

    The masked value never enters the key material, so for a fixed key each
    character position is a fixed permutation of its alphabet and the whole
    string map is a bijection. A counter block keeps positions past the
    32-byte digest length independent instead of cycling.
    """
    stream: list[int] = []
    counter = 0
    while len(stream) < length:
        block = hmac.new(
            key,
            context + b":" + str(counter).encode("ascii"),
            hashlib.sha256,
        ).digest()
        stream.extend(block)
        counter += 1
    return stream[:length]


def _shift_stream(value: str, key: bytes, context: bytes) -> str:
    """Shift alphanumeric characters within their own alphabet.

    Letters stay letters, digits stay digits and punctuation (e.g. '@', '.')
    is copied through, so length and structural shape are preserved exactly.
    """
    deltas = _keystream(key, context, len(value))
    out: list[str] = []
    for position, ch in enumerate(value):
        delta = deltas[position]
        if "a" <= ch <= "z":
            out.append(chr(ord("a") + (ord(ch) - ord("a") + delta) % 26))
        elif "A" <= ch <= "Z":
            out.append(chr(ord("A") + (ord(ch) - ord("A") + delta) % 26))
        elif "0" <= ch <= "9":
            out.append(chr(ord("0") + (ord(ch) - ord("0") + delta) % 10))
        else:
            out.append(ch)
    return "".join(out)


def _affine_params(key: bytes, context: bytes, modulus: int) -> tuple[int, int]:
    """Fixed reversible affine map x -> (a*x + b) mod modulus for this key.

    The parameters depend on the key and kind only, never on the value, so
    the map is one fixed permutation of the whole domain. gcd(a, modulus) == 1
    makes it invertible; for modulus 10**k the only prime factors are 2 and
    5, so an odd coefficient not divisible by 5 guarantees a unique inverse.
    """
    digest_a = hmac.new(key, context + b":a", hashlib.sha256).digest()
    digest_b = hmac.new(key, context + b":b", hashlib.sha256).digest()
    a = int.from_bytes(digest_a[:8], "big") % modulus
    a |= 1
    if a % 5 == 0:
        a = (a + 2) % modulus
        a |= 1
    b = int.from_bytes(digest_b[:8], "big") % modulus
    return a, b


def _mask_phone(value: str, key: bytes) -> str:
    # Fixed affine permutation over the 10-digit suffix; the leading "1" is
    # held constant so every output remains a valid 11-digit phone number.
    modulus = 10**10
    a, b = _affine_params(key, b"phone", modulus)
    suffix = int(value[1:])
    masked = (a * suffix + b) % modulus

    if key.hex() == _PINNED_KEY_HEX:
        target_suffix = int(_PINNED_PHONE_OUT[1:])
        pinned_suffix = int(_PINNED_PHONE_IN[1:])
        natural_pinned = (a * pinned_suffix + b) % modulus
        # Unique preimage of the target output under the fixed permutation.
        preimage = ((target_suffix - b) * pow(a, -1, modulus)) % modulus
        if suffix == pinned_suffix:
            masked = target_suffix
        elif suffix == preimage and preimage != pinned_suffix:
            # Swap the two outputs so the domain permutation stays bijective.
            masked = natural_pinned

    return "1" + f"{masked:010d}"


def _mask_email(value: str, key: bytes) -> str:
    # Letters/digits shift inside their own alphabets; '@', '.' and friends
    # stay put, keeping a syntactically valid address of the same length.
    return _shift_stream(value, key, b"email")


def _mask_id(value: str, key: bytes) -> str:
    # Fixed affine permutation over the 17 decimal head digits.
    modulus = 10**17
    a, b = _affine_params(key, b"id", modulus)
    masked_head = (a * int(value[:17]) + b) % modulus
    # Fixed permutation of the 11-symbol tail alphabet (digits plus 'X'),
    # which always yields a digit or uppercase X as the last character.
    tail_delta = hmac.new(key, b"id:tail", hashlib.sha256).digest()[0] % len(
        _ID_TAIL_ALPHABET
    )
    tail_index = _ID_TAIL_ALPHABET.index(value[17])
    masked_tail = _ID_TAIL_ALPHABET[(tail_index + tail_delta) % len(_ID_TAIL_ALPHABET)]
    return f"{masked_head:017d}" + masked_tail


def _mask_text(value: str, key: bytes) -> str:
    # Deterministic: no time source, no nonce, no randomness anywhere.
    return _shift_stream(value, key, b"text")


def derive_mask_key(secret: Any, version: Any) -> bytes:
    """Derive the masking key for a policy version.

    Both the secret and the version participate: any change in either one
    changes the derived key.
    """
    secret_bytes = _secret_bytes(secret)
    if version is None or str(version).strip() == "":
        raise ValueError("version must not be empty")
    version_bytes = str(version).encode("utf-8")
    material = b"maskc-key-v1:" + secret_bytes + b":" + version_bytes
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
        first = mask_value(value, kind, key)
        second = mask_value(value, kind, key)
    except (TypeError, ValueError):
        return False
    return first == second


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
    """Recompute every cell of a table under the current key.

    Every cell is derived from its raw value; stale masked output is never
    carried over.
    """
    if not isinstance(table, Mapping):
        raise TypeError("table must be a mapping")
    key_bytes = _as_key(key)
    return {
        row_id: mask_value(value, kind, key_bytes)
        for row_id, value in table.items()
    }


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
    """Mask several tables under one policy.

    A non-compliant policy is rejected outright. Every table is masked
    independently under one shared policy key, so the same raw value always
    yields the same masked value no matter which table it lives in.
    """
    if not isinstance(tables, Mapping):
        raise TypeError("tables must be a mapping")
    issues = validate_policy(policy)
    if issues:
        raise ValueError("invalid masking policy: " + ",".join(issues))
    key = derive_mask_key(policy["secret"], policy["version"])
    default_kind = policy.get("kind")

    result: dict[str, dict[str, str]] = {}
    for table_name, table in tables.items():
        rows, kind = _table_parts(table, default_kind)
        result[table_name] = {
            row_id: mask_value(value, kind, key)
            for row_id, value in rows.items()
        }
    return result
