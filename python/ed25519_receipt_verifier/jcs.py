"""RFC 8785 (JSON Canonicalization Scheme — JCS) serializer."""
from __future__ import annotations

import json
import math
from collections.abc import Mapping
from decimal import Decimal
from typing import Any

_MAX_SAFE_INT = 9007199254740991  # 2**53 - 1 (ECMAScript Number.MAX_SAFE_INTEGER)
_MAX_JCS_DEPTH = 128


def _jcs_format_float(value: float) -> str:
    """Format a finite IEEE-754 float per RFC 8785 Section 3.2.2.3 (ECMAScript Number::toString)."""
    if not math.isfinite(value):
        raise ValueError("Non-finite float is forbidden in RFC 8785 canonical JSON")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0 else ""
    dec = Decimal(repr(abs(value)))
    tup = dec.as_tuple()
    digits = "".join(str(d) for d in tup.digits).rstrip("0") or "0"
    n = len(tup.digits) + int(tup.exponent)
    k = len(digits)
    if 1 <= n <= 21:
        if k <= n:
            return sign + digits + ("0" * (n - k))
        return sign + digits[:n] + "." + digits[n:]
    if -5 <= n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    exp = n - 1
    exp_sign = "+" if exp >= 0 else "-"
    if k == 1:
        return f"{sign}{digits}e{exp_sign}{abs(exp)}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(exp)}"


def jcs_serialize(value: Any, *, _depth: int = 0) -> str:
    if _depth > _MAX_JCS_DEPTH:
        raise ValueError("Maximum canonical JSON nesting depth exceeded")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise ValueError("Integer outside ECMAScript safe-integer range")
        return str(value)
    if isinstance(value, float):
        return _jcs_format_float(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs_serialize(item, _depth=_depth + 1) for item in value) + "]"
    if isinstance(value, Mapping):
        items = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("Canonical JSON object keys must be strings")
            items.append((k, v))
        items.sort(key=lambda pair: pair[0].encode("utf-16-be"))
        encoded = [f"{json.dumps(k, ensure_ascii=False)}:{jcs_serialize(v, _depth=_depth + 1)}" for k, v in items]
        return "{" + ",".join(encoded) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 canonical JSON: {type(value).__name__}")


def canonical_json_bytes(value: Any) -> bytes:
    return jcs_serialize(value).encode("utf-8")
