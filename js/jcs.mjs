/**
 * RFC 8785 (JSON Canonicalization Scheme — JCS) serializer.
 * Zero runtime dependencies. Matches ECMAScript Number::toString and UTF-16 code unit key sorting.
 */

const MAX_JCS_DEPTH = 128;

function compareUtf16CodeUnits(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

export function jcsSerialize(value, depth = 0) {
  if (depth > MAX_JCS_DEPTH) {
    throw new Error("Maximum canonical JSON nesting depth exceeded");
  }
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Non-finite number is forbidden in RFC 8785 canonical JSON");
    }
    if (Object.is(value, -0)) return "0";
    // V8 / ECMAScript Number.prototype.toString conforms directly to RFC 8785 §3.2.2.3.
    return String(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => jcsSerialize(item, depth + 1)).join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value).sort(compareUtf16CodeUnits);
    const pairs = keys.map((k) => `${JSON.stringify(k)}:${jcsSerialize(value[k], depth + 1)}`);
    return "{" + pairs.join(",") + "}";
  }
  throw new TypeError(`Unsupported type for RFC 8785 canonical JSON: ${t}`);
}

export function canonicalJsonBytes(value) {
  return Buffer.from(jcsSerialize(value), "utf8");
}
