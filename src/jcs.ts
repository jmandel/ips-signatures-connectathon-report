/**
 * RFC 8785: JSON Canonicalization Scheme (JCS)
 * https://www.rfc-editor.org/rfc/rfc8785
 *
 * Key rules:
 * - No insignificant whitespace.
 * - Object property names sorted by UTF-16 code units (standard JS `<` / `>` order,
 *   NOT localeCompare).
 * - Numbers serialized per ES2015 Number.prototype.toString() (Section 7.1.12.1),
 *   rejecting NaN / Infinity and normalizing -0 to 0.
 * - Strings serialized with minimal escaping per RFC 8785 §3.2.2.2 (lowercase hex
 *   for control characters U+0000..U+001F).
 * - `undefined` object properties are omitted (matching JSON.stringify); `undefined`
 *   in arrays is serialized as `null`.
 */

function serializeString(value: string): string {
  // JSON.stringify already escapes `"`, `\`, and U+0000..U+001F with
  // \b \f \n \r \t or lowercase \u00xx in JavaScriptCore / V8.
  // We normalize any uppercase \uXXXX escapes just in case.
  return JSON.stringify(value).replace(/\\u[0-9A-F]{4}/g, (m) => m.toLowerCase());
}

function serializeNumber(value: number): string {
  if (!Number.isFinite(value)) {
    throw new Error(`RFC 8785 JCS cannot serialize non-finite number: ${value}`);
  }
  if (Object.is(value, -0)) {
    return "0";
  }
  return JSON.stringify(value);
}

/**
 * Compare two strings by UTF-16 code units per RFC 8785 §3.2.3.
 */
function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

/**
 * Canonicalize any JSON-compatible value into an RFC 8785 JCS string.
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null) return "null";

  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") return serializeNumber(value as number);
  if (t === "string") return serializeString(value as string);

  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined || typeof item === "function" || typeof item === "symbol"
        ? "null"
        : canonicalizeJcs(item),
    );
    return `[${items.join(",")}]`;
  }

  if (t === "object") {
    const obj = value as Record<string, unknown>;
    if (typeof (obj as { toJSON?: unknown }).toJSON === "function") {
      return canonicalizeJcs((obj as { toJSON: () => unknown }).toJSON());
    }
    const keys = Object.keys(obj)
      .filter((k) => {
        const v = obj[k];
        return v !== undefined && typeof v !== "function" && typeof v !== "symbol";
      })
      .sort(compareUtf16CodeUnits);

    const pairs = keys.map((k) => `${serializeString(k)}:${canonicalizeJcs(obj[k])}`);
    return `{${pairs.join(",")}}`;
  }

  throw new Error(`RFC 8785 JCS cannot serialize value of type ${t}`);
}
