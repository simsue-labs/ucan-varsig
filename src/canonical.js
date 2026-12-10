// Canonical JSON (deterministic) used to bind UCAN payloads that are not
// representable directly as EIP-712 fields (caveats, invocation arguments).
// Rules: object keys sorted by code point, no insignificant whitespace,
// numbers either integers or plain decimal (never exponent notation, never
// trailing zeros), UTF-8 NFC strings.

export function canonicalJSON(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'string') return JSON.stringify(value.normalize('NFC'));
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new Error('non-finite number');
    const text = String(value);
    if (text.includes('e') || text.includes('E')) throw new Error('exponent notation is not canonical: ' + text);
    return text;
  }
  if (t === 'bigint') return value.toString();
  if (Array.isArray(value)) return '[' + value.map(canonicalJSON).join(',') + ']';
  if (t === 'object') {
    const keys = Object.keys(value).sort();
    return '{' + keys.map((k) => JSON.stringify(k.normalize('NFC')) + ':' + canonicalJSON(value[k])).join(',') + '}';
  }
  throw new Error('unsupported type in canonicalJSON: ' + t);
}

export function utf8(value) {
  return new TextEncoder().encode(value);
}
