import crypto from "node:crypto";
import type { FhirReference } from "./types.ts";

// ============================================================================
// Minimal ASN.1 DER encoder for generating test X.509v3 certificates (no deps)
// ============================================================================

function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(bytes: Buffer | number): Buffer {
  let buf: Buffer;
  if (typeof bytes === "number") {
    if (bytes === 0) {
      buf = Buffer.from([0]);
    } else {
      const arr: number[] = [];
      let n = bytes;
      while (n > 0) {
        arr.unshift(n & 0xff);
        n >>= 8;
      }
      buf = Buffer.from(arr);
    }
  } else {
    buf = bytes;
  }
  // Strip leading 0x00 bytes except one, then prepend 0x00 if MSB is set (positive integer)
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0) start++;
  buf = buf.subarray(start);
  if (buf[0]! & 0x80) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derTag(0x02, buf);
}

function derOid(oid: string): Buffer {
  const parts = oid.split(".").map(Number);
  if (parts.length < 2) throw new Error(`Invalid OID: ${oid}`);
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i]!;
    const enc: number[] = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      enc.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(str: string): Buffer {
  return derTag(0x0c, Buffer.from(str, "utf8"));
}

function derPrintableString(str: string): Buffer {
  return derTag(0x13, Buffer.from(str, "ascii"));
}

function derOctetString(buf: Buffer): Buffer {
  return derTag(0x04, buf);
}

function derBitString(buf: Buffer, unusedBits = 0): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}

function derBoolean(val: boolean): Buffer {
  return derTag(0x01, Buffer.from([val ? 0xff : 0x00]));
}

function derNull(): Buffer {
  return Buffer.from([0x05, 0x00]);
}

function derExplicit(tagNum: number, content: Buffer): Buffer {
  return derTag(0xa0 | tagNum, content);
}

function derUtcOrGeneralizedTime(date: Date): Buffer {
  const pad = (n: number, w = 2) => String(n).padStart(w, "0");
  const y = date.getUTCFullYear();
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  if (y >= 1950 && y < 2050) {
    const yy = pad(y % 100);
    return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, "ascii"));
  }
  return derTag(0x18, Buffer.from(`${pad(y, 4)}${mm}${dd}${hh}${mi}${ss}Z`, "ascii"));
}

export interface DnFields {
  C?: string;
  ST?: string;
  L?: string;
  O?: string;
  OU?: string;
  CN: string;
}

const DN_OIDS: Record<keyof DnFields, string> = {
  C: "2.5.4.6",
  ST: "2.5.4.8",
  L: "2.5.4.7",
  O: "2.5.4.10",
  OU: "2.5.4.11",
  CN: "2.5.4.3",
};

function encodeDn(dn: DnFields): Buffer {
  const order: (keyof DnFields)[] = ["C", "ST", "L", "O", "OU", "CN"];
  const rdns: Buffer[] = [];
  for (const key of order) {
    const val = dn[key];
    if (!val) continue;
    const strBuf = key === "C" ? derPrintableString(val) : derUtf8String(val);
    rdns.push(derSet([derSequence([derOid(DN_OIDS[key]), strBuf])]));
  }
  return derSequence(rdns);
}

function encodeExtension(oid: string, critical: boolean, valueDer: Buffer): Buffer {
  const items: Buffer[] = [derOid(oid)];
  if (critical) items.push(derBoolean(true));
  items.push(derOctetString(valueDer));
  return derSequence(items);
}

export interface SanEntry {
  type: "uri" | "dns" | "email";
  value: string;
}

function encodeSanExtension(sans: SanEntry[]): Buffer {
  const names = sans.map((s) => {
    const tag = s.type === "email" ? 0x81 : s.type === "dns" ? 0x82 : 0x86; // [1], [2], [6] IMPLICIT IA5String
    return derTag(tag, Buffer.from(s.value, "ascii"));
  });
  return encodeExtension("2.5.29.17", false, derSequence(names));
}

function encodeBasicConstraints(isCa: boolean): Buffer {
  const seq = isCa ? derSequence([derBoolean(true)]) : derSequence([]);
  return encodeExtension("2.5.29.19", true, seq);
}

function encodeKeyUsage(isCa: boolean): Buffer {
  // Bit positions (MSB first):
  // 0: digitalSignature (0x80)
  // 1: nonRepudiation / contentCommitment (0x40)
  // 5: keyCertSign (0x04)
  // 6: cRLSign (0x02)
  if (isCa) {
    return encodeExtension("2.5.29.15", true, derBitString(Buffer.from([0x06]), 1));
  }
  return encodeExtension("2.5.29.15", true, derBitString(Buffer.from([0xc0]), 6));
}

export interface CertCreationOptions {
  subject: DnFields;
  issuer?: { dn: DnFields; privateKeyPem: string };
  /** Key type for the generated certificate. Defaults to `"ec-p384"` (secp384r1). */
  keyType?: "ec-p384" | "ec-p256" | "rsa-2048";
  isCa?: boolean;
  sans?: SanEntry[];
  validFrom?: Date;
  validDays?: number;
}

export interface GeneratedCertBundle {
  privateKeyPem: string;
  publicKeyPem: string;
  certificatePem: string;
  certificateDerBase64: string;
  rfc4514Subject: string;
  dn: DnFields;
}

function derToPem(der: Buffer, label: string): string {
  const b64 = der.toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

export function pemToDerBase64(pem: string): string {
  return pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
}

export function derBase64ToCertPem(b64: string): string {
  const clean = b64.replace(/\s+/g, "");
  const lines = clean.match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

/**
 * Generate a real X.509v3 certificate (self-signed CA or CA-issued leaf cert)
 * using Node/Bun's built-in `node:crypto` + ASN.1 DER encoding.
 */
export function generateX509Certificate(opts: CertCreationOptions): GeneratedCertBundle {
  const keyType = opts.keyType ?? "ec-p384";
  const { publicKey, privateKey } =
    keyType === "ec-p384"
      ? crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" })
      : keyType === "ec-p256"
        ? crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" })
        : crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });

  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;

  const issuerKey = opts.issuer
    ? crypto.createPrivateKey(opts.issuer.privateKeyPem)
    : privateKey;
  const issuerKeyType = issuerKey.asymmetricKeyType;
  const issuerCurve = issuerKey.asymmetricKeyDetails?.namedCurve;

  // Signature AlgorithmIdentifier & digest algorithm
  let sigAlgId: Buffer;
  let sigDigest: string;
  if (issuerKeyType === "ec") {
    if (issuerCurve === "secp384r1") {
      sigAlgId = derSequence([derOid("1.2.840.10045.4.3.3")]); // ecdsa-with-SHA384
      sigDigest = "sha384";
    } else if (issuerCurve === "secp521r1") {
      sigAlgId = derSequence([derOid("1.2.840.10045.4.3.4")]); // ecdsa-with-SHA512
      sigDigest = "sha512";
    } else {
      sigAlgId = derSequence([derOid("1.2.840.10045.4.3.2")]); // ecdsa-with-SHA256
      sigDigest = "sha256";
    }
  } else {
    sigAlgId = derSequence([derOid("1.2.840.113549.1.1.11"), derNull()]); // sha256WithRSAEncryption
    sigDigest = "sha256";
  }

  const serial = crypto.randomBytes(16);
  serial[0] = serial[0]! & 0x7f; // positive
  if (serial[0] === 0) serial[0] = 1;

  const notBefore = opts.validFrom ?? new Date(Date.now() - 60_000);
  const notAfter = new Date(
    notBefore.getTime() + (opts.validDays ?? 365) * 24 * 60 * 60 * 1000,
  );

  const extensions: Buffer[] = [
    encodeBasicConstraints(Boolean(opts.isCa)),
    encodeKeyUsage(Boolean(opts.isCa)),
  ];
  if (opts.sans && opts.sans.length > 0) {
    extensions.push(encodeSanExtension(opts.sans));
  }

  const tbsCertificate = derSequence([
    derExplicit(0, derInteger(2)), // v3
    derInteger(serial),
    sigAlgId,
    encodeDn(opts.issuer ? opts.issuer.dn : opts.subject),
    derSequence([
      derUtcOrGeneralizedTime(notBefore),
      derUtcOrGeneralizedTime(notAfter),
    ]),
    encodeDn(opts.subject),
    spkiDer,
    derExplicit(3, derSequence(extensions)),
  ]);

  const signature = crypto.sign(sigDigest, tbsCertificate, issuerKey);
  const certDer = derSequence([tbsCertificate, sigAlgId, derBitString(signature)]);
  const certificatePem = derToPem(certDer, "CERTIFICATE");

  // Validate parseability immediately via native X509Certificate
  const parsed = new crypto.X509Certificate(certificatePem);

  return {
    privateKeyPem,
    publicKeyPem,
    certificatePem,
    certificateDerBase64: certDer.toString("base64"),
    rfc4514Subject: x509ToRfc4514Subject(parsed),
    dn: opts.subject,
  };
}

// ============================================================================
// X.509 Inspection, Identity Matching, and Chain Verification
// ============================================================================

/**
 * Convert Node/Bun `X509Certificate.subject` (OpenSSL newline-separated top-down)
 * into RFC 4514 comma-separated reverse order (matching FHIR R6 worked example).
 */
export function x509ToRfc4514Subject(cert: crypto.X509Certificate): string {
  return cert.subject
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean)
    .reverse()
    .join(",");
}

/**
 * Extract Subject Alternative Names from an X509Certificate.
 * Returns normalized `{ type, value, raw }` entries.
 */
export function extractSans(
  cert: crypto.X509Certificate,
): { type: string; value: string; raw: string }[] {
  if (!cert.subjectAltName) return [];
  return cert.subjectAltName
    .split(/,\s*/)
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((raw) => {
      const idx = raw.indexOf(":");
      if (idx === -1) return { type: "unknown", value: raw, raw };
      return {
        type: raw.slice(0, idx).trim().toUpperCase(),
        value: raw.slice(idx + 1).trim(),
        raw,
      };
    });
}

function parseDnAttributeSet(dn: string): Map<string, string> {
  const map = new Map<string, string>();
  // Split on commas or newlines (handling both RFC 4514 and OpenSSL formats)
  for (const part of dn.split(/[,\n]/)) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const k = trimmed.slice(0, eq).trim().toUpperCase();
    const v = trimmed.slice(eq + 1).trim();
    map.set(k, v);
  }
  return map;
}

function dnEquals(a: string, b: string): boolean {
  if (a.trim() === b.trim()) return true;
  const ma = parseDnAttributeSet(a);
  const mb = parseDnAttributeSet(b);
  if (ma.size === 0 || ma.size !== mb.size) return false;
  for (const [k, v] of ma.entries()) {
    if (mb.get(k) !== v) return false;
  }
  return true;
}

/**
 * Check FHIR R6 §6.1.2.2.6 identity binding:
 * `Signature.who` (or `Provenance.agent.who`) SHALL contain a value in either
 * `Reference.reference` or `Reference.identifier` that matches an identifier found
 * in the X.509 certificate (Subject DN, CN, or any SAN such as URI / DNS / email).
 */
export function matchWhoAgainstX509(
  who: FhirReference | undefined,
  cert: crypto.X509Certificate,
): { matched: boolean; detail: string } {
  if (!who) {
    return { matched: false, detail: "No signer Reference (who) provided" };
  }

  const rfc4514 = x509ToRfc4514Subject(cert);
  const dnMap = parseDnAttributeSet(rfc4514);
  const sans = extractSans(cert);

  const candidates: { source: string; value: string }[] = [];
  if (who.reference) candidates.push({ source: "who.reference", value: who.reference });
  if (who.identifier?.value) {
    candidates.push({ source: "who.identifier.value", value: who.identifier.value });
  }

  for (const cand of candidates) {
    // 1. Check SAN exact match (URI, DNS, email, etc.)
    for (const san of sans) {
      if (cand.value === san.value || cand.value === san.raw) {
        return {
          matched: true,
          detail: `${cand.source} ("${cand.value}") matches X.509 SAN ${san.raw}`,
        };
      }
    }
    // 2. Check full Subject DN match (order-independent RDN set or exact RFC 4514)
    if (dnEquals(cand.value, rfc4514) || dnEquals(cand.value, cert.subject)) {
      return {
        matched: true,
        detail: `${cand.source} ("${cand.value}") matches X.509 Subject DN ("${rfc4514}")`,
      };
    }
    // 3. Check Subject CN match
    if (dnMap.get("CN") && cand.value === dnMap.get("CN")) {
      return {
        matched: true,
        detail: `${cand.source} ("${cand.value}") matches X.509 Subject CN`,
      };
    }
  }

  return {
    matched: false,
    detail: `Neither who.reference (${who.reference ?? "none"}) nor who.identifier.value (${who.identifier?.value ?? "none"}) matched X.509 Subject ("${rfc4514}") or SANs ([${sans.map((s) => s.raw).join(", ")}])`,
  };
}

/**
 * Verify an X.509 certificate chain (`x5c` leaf-first) against optional trusted root CAs
 * and verify validity window at `checkAt`.
 */
export function verifyX509Chain(
  chainPems: string[],
  trustedCaPems: string[] | undefined,
  checkAt: Date,
): {
  validityOk: boolean;
  chainTrusted?: boolean;
  detail: string;
} {
  if (chainPems.length === 0) {
    return { validityOk: false, detail: "Empty certificate chain" };
  }

  const certs = chainPems.map((p) => new crypto.X509Certificate(p));
  const leaf = certs[0]!;

  // 1. Check validity period on every cert in the chain
  for (let i = 0; i < certs.length; i++) {
    const c = certs[i]!;
    const from = new Date(c.validFrom);
    const to = new Date(c.validTo);
    if (checkAt < from || checkAt > to) {
      return {
        validityOk: false,
        chainTrusted: false,
        detail: `Certificate[${i}] ("${x509ToRfc4514Subject(c)}") not valid at ${checkAt.toISOString()} (valid ${from.toISOString()}..${to.toISOString()})`,
      };
    }
  }

  // 2. Verify cryptographic links inside provided chain
  for (let i = 0; i < certs.length - 1; i++) {
    const child = certs[i]!;
    const parent = certs[i + 1]!;
    if (!child.verify(parent.publicKey)) {
      return {
        validityOk: true,
        chainTrusted: false,
        detail: `Certificate[${i}] signature does not verify against Certificate[${i + 1}]`,
      };
    }
  }

  // 3. If trusted CAs provided, verify top cert (or leaf) chains to a trusted CA
  if (!trustedCaPems || trustedCaPems.length === 0) {
    return {
      validityOk: true,
      chainTrusted: undefined,
      detail: `Leaf cert valid at ${checkAt.toISOString()} (no trusted CA roots supplied; trust anchor not evaluated)`,
    };
  }

  const trustedCas = trustedCaPems.map((p) => new crypto.X509Certificate(p));
  const topCert = certs[certs.length - 1]!;

  for (const ca of trustedCas) {
    const sameCert = topCert.fingerprint256 === ca.fingerprint256;
    const issuedByCa = topCert.verify(ca.publicKey);
    if (sameCert || issuedByCa) {
      const caFrom = new Date(ca.validFrom);
      const caTo = new Date(ca.validTo);
      if (checkAt < caFrom || checkAt > caTo) {
        return {
          validityOk: false,
          chainTrusted: false,
          detail: `Matched trusted CA "${x509ToRfc4514Subject(ca)}" is expired/not-yet-valid at ${checkAt.toISOString()}`,
        };
      }
      return {
        validityOk: true,
        chainTrusted: true,
        detail: `Certificate chain verified against trusted CA "${x509ToRfc4514Subject(ca)}" (leaf: "${x509ToRfc4514Subject(leaf)}")`,
      };
    }
  }

  return {
    validityOk: true,
    chainTrusted: false,
    detail: `Certificate chain top ("${x509ToRfc4514Subject(topCert)}") does not chain to any supplied trusted CA`,
  };
}
