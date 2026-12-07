import crypto from "node:crypto";
import {
  applyCanonicalizationTransform,
  buildCanonicalSigningPayload,
  isDigitalSignature,
  isEmbeddedSigningProvenanceEntry,
  isSupportedCanonicalization,
  parseTargetFormat,
} from "./canonicalize.ts";
import { canonicalizeJcs } from "./jcs.ts";
import { allowedJwsAlgsForKey } from "./sign.ts";
import {
  ASTM_SIGNATURE_SYSTEM,
  CANONICALIZATION_URIS,
  type AsyncKeyResolver,
  type AsyncVerifyOptions,
  type BundleVerificationResult,
  type CanonicalizationUri,
  type FhirBundle,
  type FhirCoding,
  type FhirJwsProtectedHeader,
  type FhirProvenance,
  type FhirReference,
  type FhirSignature,
  type JwsAlgorithm,
  type ResolvedPublicKey,
  type SignatureVerificationDetail,
  type VerifyOptions,
} from "./types.ts";
import {
  derBase64ToCertPem,
  extractSans,
  matchWhoAgainstX509,
  verifyX509Chain,
  x509ToRfc4514Subject,
} from "./x509.ts";

const UNDERSTOOD_CRIT = new Set(["sigT", "srCms", "canon"]);
const DEFAULT_TIME_TOLERANCE_MS = 2000;

function jwsVerifyBytes(
  alg: string,
  signingInput: string,
  signatureB64u: string,
  publicKey: crypto.KeyObject,
): boolean {
  const data = Buffer.from(signingInput, "utf8");
  const sig = Buffer.from(signatureB64u, "base64url");

  if (
    alg === "Ed25519" ||
    alg === "EdDSA" ||
    alg === "ML-DSA-44" ||
    alg === "ML-DSA-65" ||
    alg === "ML-DSA-87"
  ) {
    return crypto.verify(null, data, publicKey, sig);
  }

  const m = /^(ES|RS|PS)(256|384|512)$/.exec(alg);
  if (!m) {
    throw new Error(`Unsupported JWS algorithm: ${alg}`);
  }
  const hash = `sha${m[2]}`;
  if (m[1] === "ES") {
    return crypto.verify(hash, data, { key: publicKey, dsaEncoding: "ieee-p1363" }, sig);
  }
  if (m[1] === "PS") {
    return crypto.verify(
      hash,
      data,
      {
        key: publicKey,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: Number(m[2]) / 8,
      },
      sig,
    );
  }
  return crypto.verify(hash, data, publicKey, sig);
}

function stripUrnOid(id: string): string {
  return id.startsWith("urn:oid:") ? id.slice("urn:oid:".length) : id;
}

function sameInstant(a: string, b: string, toleranceMs: number): boolean {
  if (a === b) return true;
  const da = Date.parse(a);
  const db = Date.parse(b);
  return !Number.isNaN(da) && !Number.isNaN(db) && Math.abs(da - db) <= toleranceMs;
}

function extractKeyMaterial(resolved: ResolvedPublicKey): {
  publicKey: crypto.KeyObject;
  leafCert?: crypto.X509Certificate;
} {
  if (typeof resolved === "string") {
    if (resolved.includes("BEGIN CERTIFICATE")) {
      const leafCert = new crypto.X509Certificate(resolved);
      return { publicKey: leafCert.publicKey, leafCert };
    }
    return { publicKey: crypto.createPublicKey(resolved) };
  }
  if ("certPem" in resolved && typeof resolved.certPem === "string") {
    const leafCert = new crypto.X509Certificate(resolved.certPem);
    return { publicKey: leafCert.publicKey, leafCert };
  }
  if ("publicKeyPem" in resolved && typeof resolved.publicKeyPem === "string") {
    return { publicKey: crypto.createPublicKey(resolved.publicKeyPem) };
  }
  if ("jwk" in resolved && resolved.jwk) {
    return { publicKey: crypto.createPublicKey({ key: resolved.jwk as crypto.JsonWebKey, format: "jwk" }) };
  }
  // Treat object itself as a JsonWebKey
  return { publicKey: crypto.createPublicKey({ key: resolved as crypto.JsonWebKey, format: "jwk" }) };
}

/**
 * Create an opt-in, SSRF-guarded async key resolver for FHIRsmith-style key permalinks
 * placed in `who.identifier.value` (e.g., `https://www.healthintersections.com.au/keys/key/...`).
 *
 * Security note: Per FHIRsmith's own security posture, verifiers MUST NOT blindly fetch
 * arbitrary URLs from untrusted documents. Callers MUST pass an explicit `allowedHosts` list.
 */
export function createPermalinkKeyResolver(opts: {
  allowedHosts: string[];
  fetchImpl?: typeof fetch;
}): AsyncKeyResolver {
  const allowed = new Set(opts.allowedHosts.map((h) => h.toLowerCase()));
  const doFetch = opts.fetchImpl ?? fetch;

  return async (kid: string, who?: FhirReference) => {
    const urlStr = who?.identifier?.value;
    if (!urlStr || !/^https?:\/\//i.test(urlStr)) return undefined;
    const parsed = new URL(urlStr);
    if (!allowed.has(parsed.host.toLowerCase())) {
      return undefined;
    }
    const resp = await doFetch(urlStr, { headers: { Accept: "application/json" } });
    if (!resp.ok) return undefined;
    const jwk = (await resp.json()) as JsonWebKey & { kid?: string };
    if (jwk.kid && jwk.kid !== kid) {
      throw new Error(
        `Fetched JWK kid ("${jwk.kid}") from ${urlStr} does not match JWS header kid ("${kid}")`,
      );
    }
    return jwk;
  };
}

function checkIpsBundleStructure(
  bundle: FhirBundle,
): BundleVerificationResult["ipsChecks"] {
  const checks: BundleVerificationResult["ipsChecks"] = [];

  checks.push({
    name: "bundle-type-document",
    passed: bundle.type === "document",
    severity: "error",
    detail:
      bundle.type === "document"
        ? 'Bundle.type is "document" (required by Bundle-uv-ips)'
        : `Expected Bundle.type="document", got "${bundle.type}"`,
  });

  checks.push({
    name: "bundle-identifier-timestamp",
    passed: Boolean(bundle.identifier?.value && bundle.timestamp),
    severity: "error",
    detail:
      bundle.identifier?.value && bundle.timestamp
        ? `Bundle.identifier ("${bundle.identifier.value}") and Bundle.timestamp ("${bundle.timestamp}") present`
        : "Bundle.identifier and Bundle.timestamp are mandatory (1..1) in Bundle-uv-ips",
  });

  const entries = bundle.entry ?? [];
  const firstType = entries[0]?.resource?.resourceType;
  checks.push({
    name: "composition-first-entry",
    passed: firstType === "Composition",
    severity: "error",
    detail:
      firstType === "Composition"
        ? "First Bundle.entry is a Composition resource"
        : `First Bundle.entry must be Composition, found "${firstType ?? "none"}"`,
  });

  const extraCompositions = entries.slice(1).filter((e) => e.resource?.resourceType === "Composition");
  checks.push({
    name: "bdl-ips-1-single-composition",
    passed: extraCompositions.length === 0,
    severity: "error",
    detail:
      extraCompositions.length === 0
        ? "No additional Composition resources beyond entry[0] (bdl-ips-1)"
        : `Found ${extraCompositions.length} extra Composition resource(s), violating bdl-ips-1`,
  });

  const hasPatient = entries.some((e) => e.resource?.resourceType === "Patient");
  checks.push({
    name: "patient-entry-present",
    passed: hasPatient,
    severity: "error",
    detail: hasPatient
      ? "Patient entry present (Bundle.entry:patient 1..1)"
      : "Missing required Patient entry in IPS Bundle",
  });

  if (bundle.signature) {
    checks.push({
      name: "no-legacy-bundle-signature",
      passed: false,
      severity: "warning",
      detail:
        "Bundle.signature is present (removed in FHIR R6; R6 requires embedded Provenance entries)",
    });
  }

  return checks;
}

/**
 * Synchronously verify all embedded FHIR R6 signing `Provenance` entries in an IPS Bundle.
 */
export function verifyIpsBundle(
  bundle: FhirBundle,
  options: VerifyOptions = {},
): BundleVerificationResult {
  const ipsChecks =
    options.checkIpsStructure === false ? [] : checkIpsBundleStructure(bundle);
  const entries = bundle.entry ?? [];
  const signatures: SignatureVerificationDetail[] = [];

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    if (!isEmbeddedSigningProvenanceEntry(entry)) continue;

    const prov = entry.resource as FhirProvenance;
    const provSigs = prov.signature ?? [];
    const digitalSigs = provSigs
      .map((sig, idx) => ({ sig, idx }))
      .filter(({ sig }) => isDigitalSignature(sig));

    if (digitalSigs.length === 0) {
      signatures.push(missingDigitalSigDetail(i, entry.fullUrl, prov));
      continue;
    }

    for (const { sig, idx } of digitalSigs) {
      const preKey = resolveSyncKey(sig, prov, options.keyResolver);
      signatures.push(
        verifySingleProvenanceSignature(bundle, prov, i, entry.fullUrl, sig, idx, options, preKey),
      );
    }
  }

  const ipsValid = ipsChecks.filter((c) => c.severity === "error").every((c) => c.passed);
  const sigsValid = signatures.length > 0 && signatures.every((s) => s.valid);

  return {
    valid: ipsValid && sigsValid,
    ipsChecks,
    signatureCount: signatures.length,
    signatures,
  };
}

/**
 * Asynchronously verify all embedded FHIR R6 signing `Provenance` entries in an IPS Bundle
 * (supports async KeyProviders such as keystores or allowlisted key-permalink resolvers).
 */
export async function verifyIpsBundleAsync(
  bundle: FhirBundle,
  options: AsyncVerifyOptions = {},
): Promise<BundleVerificationResult> {
  const ipsChecks =
    options.checkIpsStructure === false ? [] : checkIpsBundleStructure(bundle);
  const entries = bundle.entry ?? [];
  const signatures: SignatureVerificationDetail[] = [];

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    if (!isEmbeddedSigningProvenanceEntry(entry)) continue;

    const prov = entry.resource as FhirProvenance;
    const provSigs = prov.signature ?? [];
    const digitalSigs = provSigs
      .map((sig, idx) => ({ sig, idx }))
      .filter(({ sig }) => isDigitalSignature(sig));

    if (digitalSigs.length === 0) {
      signatures.push(missingDigitalSigDetail(i, entry.fullUrl, prov));
      continue;
    }

    for (const { sig, idx } of digitalSigs) {
      let preKey: { resolved?: ResolvedPublicKey; error?: string } = {};
      if (options.keyResolver && sig.data) {
        const kid = peekJwsKid(sig.data);
        if (kid) {
          try {
            preKey.resolved = await options.keyResolver(kid, sig.who ?? prov.agent?.[0]?.who);
          } catch (err) {
            preKey.error = String(err);
          }
        }
      }
      signatures.push(
        verifySingleProvenanceSignature(bundle, prov, i, entry.fullUrl, sig, idx, options, preKey),
      );
    }
  }

  const ipsValid = ipsChecks.filter((c) => c.severity === "error").every((c) => c.passed);
  const sigsValid = signatures.length > 0 && signatures.every((s) => s.valid);

  return {
    valid: ipsValid && sigsValid,
    ipsChecks,
    signatureCount: signatures.length,
    signatures,
  };
}

function peekJwsKid(sigDataB64: string): string | undefined {
  try {
    const compact = Buffer.from(sigDataB64, "base64").toString("utf8");
    const hdrB64u = compact.split(".")[0];
    if (!hdrB64u) return undefined;
    const hdr = JSON.parse(Buffer.from(hdrB64u, "base64url").toString("utf8"));
    return typeof hdr.kid === "string" ? hdr.kid : undefined;
  } catch {
    return undefined;
  }
}

function resolveSyncKey(
  sig: FhirSignature,
  prov: FhirProvenance,
  resolver: VerifyOptions["keyResolver"],
): { resolved?: ResolvedPublicKey; error?: string } {
  if (!resolver || !sig.data) return {};
  const kid = peekJwsKid(sig.data);
  if (!kid) return {};
  try {
    return { resolved: resolver(kid, sig.who ?? prov.agent?.[0]?.who) };
  } catch (err) {
    return { error: String(err) };
  }
}

function missingDigitalSigDetail(
  provenanceIndex: number,
  provenanceFullUrl: string | undefined,
  prov: FhirProvenance,
): SignatureVerificationDetail {
  return {
    provenanceIndex,
    provenanceFullUrl,
    provenanceId: prov.id,
    signatureIndex: 0,
    valid: false,
    targets: (prov.target ?? []).map((t) => t.reference ?? ""),
    signerSans: [],
    checks: [
      {
        name: "digital-signature-present",
        passed: false,
        severity: "error",
        detail: "Embedded signing Provenance has no digital Signature element",
      },
    ],
  };
}

function verifySingleProvenanceSignature(
  bundle: FhirBundle,
  prov: FhirProvenance,
  provenanceIndex: number,
  provenanceFullUrl: string | undefined,
  sig: FhirSignature,
  signatureIndex: number,
  options: Omit<VerifyOptions, "keyResolver">,
  preResolvedKey: { resolved?: ResolvedPublicKey; error?: string },
): SignatureVerificationDetail {
  const checks: SignatureVerificationDetail["checks"] = [];
  const targets = (prov.target ?? []).map((t) => t.reference ?? "");
  const toleranceMs = options.timeToleranceMs ?? DEFAULT_TIME_TOLERANCE_MS;
  const allowLegacyStrip = options.allowLegacyBundleSignatureStripping ?? true;

  const addCheck = (
    name: string,
    passed: boolean,
    detail: string,
    severity: "error" | "warning" | "info" = "error",
  ) => checks.push({ name, passed, severity, detail });

  // 1. Check sigFormat
  const sigFormatOk = sig.sigFormat?.toLowerCase() === "application/jose";
  addCheck(
    "sigFormat-jose",
    sigFormatOk,
    sigFormatOk
      ? 'Signature.sigFormat is "application/jose"'
      : `Expected Signature.sigFormat="application/jose", got "${sig.sigFormat ?? "missing"}"`,
    "warning",
  );

  // 2. Decode Base64 Signature.data -> detached JWS
  if (!sig.data) {
    addCheck("signature-data-present", false, "Signature.data is missing");
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks);
  }

  let compactJws: string;
  try {
    compactJws = Buffer.from(sig.data, "base64").toString("utf8");
  } catch (err) {
    addCheck("signature-data-base64", false, `Failed to base64-decode Signature.data: ${err}`);
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks);
  }

  const jwsParts = compactJws.split(".");
  if (jwsParts.length !== 3) {
    addCheck(
      "jws-compact-structure",
      false,
      `Decoded Signature.data is not a 3-part compact JWS (got ${jwsParts.length} parts)`,
    );
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks);
  }

  const [headerB64u, payloadB64u, sigB64u] = jwsParts as [string, string, string];

  // 3. Detached payload MUST be empty (R6 §6.1.2.2.6)
  const detachedOk = payloadB64u === "";
  addCheck(
    "jws-detached-empty-payload",
    detachedOk,
    detachedOk
      ? "JWS payload segment is empty (RFC 7515 Appendix F detached signature)"
      : "JWS payload segment is NOT empty; FHIR R6 §6.1.2.2.6 mandates detached signatures with empty payload",
  );

  // 4. Parse JWS protected header
  let header: FhirJwsProtectedHeader;
  try {
    header = JSON.parse(Buffer.from(headerB64u, "base64url").toString("utf8"));
  } catch (err) {
    addCheck("jws-header-json", false, `Failed to parse JWS protected header JSON: ${err}`);
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks);
  }

  // 4b. Security checks on JWS header (RFC 7515 §4.1.11 crit, RFC 7797 b64:false, alg safety)
  if (header.b64 === false) {
    addCheck(
      "jws-b64-encoded",
      false,
      "Unencoded detached payload (b64: false / RFC 7797) is not supported for FHIR JWS signatures",
    );
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
      algorithm: header.alg,
      signedAt: header.sigT,
    });
  }

  if (Array.isArray(header.crit)) {
    const unknownCrit = header.crit.filter((c) => !UNDERSTOOD_CRIT.has(c));
    addCheck(
      "jws-crit-understood",
      unknownCrit.length === 0,
      unknownCrit.length === 0
        ? `All critical JWS header parameters understood: [${header.crit.join(", ")}]`
        : `Unsupported critical JWS header parameter(s): [${unknownCrit.join(", ")}] (RFC 7515 §4.1.11)`,
    );
    if (unknownCrit.length > 0) {
      return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
        algorithm: header.alg,
        signedAt: header.sigT,
      });
    }
  }

  if (typeof header.alg !== "string" || header.alg === "none" || /^HS/i.test(header.alg)) {
    addCheck(
      "jws-alg-asymmetric",
      false,
      `JWS algorithm "${String(header.alg)}" is not a permitted asymmetric digital signature algorithm`,
    );
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
      algorithm: String(header.alg),
      signedAt: header.sigT,
    });
  }

  // 5. Protected header SHALL contain `x5c` or `kid`
  const hasKeyId = Boolean((Array.isArray(header.x5c) && header.x5c.length > 0) || header.kid);
  addCheck(
    "jws-header-x5c-or-kid",
    hasKeyId,
    hasKeyId
      ? `JWS protected header includes ${header.x5c?.length ? `x5c (${header.x5c.length} cert(s))` : ""}${header.x5c?.length && header.kid ? " and " : ""}${header.kid ? `kid="${header.kid}"` : ""}`
      : "JWS protected header must contain either `x5c` or `kid` (R6 §6.1.2.2.6)",
  );

  // 6. Determine and cross-check canonicalization URI (`Signature.targetFormat` vs JWS `canon`)
  const parsedTf = parseTargetFormat(sig.targetFormat);
  const tfCanon = parsedTf.canonicalization;
  const hdrCanon = typeof header.canon === "string" ? header.canon : undefined;

  if (tfCanon && hdrCanon && tfCanon !== hdrCanon) {
    addCheck(
      "canonicalization-agreement",
      false,
      `Signature.targetFormat canonicalization ("${tfCanon}") disagrees with JWS header canon ("${hdrCanon}")`,
    );
  } else {
    addCheck(
      "canonicalization-agreement",
      true,
      `Canonicalization URI: "${tfCanon ?? hdrCanon ?? CANONICALIZATION_URIS.JSON}"`,
    );
  }

  const canonUri = (tfCanon ?? hdrCanon ?? CANONICALIZATION_URIS.JSON) as string;
  if (!isSupportedCanonicalization(canonUri)) {
    addCheck("canonicalization-supported", false, `Unsupported canonicalization URI: "${canonUri}"`);
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
      canonicalization: canonUri,
      algorithm: header.alg,
      signedAt: header.sigT,
    });
  }

  // 7. Cross-check timestamp (`sigT` vs `Provenance.occurredDateTime` vs `Signature.when`)
  const provWhen = prov.occurredDateTime;
  const sigWhen = sig.when;
  const hdrSigT = header.sigT;

  if (sigWhen && provWhen) {
    addCheck(
      "when-provenance-signature-agreement",
      sameInstant(sigWhen, provWhen, toleranceMs),
      sameInstant(sigWhen, provWhen, toleranceMs)
        ? `Signature.when ("${sigWhen}") agrees with Provenance.occurredDateTime ("${provWhen}")`
        : `Signature.when ("${sigWhen}") disagrees with Provenance.occurredDateTime ("${provWhen}")`,
    );
  }
  const effectiveFhirWhen = sigWhen ?? provWhen;
  if (hdrSigT && effectiveFhirWhen) {
    addCheck(
      "sigT-agreement",
      sameInstant(hdrSigT, effectiveFhirWhen, toleranceMs),
      sameInstant(hdrSigT, effectiveFhirWhen, toleranceMs)
        ? `JWS sigT ("${hdrSigT}") agrees with FHIR timestamp ("${effectiveFhirWhen}")`
        : `JWS sigT ("${hdrSigT}") disagrees with FHIR timestamp ("${effectiveFhirWhen}")`,
    );
  } else if (!hdrSigT) {
    addCheck("sigT-present", false, "JWS protected header SHOULD contain `sigT`", "warning");
  }

  // 8. Cross-check signature purpose (`srCms` vs `Signature.type` vs `Provenance.agent.type`)
  // Interop note: `Provenance.agent.type.coding` may include an additional R4
  // `provenance-participant-type` role coding (e.g. `custodian`, `verifier`, `author`)
  // alongside the ASTM E1762-95(2013) coding (as FHIRsmith does). We compare agreement
  // on the ASTM signature-purpose codings so dual-coded R4 Provenances verify cleanly.
  const srCmCodes = (header.srCms ?? [])
    .map((c) => c?.commId?.id)
    .filter((x): x is string => typeof x === "string")
    .map(stripUrnOid);

  addCheck(
    "jws-srCms-present",
    srCmCodes.length > 0,
    srCmCodes.length > 0
      ? `JWS srCms present: [${srCmCodes.join(", ")}]`
      : "JWS protected header SHALL contain `srCms` signer commitments (R6 §6.1.2.2.6)",
  );

  const provAgentCodings: FhirCoding[] = prov.agent?.flatMap((a) => a.type?.coding ?? []) ?? [];
  const sigTypeCodings: FhirCoding[] = sig.type ?? [];

  const extractAstmCodes = (codings: FhirCoding[]) =>
    codings
      .filter((c) => c.system === ASTM_SIGNATURE_SYSTEM || (!c.system && /^[0-2](\.\d+)+$/.test(c.code ?? "")))
      .map((c) => c.code)
      .filter((x): x is string => typeof x === "string");

  if (sigTypeCodings.length > 0 && provAgentCodings.length > 0) {
    const sigAstm = new Set(extractAstmCodes(sigTypeCodings));
    const provAstm = new Set(extractAstmCodes(provAgentCodings));
    const astmAgrees =
      sigAstm.size > 0 &&
      sigAstm.size === provAstm.size &&
      [...sigAstm].every((x) => provAstm.has(x));
    const extraRoles = provAgentCodings
      .filter((c) => c.system && c.system !== ASTM_SIGNATURE_SYSTEM)
      .map((c) => `${c.code}`);
    addCheck(
      "type-provenance-signature-agreement",
      astmAgrees,
      astmAgrees
        ? `Signature.type ASTM code(s) ([${[...sigAstm].join(", ")}]) agree with Provenance.agent.type${extraRoles.length ? ` (plus participant role(s): ${extraRoles.join(", ")})` : ""}`
        : `Signature.type ASTM code(s) ([${[...sigAstm].join(", ")}]) disagree with Provenance.agent.type ASTM code(s) ([${[...provAstm].join(", ")}])`,
    );
  }

  const effectiveTypeCodings = sigTypeCodings.length > 0 ? sigTypeCodings : provAgentCodings;
  if (srCmCodes.length > 0 && effectiveTypeCodings.length > 0) {
    const fhirAstmCodes = extractAstmCodes(effectiveTypeCodings);
    const agrees =
      srCmCodes.length === fhirAstmCodes.length &&
      srCmCodes.every((code) => fhirAstmCodes.includes(code));
    addCheck(
      "srCms-fhir-type-agreement",
      agrees,
      agrees
        ? `JWS srCms ([${srCmCodes.join(", ")}]) matches FHIR signature purpose ([${fhirAstmCodes.join(", ")}])`
        : `JWS srCms ([${srCmCodes.join(", ")}]) does NOT match FHIR signature purpose ([${fhirAstmCodes.join(", ")}])`,
    );
  }

  // 9. Cross-check `Signature.who` vs `Provenance.agent[].who`
  const provWhos = (prov.agent ?? []).map((a) => a.who).filter(Boolean);
  const sigWho = sig.who;
  if (sigWho && provWhos.length > 0) {
    const whoAgrees = provWhos.some(
      (pw) =>
        (sigWho.reference ?? "") === (pw.reference ?? "") &&
        (sigWho.identifier?.value ?? "") === (pw.identifier?.value ?? ""),
    );
    addCheck(
      "who-provenance-signature-agreement",
      whoAgrees,
      whoAgrees
        ? "Signature.who agrees with Provenance.agent.who"
        : "Signature.who disagrees with Provenance.agent.who (violates R6 §6.1.2.2.8)",
    );
  }

  // 10. Extract public key & X.509 certificate, verify cert chain + `who` binding
  let publicKey: crypto.KeyObject | undefined;
  let leafCert: crypto.X509Certificate | undefined;
  let signerSubject: string | undefined;
  let signerSans: string[] = [];
  let chainTrusted: boolean | undefined;
  const x5cP256CaSubjects: string[] = [];

  if (Array.isArray(header.x5c) && header.x5c.length > 0) {
    try {
      const chainPems = header.x5c.map(derBase64ToCertPem);
      const chainCerts = chainPems.map((p) => new crypto.X509Certificate(p));
      leafCert = chainCerts[0]!;
      publicKey = leafCert.publicKey;
      signerSubject = x509ToRfc4514Subject(leafCert);
      signerSans = extractSans(leafCert).map((s) => s.raw);

      for (const c of chainCerts) {
        if (
          c.ca &&
          c.publicKey.asymmetricKeyType === "ec" &&
          c.publicKey.asymmetricKeyDetails?.namedCurve === "prime256v1"
        ) {
          x5cP256CaSubjects.push(x509ToRfc4514Subject(c));
        }
      }

      const checkDate =
        options.checkCertValidityAt ??
        (hdrSigT && !Number.isNaN(Date.parse(hdrSigT)) ? new Date(hdrSigT) : new Date());
      const chainResult = verifyX509Chain(chainPems, options.trustedCaPems, checkDate);
      chainTrusted = chainResult.chainTrusted;

      addCheck("x509-validity-period", chainResult.validityOk, chainResult.detail);
      if (options.trustedCaPems && options.trustedCaPems.length > 0) {
        addCheck("x509-trust-chain", chainResult.chainTrusted === true, chainResult.detail);
      } else {
        addCheck("x509-trust-chain", true, chainResult.detail, "info");
      }

      // Check `who` matches X.509 cert (Subject DN or SAN) per R6 §6.1.2.2.6
      const effectiveWho = sigWho ?? provWhos[0];
      const whoMatch = matchWhoAgainstX509(effectiveWho, leafCert);
      addCheck("who-matches-x509", whoMatch.matched, whoMatch.detail);
    } catch (err) {
      addCheck("x509-parse", false, `Failed to parse x5c certificate chain: ${err}`);
      return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
        canonicalization: canonUri,
        algorithm: header.alg,
        signedAt: hdrSigT,
      });
    }
  } else if (header.kid) {
    if (preResolvedKey.error) {
      addCheck("kid-resolve", false, `Error resolving key for kid="${header.kid}": ${preResolvedKey.error}`);
      return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
        canonicalization: canonUri,
        algorithm: header.alg,
        signedAt: hdrSigT,
      });
    }
    if (!preResolvedKey.resolved) {
      addCheck(
        "public-key-available",
        false,
        `No x5c certificate and no key resolved for kid="${header.kid}"`,
      );
      return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
        canonicalization: canonUri,
        algorithm: header.alg,
        signedAt: hdrSigT,
      });
    }
    try {
      const mat = extractKeyMaterial(preResolvedKey.resolved);
      publicKey = mat.publicKey;
      leafCert = mat.leafCert;
      if (leafCert) {
        signerSubject = x509ToRfc4514Subject(leafCert);
        signerSans = extractSans(leafCert).map((s) => s.raw);
        const effectiveWho = sigWho ?? provWhos[0];
        const whoMatch = matchWhoAgainstX509(effectiveWho, leafCert);
        addCheck("who-matches-x509", whoMatch.matched, whoMatch.detail);
      } else {
        addCheck(
          "kid-jwk-resolved",
          true,
          `Resolved raw public key for kid="${header.kid}" (no X.509 certificate; Subject/SAN check N/A)`,
          "info",
        );
      }
    } catch (err) {
      addCheck("kid-key-parse", false, `Failed to parse resolved key for kid="${header.kid}": ${err}`);
      return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
        canonicalization: canonUri,
        algorithm: header.alg,
        signedAt: hdrSigT,
      });
    }
  } else {
    addCheck("public-key-available", false, "Neither x5c nor kid present in JWS header");
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
      canonicalization: canonUri,
      algorithm: header.alg,
      signedAt: hdrSigT,
    });
  }

  // 10b. Verify JWS `alg` matches the public key type & curve
  const allowedAlgs = allowedJwsAlgsForKey(publicKey);
  const algCompatible = allowedAlgs.includes(header.alg as JwsAlgorithm);
  addCheck(
    "jws-alg-matches-key",
    algCompatible,
    algCompatible
      ? `JWS alg "${header.alg}" is compatible with ${publicKey.asymmetricKeyType} public key`
      : `JWS alg "${header.alg}" is NOT compatible with ${publicKey.asymmetricKeyType} public key (allowed: ${allowedAlgs.join(", ") || "none"})`,
  );
  if (!algCompatible) {
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
      canonicalization: canonUri,
      algorithm: header.alg,
      signedAt: hdrSigT,
      signerSubject,
      signerSans,
      chainTrusted,
    });
  }

  // 10c. Cryptographic posture advisory (Dec 2026 NSA/CISA PP-26-4956, NIST, Chrome 164+ P-256 CA cutoff)
  const isP256Sig =
    header.alg === "ES256" ||
    (publicKey.asymmetricKeyType === "ec" &&
      publicKey.asymmetricKeyDetails?.namedCurve === "prime256v1");
  if (isP256Sig || x5cP256CaSubjects.length > 0) {
    const reasons: string[] = [];
    if (isP256Sig) {
      reasons.push(`signature uses ${header.alg} (ECDSA P-256)`);
    }
    if (x5cP256CaSubjects.length > 0) {
      reasons.push(
        `x5c CA certificate(s) use ECDSA P-256 (${x5cP256CaSubjects.join("; ")}) — banned by Chrome 164+/Edge starting 2027-03-15`,
      );
    }
    addCheck(
      "crypto-p256-advisory",
      true,
      `Dec 2026 NIST/NSA/Chrome P-256 advisory: ${reasons.join("; ")}. Prefer ES384 (P-384) interim or RFC 9964 ML-DSA-65/87 for long-lived clinical documents.`,
      "info",
    );
  }

  // 11. Reconstruct canonical payload and verify JWS signature cryptographically
  let canonicalJson: string;
  try {
    const built = buildCanonicalSigningPayload(bundle, prov, canonUri as CanonicalizationUri, {
      stripLegacyBundleSignature: false,
    });
    canonicalJson = built.canonicalJson;
  } catch (err) {
    addCheck("canonical-payload-build", false, `Failed to reconstruct canonical payload: ${err}`);
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
      canonicalization: canonUri,
      algorithm: header.alg,
      signedAt: hdrSigT,
      signerSubject,
      signerSans,
      chainTrusted,
    });
  }

  const verifyWithPayload = (payloadJson: string) => {
    const payloadB64u = Buffer.from(payloadJson, "utf8").toString("base64url");
    return jwsVerifyBytes(header.alg, `${headerB64u}.${payloadB64u}`, sigB64u, publicKey!);
  };

  let cryptoOk = false;
  let verifiedViaLegacyStrip = false;
  try {
    cryptoOk = verifyWithPayload(canonicalJson);
    // R4/R6 interop fallback: if Bundle has a legacy R4 `Bundle.signature` (e.g. image/png)
    // and verification failed with it intact, check with `Bundle.signature` stripped (as FHIRsmith does).
    if (!cryptoOk && allowLegacyStrip && bundle.signature) {
      const strippedBuilt = buildCanonicalSigningPayload(bundle, prov, canonUri as CanonicalizationUri, {
        stripLegacyBundleSignature: true,
      });
      if (verifyWithPayload(strippedBuilt.canonicalJson)) {
        cryptoOk = true;
        verifiedViaLegacyStrip = true;
        canonicalJson = strippedBuilt.canonicalJson;
      }
    }
  } catch (err) {
    addCheck("jws-cryptographic-verify", false, `Cryptographic verification error: ${err}`);
    return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
      canonicalization: canonUri,
      algorithm: header.alg,
      signedAt: hdrSigT,
      signerSubject,
      signerSans,
      chainTrusted,
      canonicalPayloadPreview: canonicalJson.slice(0, 200),
    });
  }

  if (verifiedViaLegacyStrip) {
    addCheck(
      "legacy-bundle-signature-stripped",
      true,
      "Verified after stripping legacy R4 Bundle.signature (FHIRsmith #document behavior; note Bundle.signature itself is NOT protected by this Provenance signature)",
      "warning",
    );
  }

  addCheck(
    "jws-cryptographic-verify",
    cryptoOk,
    cryptoOk
      ? `JWS ${header.alg} signature cryptographically verified over ${canonicalJson.length}-byte canonical payload`
      : `JWS ${header.alg} cryptographic verification FAILED (payload tampered or canonicalization mismatch)`,
  );

  return finalizeDetail(provenanceIndex, provenanceFullUrl, prov.id, signatureIndex, targets, checks, {
    canonicalization: canonUri,
    algorithm: header.alg,
    signedAt: hdrSigT,
    signerSubject,
    signerSans,
    chainTrusted,
    canonicalPayloadPreview: canonicalJson.slice(0, 240),
  });
}

function finalizeDetail(
  provenanceIndex: number,
  provenanceFullUrl: string | undefined,
  provenanceId: string | undefined,
  signatureIndex: number,
  targets: string[],
  checks: SignatureVerificationDetail["checks"],
  extra: Partial<SignatureVerificationDetail> = {},
): SignatureVerificationDetail {
  const valid = checks.filter((c) => c.severity === "error").every((c) => c.passed);
  return {
    provenanceIndex,
    provenanceFullUrl,
    provenanceId,
    signatureIndex,
    valid,
    targets,
    signerSans: [],
    checks,
    ...extra,
  };
}

/**
 * Helper to verify a legacy R4-style `Bundle.signature` (used in the stale worked example
 * on FHIR R6 signatures.html §6.1.2.3.1), useful for cross-checking our JCS & JWS engine
 * directly against the HL7 spec test vector.
 */
export function verifyLegacyBundleSignature(bundle: FhirBundle): {
  valid: boolean;
  canonicalPayload: string;
  signerSubject?: string;
  whoMatched: boolean;
} {
  if (!bundle.signature?.data) {
    throw new Error("Bundle has no legacy Bundle.signature.data");
  }
  const sig = bundle.signature;
  const compactJws = Buffer.from(sig.data, "base64").toString("utf8");
  const [headerB64u, payloadB64u, sigB64u] = compactJws.split(".") as [string, string, string];
  if (payloadB64u !== "") {
    throw new Error("Expected detached JWS with empty payload");
  }
  const header: FhirJwsProtectedHeader = JSON.parse(
    Buffer.from(headerB64u, "base64url").toString("utf8"),
  );
  const canon = (parseTargetFormat(sig.targetFormat).canonicalization ??
    header.canon ??
    CANONICALIZATION_URIS.JSON) as CanonicalizationUri;

  const stripped = structuredClone(bundle);
  delete stripped.signature;
  const canonicalPayload = canonicalizeJcs(applyCanonicalizationTransform(stripped, canon));

  const leafCert = new crypto.X509Certificate(derBase64ToCertPem(header.x5c![0]!));
  const signingInput = `${headerB64u}.${Buffer.from(canonicalPayload, "utf8").toString("base64url")}`;
  const valid = jwsVerifyBytes(header.alg, signingInput, sigB64u, leafCert.publicKey);
  const whoMatch = matchWhoAgainstX509(sig.who, leafCert);

  return {
    valid: valid && whoMatch.matched,
    canonicalPayload,
    signerSubject: x509ToRfc4514Subject(leafCert),
    whoMatched: whoMatch.matched,
  };
}
