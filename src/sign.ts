import crypto from "node:crypto";
import {
  buildCanonicalSigningPayload,
  formatTargetFormat,
} from "./canonicalize.ts";
import {
  ASTM_SIGNATURE_SYSTEM,
  ASTM_SIGNATURE_TYPES,
  CANONICALIZATION_URIS,
  PROVENANCE_PARTICIPANT_TYPE_SYSTEM,
  type FhirBundle,
  type FhirCoding,
  type FhirJwsProtectedHeader,
  type FhirProvenance,
  type FhirSignature,
  type JwsAlgorithm,
  type SignIpsOptions,
} from "./types.ts";
import { pemToDerBase64 } from "./x509.ts";

/**
 * Format an ISO-8601 UTC timestamp without fractional seconds (`YYYY-MM-DDTHH:MM:SSZ`),
 * matching both FHIR `instant`/`dateTime` and JAdES `sigT` (RFC 3339 UTC).
 */
export function formatUtcTimestamp(date: Date = new Date()): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/**
 * Normalize an ASTM signature purpose code to a `urn:oid:...` URN for JAdES `srCms.commId.id`,
 * matching both FHIR R6 §6.1.2.3.1 and FHIRsmith.
 */
export function toUrnOid(code: string): string {
  return code.startsWith("urn:oid:") ? code : `urn:oid:${code}`;
}

/**
 * Return the JOSE algorithms valid for a given Node/Bun KeyObject
 * (superset of FHIRsmith `algsForKey`, adding RFC 9964 ML-DSA-44/65/87).
 */
export function allowedJwsAlgsForKey(key: crypto.KeyObject): JwsAlgorithm[] {
  switch (key.asymmetricKeyType as string | undefined) {
    case "ec": {
      const curve = key.asymmetricKeyDetails?.namedCurve;
      if (curve === "prime256v1") return ["ES256"];
      if (curve === "secp384r1") return ["ES384"];
      if (curve === "secp521r1") return ["ES512"];
      return [];
    }
    case "rsa":
      return ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"];
    case "rsa-pss":
      return ["PS256", "PS384", "PS512"];
    case "ed25519":
      return ["Ed25519", "EdDSA"];
    case "ml-dsa-44":
      return ["ML-DSA-44"];
    case "ml-dsa-65":
      return ["ML-DSA-65"];
    case "ml-dsa-87":
      return ["ML-DSA-87"];
    default:
      return [];
  }
}

export function jwsSignBytes(
  alg: JwsAlgorithm,
  signingInput: string,
  privateKeyPem: string,
): Buffer {
  const data = Buffer.from(signingInput, "utf8");
  const key = crypto.createPrivateKey(privateKeyPem);
  const allowed = allowedJwsAlgsForKey(key);
  if (!allowed.includes(alg)) {
    throw new Error(
      `Algorithm "${alg}" is incompatible with ${key.asymmetricKeyType ?? "unknown"} key (allowed: ${allowed.join(", ") || "none"})`,
    );
  }

  if (
    alg === "Ed25519" ||
    alg === "EdDSA" ||
    alg === "ML-DSA-44" ||
    alg === "ML-DSA-65" ||
    alg === "ML-DSA-87"
  ) {
    return crypto.sign(null, data, key);
  }

  const m = /^(ES|RS|PS)(256|384|512)$/.exec(alg);
  if (!m) {
    throw new Error(`Unsupported JWS algorithm: ${alg}`);
  }
  const hash = `sha${m[2]}`;
  if (m[1] === "ES") {
    return crypto.sign(hash, data, { key, dsaEncoding: "ieee-p1363" });
  }
  if (m[1] === "PS") {
    return crypto.sign(hash, data, {
      key,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: Number(m[2]) / 8,
    });
  }
  return crypto.sign(hash, data, key);
}

/**
 * Infer a matching R4 `provenance-participant-type` role coding for an ASTM signature purpose,
 * matching FHIRsmith's convention for satisfying R4's extensible binding on `Provenance.agent.type`.
 */
function inferParticipantRole(astmCode: string): { code: string; display: string } | undefined {
  switch (astmCode) {
    case ASTM_SIGNATURE_TYPES.AUTHOR.code:
    case ASTM_SIGNATURE_TYPES.COAUTHOR.code:
      return { code: "author", display: "Author" };
    case ASTM_SIGNATURE_TYPES.VERIFICATION.code:
    case ASTM_SIGNATURE_TYPES.VALIDATION.code:
    case ASTM_SIGNATURE_TYPES.REVIEW.code:
      return { code: "verifier", display: "Verifier" };
    case ASTM_SIGNATURE_TYPES.SOURCE.code:
      return { code: "custodian", display: "Custodian" };
    default:
      return { code: "attester", display: "Attester" };
  }
}

export interface SignIpsResult {
  signedBundle: FhirBundle;
  provenanceFullUrl: string;
  provenanceId: string;
  compactDetachedJws: string;
  protectedHeader: FhirJwsProtectedHeader;
  canonicalPayload: string;
}

/**
 * Sign an IPS Document Bundle (or any FHIR Document Bundle) by appending an embedded
 * signing `Provenance` entry per FHIR R6 §6.1.2.2.9 (and §6.1.2.2.6 / §6.1.2.2.8).
 *
 * Does not mutate the input `bundle`; returns a new signed `Bundle` plus debug metadata.
 */
export function signIpsBundle(
  bundle: FhirBundle,
  options: SignIpsOptions,
): SignIpsResult {
  if (bundle.resourceType !== "Bundle") {
    throw new Error(`Expected resourceType "Bundle", got "${bundle.resourceType}"`);
  }

  const canon = options.canonicalization ?? CANONICALIZATION_URIS.JSON_DOCUMENT;
  const sigType = options.signatureType ?? ASTM_SIGNATURE_TYPES.AUTHOR;
  const profile = options.profile ?? "r4-compat";
  const when = options.when ?? formatUtcTimestamp();
  const provenanceId = options.provenanceId ?? crypto.randomUUID();
  const provenanceFullUrl = `urn:uuid:${provenanceId}`;
  const includeCanonHeader = options.includeCanonHeader ?? true;

  // Build Provenance.target: `#/` MUST be included for an embedded Bundle signature (§6.1.2.2.9)
  const targetRefs = ["#/", ...(options.additionalTargets ?? []).filter((r) => r !== "#/")];

  const astmCoding: FhirCoding = {
    system: ASTM_SIGNATURE_SYSTEM,
    code: sigType.code,
    ...(sigType.display ? { display: sigType.display } : {}),
  };

  const agentTypeCodings: FhirCoding[] = [astmCoding];
  if (profile === "r4-compat" && options.participantRole !== null) {
    const role = options.participantRole ?? inferParticipantRole(sigType.code);
    if (role) {
      agentTypeCodings.push({
        system: PROVENANCE_PARTICIPANT_TYPE_SYSTEM,
        code: role.code,
        ...(role.display ? { display: role.display } : {}),
      });
    }
  }

  // Assemble the signing Provenance (without digital Signature.data yet, so `#` self-signing works)
  const provenance: FhirProvenance = {
    resourceType: "Provenance",
    id: provenanceId,
    target: targetRefs.map((reference) => ({ reference })),
    occurredDateTime: when,
    ...(profile === "r4-compat" ? { recorded: when } : {}),
    ...(options.why && profile === "r6-strict" ? { why: options.why } : {}),
    agent: [
      {
        type: { coding: agentTypeCodings },
        who: structuredClone(options.signer.who),
        ...(options.signer.onBehalfOf
          ? { onBehalfOf: structuredClone(options.signer.onBehalfOf) }
          : {}),
      },
    ],
  };

  // Clone Bundle and build canonical payload BEFORE finalizing Signature.data
  const signedBundle = structuredClone(bundle);
  if (!Array.isArray(signedBundle.entry)) {
    signedBundle.entry = [];
  }

  const { canonicalJson } = buildCanonicalSigningPayload(signedBundle, provenance, canon, {
    stripLegacyBundleSignature: options.stripLegacyBundleSignature,
  });

  // Build JWS protected header per FHIR R6 §6.1.2.2.6 & worked example §6.1.2.3.1
  const x5c = (options.signer.certificateChainPem ?? []).map(pemToDerBase64);
  if (x5c.length === 0 && !options.signer.kid) {
    throw new Error("JWS protected header SHALL contain either `x5c` or `kid` (R6 §6.1.2.2.6)");
  }

  const protectedHeader: FhirJwsProtectedHeader = {
    alg: options.signer.alg,
    typ: "JOSE",
    ...(options.signer.kid ? { kid: options.signer.kid } : {}),
    sigT: when,
    ...(includeCanonHeader ? { canon } : {}),
    srCms: [
      {
        commId: {
          id: toUrnOid(sigType.code),
          ...(sigType.display ? { desc: sigType.display } : {}),
        },
      },
    ],
    ...(x5c.length > 0 ? { x5c } : {}),
  };

  const headerB64u = Buffer.from(JSON.stringify(protectedHeader), "utf8").toString("base64url");
  const payloadB64u = Buffer.from(canonicalJson, "utf8").toString("base64url");
  const signingInput = `${headerB64u}.${payloadB64u}`;

  const signatureBytes = jwsSignBytes(options.signer.alg, signingInput, options.signer.privateKeyPem);
  const sigB64u = signatureBytes.toString("base64url");

  // RFC 7515 Appendix F detached compact JWS (empty payload between two dots `..`)
  const compactDetachedJws = `${headerB64u}..${sigB64u}`;

  // FHIR R6 §6.1.2.2.6: Signature.data is Base64-encoded compact JWS (double-encoded!)
  const signatureDataB64 = Buffer.from(compactDetachedJws, "utf8").toString("base64");

  const fhirSignature: FhirSignature = {
    ...(profile === "r4-compat"
      ? {
          type: [astmCoding],
          when,
          who: structuredClone(options.signer.who),
          ...(options.signer.onBehalfOf
            ? { onBehalfOf: structuredClone(options.signer.onBehalfOf) }
            : {}),
        }
      : {}),
    targetFormat: formatTargetFormat(canon),
    sigFormat: "application/jose",
    data: signatureDataB64,
  };

  provenance.signature = [fhirSignature];

  signedBundle.entry.push({
    fullUrl: provenanceFullUrl,
    resource: provenance,
  });

  return {
    signedBundle,
    provenanceFullUrl,
    provenanceId,
    compactDetachedJws,
    protectedHeader,
    canonicalPayload: canonicalJson,
  };
}
