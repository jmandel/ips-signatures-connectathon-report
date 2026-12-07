/**
 * Minimal FHIR R4/R6 types relevant to signing an IPS Document Bundle
 * using FHIR R6 embedded Provenance + detached JWS signatures.
 */

export type CanonicalizationUri =
  | "http://hl7.org/fhir/canonicalization/json"
  | "http://hl7.org/fhir/canonicalization/json#document"
  | "http://hl7.org/fhir/canonicalization/json#data"
  | "http://hl7.org/fhir/canonicalization/json#static"
  | "http://hl7.org/fhir/canonicalization/json#narrative";

export const CANONICALIZATION_URIS = {
  JSON: "http://hl7.org/fhir/canonicalization/json",
  JSON_DOCUMENT: "http://hl7.org/fhir/canonicalization/json#document",
  JSON_DATA: "http://hl7.org/fhir/canonicalization/json#data",
  JSON_STATIC: "http://hl7.org/fhir/canonicalization/json#static",
  JSON_NARRATIVE: "http://hl7.org/fhir/canonicalization/json#narrative",
} as const satisfies Record<string, CanonicalizationUri>;

export const ASTM_SIGNATURE_SYSTEM = "urn:iso-astm:E1762-95:2013";

export const PROVENANCE_PARTICIPANT_TYPE_SYSTEM =
  "http://terminology.hl7.org/CodeSystem/provenance-participant-type";

/**
 * ASTM E1762-95(2013) Signature Purpose Codes
 * from https://build.fhir.org/codesystem-astm-signature-type.html
 */
export const ASTM_SIGNATURE_TYPES = {
  AUTHOR: { code: "1.2.840.10065.1.12.1.1", display: "Author's Signature" },
  COAUTHOR: { code: "1.2.840.10065.1.12.1.2", display: "Coauthor's Signature" },
  VERIFICATION: { code: "1.2.840.10065.1.12.1.5", display: "Verification Signature" },
  VALIDATION: { code: "1.2.840.10065.1.12.1.6", display: "Validation Signature" },
  CONSENT: { code: "1.2.840.10065.1.12.1.7", display: "Consent Signature" },
  REVIEW: { code: "1.2.840.10065.1.12.1.13", display: "Review Signature" },
  SOURCE: { code: "1.2.840.10065.1.12.1.14", display: "Source Signature" },
  TIMESTAMP: { code: "1.2.840.10065.1.12.1.18", display: "Timestamp Signature" },
} as const;

export interface FhirCoding {
  system?: string;
  code?: string;
  display?: string;
}

export interface FhirCodeableConcept {
  coding?: FhirCoding[];
  text?: string;
}

export interface FhirIdentifier {
  system?: string;
  value?: string;
  assigner?: { display?: string };
}

export interface FhirReference {
  reference?: string;
  type?: string;
  identifier?: FhirIdentifier;
  display?: string;
}

export interface FhirMeta {
  versionId?: string;
  lastUpdated?: string;
  source?: string;
  profile?: string[];
  security?: FhirCoding[];
  tag?: FhirCoding[];
}

export interface FhirNarrative {
  status: string;
  div: string;
}

export interface FhirSignature {
  type?: FhirCoding[];
  when?: string;
  who?: FhirReference;
  onBehalfOf?: FhirReference;
  targetFormat?: string;
  sigFormat?: string;
  data?: string;
}

export interface FhirResource {
  resourceType: string;
  id?: string;
  meta?: FhirMeta;
  text?: FhirNarrative;
  [key: string]: unknown;
}

export interface FhirProvenanceAgent {
  type?: FhirCodeableConcept;
  role?: FhirCodeableConcept[];
  who: FhirReference;
  onBehalfOf?: FhirReference;
}

export interface FhirProvenance extends FhirResource {
  resourceType: "Provenance";
  target: FhirReference[];
  occurredDateTime?: string;
  recorded?: string;
  why?: string;
  agent: FhirProvenanceAgent[];
  signature?: FhirSignature[];
}

export interface FhirBundleEntry {
  fullUrl?: string;
  resource?: FhirResource;
  [key: string]: unknown;
}

export interface FhirBundle extends FhirResource {
  resourceType: "Bundle";
  identifier?: FhirIdentifier;
  type: string;
  timestamp?: string;
  entry?: FhirBundleEntry[];
  /** Removed in FHIR R6; retained here only to inspect legacy/R4 bundles. */
  signature?: FhirSignature;
}

export type JwsAlgorithm =
  | "ES256"
  | "ES384"
  | "ES512"
  | "RS256"
  | "RS384"
  | "RS512"
  | "PS256"
  | "PS384"
  | "PS512"
  | "Ed25519"
  | "EdDSA"
  | "ML-DSA-44"
  | "ML-DSA-65"
  | "ML-DSA-87";

/**
 * RFC 9964 Algorithm Key Pair (AKP) public JWK representation for post-quantum
 * algorithms such as ML-DSA-44, ML-DSA-65, and ML-DSA-87.
 */
export interface AkpJsonWebKey {
  kty: "AKP";
  alg: "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" | string;
  pub: string;
  kid?: string;
  use?: string;
  key_ops?: string[];
  [key: string]: unknown;
}

export interface JadesSrCm {
  commId: {
    id: string;
    desc?: string;
  };
}

export interface FhirJwsProtectedHeader {
  alg: JwsAlgorithm;
  typ?: string;
  sigT?: string;
  srCms?: JadesSrCm[];
  canon?: string;
  x5c?: string[];
  kid?: string;
  crit?: string[];
  b64?: boolean;
  [key: string]: unknown;
}

/**
 * Compatibility profile for the generated Provenance/Signature resource:
 * - "r4-compat": Populates Provenance.recorded (mandatory 1..1 in R4), populates
 *   Signature.type / Signature.when / Signature.who (mandatory in R4) identically
 *   to Provenance (allowed by R6 §6.1.2.2.8 "If they are present, they SHALL agree"),
 *   and adds a `provenance-participant-type` coding alongside the ASTM coding in
 *   `Provenance.agent.type` (matching FHIRsmith for R4 extensible binding satisfaction).
 * - "r6-strict": Follows R6 §6.1.2.2.8 SHOULD-not-duplicate guidance by omitting
 *   Signature.type / Signature.when / Signature.who and Provenance.recorded.
 */
export type CompatibilityProfile = "r4-compat" | "r6-strict";

export interface SignerIdentity {
  /** Private key PEM (EC P-256/P-384/P-521, RSA, Ed25519, or RFC 9964 ML-DSA-44/65/87). */
  privateKeyPem: string;
  /** Optional certificate chain PEMs (leaf certificate first, optional intermediates/CA after). */
  certificateChainPem?: string[];
  /** JWS algorithm matching the private key. */
  alg: JwsAlgorithm;
  /**
   * FHIR Reference for Provenance.agent.who (and Signature.who in r4-compat mode).
   * Per R6 §6.1.2.2.6, when using X.509 (`x5c`), either reference or identifier.value
   * SHALL match an identifier found in the certificate (Subject DN or SAN).
   * When using `kid`-only (e.g. FHIRsmith), identifier.value may hold the key permalink URL.
   */
  who: FhirReference;
  /** Optional organization/entity on whose behalf the signer is acting. */
  onBehalfOf?: FhirReference;
  /** Optional key ID (`kid`), required if `certificateChainPem` is omitted. */
  kid?: string;
}

export interface SignIpsOptions {
  signer: SignerIdentity;
  /** ASTM E1762-95(2013) signature purpose code + display. Defaults to Author's Signature. */
  signatureType?: { code: string; display?: string };
  /**
   * Optional R4 `provenance-participant-type` role coding added to `Provenance.agent[0].type`
   * in `r4-compat` mode (e.g., `{ code: "author", display: "Author" }` or `custodian` / `verifier`).
   * If omitted in `r4-compat` mode, inferred from `signatureType` (pass `null` to omit).
   */
  participantRole?: { code: string; display?: string } | null;
  /** Canonicalization method. Defaults to json#document for IPS Document Bundles. */
  canonicalization?: CanonicalizationUri;
  /**
   * Additional targets beyond `#/`.
   * - Include `"#"` to self-sign the Provenance resource metadata (minus digital signatures).
   * - Include another signing Provenance's `fullUrl` to counter-sign it (including its signature).
   */
  additionalTargets?: string[];
  /** Override signing instant (ISO-8601 UTC string). Defaults to current UTC second. */
  when?: string;
  /** Optional human-readable Provenance.why (R6) — omitted in r4-compat if undesired. */
  why?: string;
  /** Compatibility mode: "r4-compat" (default for R4 IPS IG v2.0.1) or "r6-strict". */
  profile?: CompatibilityProfile;
  /** Optional custom UUID/id for the new Provenance resource. */
  provenanceId?: string;
  /** Include `canon` in JWS protected header (recommended by R6). Defaults to true. */
  includeCanonHeader?: boolean;
  /**
   * Whether to strip legacy R4 `Bundle.signature` from the canonical payload when signing
   * under `#document`. FHIRsmith strips it (`delete doc.signature`); strict R6 has no
   * `Bundle.signature`. Defaults to `false` (preserving legacy graphical signatures under R6).
   */
  stripLegacyBundleSignature?: boolean;
}

export type AnyJsonWebKey = JsonWebKey | AkpJsonWebKey;

export type ResolvedPublicKey =
  | string // PEM public key or X.509 certificate
  | AnyJsonWebKey
  | { publicKeyPem?: string; jwk?: AnyJsonWebKey; certPem?: string; kid?: string };

export type SyncKeyResolver = (
  kid: string,
  who?: FhirReference,
) => ResolvedPublicKey | undefined;

export type AsyncKeyResolver = (
  kid: string,
  who?: FhirReference,
) => Promise<ResolvedPublicKey | undefined> | ResolvedPublicKey | undefined;

export interface VerifyOptions {
  /** Optional trusted root CA certificate PEM(s) for verifying x5c chain & trust anchor. */
  trustedCaPems?: string[];
  /** Optional synchronous resolver for `kid`-only JWS (PEM, X.509 cert PEM, or JWK). */
  keyResolver?: SyncKeyResolver;
  /** Reference time for certificate validity checks. Defaults to signature timestamp or now. */
  checkCertValidityAt?: Date;
  /** Enforce IPS Bundle structural checks (type=document, Composition first, etc.). Defaults to true. */
  checkIpsStructure?: boolean;
  /**
   * Allowed clock/rounding difference (in ms) between JWS `sigT`, `Signature.when`, and
   * `Provenance.occurredDateTime`. Defaults to 2000ms (matching HL7 core validator & FHIRsmith).
   */
  timeToleranceMs?: number;
  /**
   * When an R4 Bundle has a legacy `Bundle.signature` (e.g. an image/png signature), allow
   * fallback verification with `Bundle.signature` stripped (matching FHIRsmith's `#document`
   * behavior), emitting a warning noting the R4/R6 canonicalization ambiguity. Defaults to true.
   */
  allowLegacyBundleSignatureStripping?: boolean;
}

export interface AsyncVerifyOptions extends Omit<VerifyOptions, "keyResolver"> {
  /** Optional async resolver for `kid`-only JWS (e.g. keystore lookup or allowlisted permalink fetch). */
  keyResolver?: AsyncKeyResolver;
}

export interface SignatureVerificationDetail {
  provenanceIndex: number;
  provenanceFullUrl?: string;
  provenanceId?: string;
  signatureIndex: number;
  valid: boolean;
  targets: string[];
  canonicalization?: string;
  algorithm?: string;
  signedAt?: string;
  signerSubject?: string;
  signerSans: string[];
  chainTrusted?: boolean;
  checks: {
    name: string;
    passed: boolean;
    severity: "error" | "warning" | "info";
    detail: string;
  }[];
  canonicalPayloadPreview?: string;
}

export interface BundleVerificationResult {
  valid: boolean;
  ipsChecks: {
    name: string;
    passed: boolean;
    severity: "error" | "warning" | "info";
    detail: string;
  }[];
  signatureCount: number;
  signatures: SignatureVerificationDetail[];
}
