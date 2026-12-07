import { canonicalizeJcs } from "./jcs.ts";
import {
  CANONICALIZATION_URIS,
  type CanonicalizationUri,
  type FhirBundle,
  type FhirBundleEntry,
  type FhirProvenance,
  type FhirResource,
  type FhirSignature,
} from "./types.ts";

const SUPPORTED_CANON_URIS = new Set<string>(Object.values(CANONICALIZATION_URIS));

/**
 * Format FHIR `Signature.targetFormat` per RFC 9110 (quoted parameter value because
 * the canonicalization URI contains `:` and `/`), matching FHIRsmith and HL7 core's
 * validator. `parseTargetFormat()` accepts both quoted and unquoted forms.
 */
export function formatTargetFormat(canon: CanonicalizationUri): string {
  return `application/fhir+json; canonicalization="${canon}"`;
}

/**
 * Parse a `Signature.targetFormat` string (accepting both unquoted per R6 example
 * and RFC 2045 quoted parameter values) to extract the canonicalization URI.
 */
export function parseTargetFormat(targetFormat?: string): {
  mediaType?: string;
  canonicalization?: string;
} {
  if (!targetFormat) return {};
  const parts = targetFormat.split(";").map((p) => p.trim());
  const mediaType = parts[0]?.toLowerCase();
  let canonicalization: string | undefined;
  for (const param of parts.slice(1)) {
    const eq = param.indexOf("=");
    if (eq === -1) continue;
    const key = param.slice(0, eq).trim().toLowerCase();
    let val = param.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"')) {
      val = val.slice(1, -1);
    }
    if (key === "canonicalization") {
      canonicalization = val;
    }
  }
  return { mediaType, canonicalization };
}

export function isSupportedCanonicalization(uri: string): uri is CanonicalizationUri {
  return SUPPORTED_CANON_URIS.has(uri);
}

/**
 * Check whether an object represents a FHIR Narrative datatype (`{ status, div }`),
 * avoiding false positives on string `text` properties like `CodeableConcept.text`
 * or `Annotation.text`.
 */
function isNarrativeObject(val: unknown): boolean {
  if (!val || typeof val !== "object" || Array.isArray(val)) return false;
  const rec = val as Record<string, unknown>;
  return typeof rec.div === "string" && typeof rec.status === "string";
}

function isResourceObject(val: unknown): val is FhirResource {
  return (
    !!val &&
    typeof val === "object" &&
    !Array.isArray(val) &&
    typeof (val as Record<string, unknown>).resourceType === "string"
  );
}

/**
 * Determine whether a Signature element is a digital signature (as opposed to an
 * electronic/graphical image signature) for R6 §6.1.2.2.9 `#` self-signing rules.
 */
export function isDigitalSignature(sig: FhirSignature): boolean {
  const fmt = sig.sigFormat?.split(";")[0]?.trim().toLowerCase();
  if (!fmt) {
    // Fallback heuristic: if data decodes to a compact JWS or XML Signature
    if (sig.data) {
      try {
        const decoded = Buffer.from(sig.data, "base64").toString("utf8");
        if (decoded.split(".").length === 3 || decoded.includes("<Signature")) {
          return true;
        }
      } catch {
        // ignore
      }
    }
    return false;
  }
  return (
    fmt === "application/jose" ||
    fmt === "application/jose+json" ||
    fmt === "application/pkcs7-signature" ||
    fmt === "application/xmldsig+xml" ||
    fmt === "application/xml"
  );
}

/**
 * Per FHIR R6 §6.1.2.2.9:
 * An embedded signing Provenance is a Bundle entry whose resource is a `Provenance`
 * with at least one `target.reference === "#/"`.
 */
export function isEmbeddedSigningProvenanceEntry(entry: FhirBundleEntry): boolean {
  const res = entry.resource;
  if (!res || res.resourceType !== "Provenance") return false;
  const prov = res as FhirProvenance;
  return Array.isArray(prov.target) && prov.target.some((t) => t.reference === "#/");
}

/**
 * Return a deep-cloned Bundle with all embedded signing Provenance entries removed
 * (per FHIR R6 §6.1.2.2.9). Optionally strips a legacy R4 `Bundle.signature` element
 * (FHIRsmith strips it in `#document`; strict R6 has no `Bundle.signature`).
 */
export function stripEmbeddedSigningProvenances(
  bundle: FhirBundle,
  stripLegacyBundleSignature = false,
): FhirBundle {
  const clone = structuredClone(bundle);
  if (Array.isArray(clone.entry)) {
    const remaining = clone.entry.filter((e) => !isEmbeddedSigningProvenanceEntry(e));
    if (remaining.length > 0) {
      clone.entry = remaining;
    } else {
      delete clone.entry;
    }
  }
  if (stripLegacyBundleSignature) {
    delete clone.signature;
  }
  return clone;
}

/**
 * Prepare a Provenance resource for `#` self-signing per FHIR R6 §6.1.2.2.9:
 * strips any `Provenance.signature` entries that contain a digital signature,
 * preserving non-digital signature representations (e.g., PNG ink image) if present.
 */
export function stripDigitalSignaturesFromProvenance(prov: FhirProvenance): FhirProvenance {
  const clone = structuredClone(prov);
  if (Array.isArray(clone.signature)) {
    const nonDigital = clone.signature.filter((s) => !isDigitalSignature(s));
    if (nonDigital.length > 0) {
      clone.signature = nonDigital;
    } else {
      delete clone.signature;
    }
  }
  return clone;
}

/**
 * Recursively strip Narrative elements (`DomainResource.text`, `Composition.section.text`)
 * and optionally all `Resource.meta` elements (`stripMeta = true` for `#static`).
 */
function transformDataOrStatic(value: unknown, stripMeta: boolean): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => transformDataOrStatic(item, stripMeta));
  }
  if (!value || typeof value !== "object") {
    return value;
  }

  const rec = value as Record<string, unknown>;
  const isRes = isResourceObject(rec);
  const out: Record<string, unknown> = {};

  for (const [k, v] of Object.entries(rec)) {
    // Strip all Narrative elements (Resource.text, Composition.section.text, etc.)
    // Guard with isNarrativeObject so CodeableConcept.text (string) is NEVER removed!
    if (k === "text" && isNarrativeObject(v)) {
      continue;
    }
    // Strip Resource.meta on any FHIR resource object when `#static`
    if (stripMeta && isRes && k === "meta") {
      continue;
    }
    out[k] = transformDataOrStatic(v, stripMeta);
  }
  return out;
}

/**
 * Retain only `Resource.id` and elements of type `Narrative` (and the container path
 * needed to reach them) per FHIR R6 §6.1.2.2.4 `#narrative`.
 *
 * NOTE: See IMPLEMENTATION_NOTES.md for the ambiguities in `#narrative` (whether
 * `resourceType` is retained, and how the table note contradicts the prose below it).
 * Here we retain `resourceType` on kept resource objects only if needed? Strictly
 * following R6 §6.1.2.2.4: "omits all elements other than Resource.id and elements
 * with type Narrative... the elements on the path to reach the element must be included."
 */
function transformNarrativeOnly(value: unknown): unknown {
  if (Array.isArray(value)) {
    const kept = value
      .map((item) => transformNarrativeOnly(item))
      .filter((item) => item !== undefined);
    return kept.length > 0 ? kept : undefined;
  }
  if (!value || typeof value !== "object") {
    return undefined;
  }

  const rec = value as Record<string, unknown>;
  const isRes = isResourceObject(rec);
  const out: Record<string, unknown> = {};

  for (const [k, v] of Object.entries(rec)) {
    if (isRes && k === "id" && typeof v === "string") {
      out.id = v;
      continue;
    }
    if (k === "text" && isNarrativeObject(v)) {
      out.text = structuredClone(v);
      continue;
    }
    // Recurse into objects/arrays that may contain nested resources or sections with Narrative
    if (v && typeof v === "object") {
      const sub = transformNarrativeOnly(v);
      if (sub !== undefined) {
        out[k] = sub;
      }
    }
  }

  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Apply FHIR R6 canonicalization variant transforms (before RFC 8785 serialization).
 *
 * Note on `#document`:
 * Per R6 §6.1.2.2.4, "The Document Bundle.id and Bundle.metadata [sic: Bundle.meta]
 * on the root Bundle are omitted prior to signing." Only the root Bundle's `id` and
 * `meta` are stripped; nested entry resources keep their `id` and `meta`.
 */
export function applyCanonicalizationTransform(
  resource: FhirResource,
  canon: CanonicalizationUri,
): unknown {
  switch (canon) {
    case CANONICALIZATION_URIS.JSON:
      return resource;

    case CANONICALIZATION_URIS.JSON_DOCUMENT: {
      const clone = structuredClone(resource);
      if (clone.resourceType === "Bundle") {
        delete clone.id;
        delete clone.meta;
      }
      return clone;
    }

    case CANONICALIZATION_URIS.JSON_DATA:
      return transformDataOrStatic(resource, false);

    case CANONICALIZATION_URIS.JSON_STATIC:
      return transformDataOrStatic(resource, true);

    case CANONICALIZATION_URIS.JSON_NARRATIVE:
      return transformNarrativeOnly(resource) ?? {};
  }
}

/**
 * Resolve `Provenance.target[]` inside a Bundle per FHIR R6 §6.1.2.2.1 & §6.1.2.2.9
 * and produce the canonical JSON payload string (RFC 8785 JCS).
 *
 * Rules:
 * - `"#/"`: the enclosing Bundle with all embedded signing Provenance entries removed.
 * - `"#"`: this Provenance resource itself with all digital signatures removed.
 * - Any other `fullUrl`: the matching entry's `.resource` in the Bundle (including its
 *   `Provenance.signature` if counter-signing another signing Provenance).
 * - Single target -> canonical JSON object.
 * - Multiple targets -> canonical JSON array preserving `Provenance.target` order.
 */
export function buildCanonicalSigningPayload(
  bundle: FhirBundle,
  signingProvenance: FhirProvenance,
  canon: CanonicalizationUri,
  opts: { stripLegacyBundleSignature?: boolean } = {},
): { canonicalJson: string; resolvedTargets: string[] } {
  const targets = signingProvenance.target ?? [];
  if (targets.length === 0) {
    throw new Error("Signing Provenance must have at least one target");
  }

  const strippedBundle = stripEmbeddedSigningProvenances(
    bundle,
    Boolean(opts.stripLegacyBundleSignature),
  );
  const transformedTargets: unknown[] = [];
  const resolvedTargets: string[] = [];

  for (const target of targets) {
    const ref = target.reference;
    if (!ref) {
      throw new Error("Signing Provenance.target entry is missing .reference");
    }
    resolvedTargets.push(ref);

    if (ref === "#/") {
      transformedTargets.push(applyCanonicalizationTransform(strippedBundle, canon));
    } else if (ref === "#") {
      const selfNoDigitalSigs = stripDigitalSignaturesFromProvenance(signingProvenance);
      transformedTargets.push(applyCanonicalizationTransform(selfNoDigitalSigs, canon));
    } else {
      // Look up by entry.fullUrl (or ResourceType/id fallback)
      const entry = (bundle.entry ?? []).find(
        (e) =>
          e.fullUrl === ref ||
          (e.resource?.resourceType &&
            e.resource?.id &&
            `${e.resource.resourceType}/${e.resource.id}` === ref),
      );
      if (!entry?.resource) {
        throw new Error(
          `Cannot resolve Provenance.target reference "${ref}" within the Bundle`,
        );
      }
      transformedTargets.push(applyCanonicalizationTransform(entry.resource, canon));
    }
  }

  const payloadObj =
    transformedTargets.length === 1 ? transformedTargets[0] : transformedTargets;

  return {
    canonicalJson: canonicalizeJcs(payloadObj),
    resolvedTargets,
  };
}
