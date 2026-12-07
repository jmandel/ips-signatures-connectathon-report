import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import {
  applyCanonicalizationTransform,
  parseTargetFormat,
} from "../src/canonicalize.ts";
import { canonicalizeJcs } from "../src/jcs.ts";
import { signIpsBundle } from "../src/sign.ts";
import {
  ASTM_SIGNATURE_TYPES,
  CANONICALIZATION_URIS,
  type FhirBundle,
  type FhirProvenance,
} from "../src/types.ts";
import { verifyIpsBundle, verifyLegacyBundleSignature } from "../src/verify.ts";
import { generateX509Certificate } from "../src/x509.ts";

const rootDir = path.resolve(import.meta.dir, "..");
const ipsBundle01: FhirBundle = JSON.parse(
  fs.readFileSync(path.join(rootDir, "fixtures", "ips-bundle-01.json"), "utf8"),
);
const r6WorkedExample: FhirBundle = JSON.parse(
  fs.readFileSync(path.join(rootDir, "fixtures", "r6-worked-example.json"), "utf8"),
);

function createTestPki() {
  const ca = generateX509Certificate({
    subject: { C: "NL", O: "Test Healthcare CA", CN: "Test Root CA" },
    keyType: "ec-p256",
    isCa: true,
  });
  const practitionerFullUrl = "urn:uuid:1c616b24-3895-48c4-9a02-9a64110351ef";
  const practitioner = generateX509Certificate({
    subject: { C: "NL", O: "Anorg Aniza Tion BV", CN: "Beetje van Hulp" },
    issuer: { dn: ca.dn, privateKeyPem: ca.privateKeyPem },
    keyType: "ec-p256",
    sans: [{ type: "uri", value: practitionerFullUrl }],
  });
  const custodianFullUrl = "urn:uuid:890751f4-2924-4636-bab7-efffc7f3cf15";
  const custodian = generateX509Certificate({
    subject: { C: "NL", O: "Anorg Aniza Tion BV", CN: "custodian.example" },
    issuer: { dn: ca.dn, privateKeyPem: ca.privateKeyPem },
    keyType: "rsa-2048",
    sans: [{ type: "uri", value: custodianFullUrl }],
  });
  return { ca, practitioner, practitionerFullUrl, custodian, custodianFullUrl };
}

describe("RFC 8785 JCS canonicalization", () => {
  test("sorts object keys by UTF-16 code units and normalizes numbers", () => {
    const input = {
      numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 0.000000000000000000000000001, -0],
      string: "\u20ac$\x0f\nA'B\"\\",
      literals: [null, true, false],
      b: 2,
      a: 1,
    };
    const out = canonicalizeJcs(input);
    expect(out).toBe(
      '{"a":1,"b":2,"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27,0],"string":"€$\\u000f\\nA\'B\\"\\\\"}',
    );
  });

  test("preserves CodeableConcept.text under json#data while removing Narrative", () => {
    const obs = {
      resourceType: "Observation",
      id: "obs-1",
      meta: { lastUpdated: "2026-01-01T00:00:00Z" },
      text: { status: "generated", div: '<div xmlns="http://www.w3.org/1999/xhtml">Hi</div>' },
      code: { text: "Hemoglobin" },
    };
    const dataForm = applyCanonicalizationTransform(obs, CANONICALIZATION_URIS.JSON_DATA) as Record<
      string,
      unknown
    >;
    expect(dataForm.text).toBeUndefined();
    expect(dataForm.meta).toBeDefined();
    expect((dataForm.code as Record<string, unknown>).text).toBe("Hemoglobin");

    const staticForm = applyCanonicalizationTransform(
      obs,
      CANONICALIZATION_URIS.JSON_STATIC,
    ) as Record<string, unknown>;
    expect(staticForm.text).toBeUndefined();
    expect(staticForm.meta).toBeUndefined();
    expect((staticForm.code as Record<string, unknown>).text).toBe("Hemoglobin");
  });

  test("parses both unquoted (R6 example) and quoted (RFC 2045) targetFormat", () => {
    expect(
      parseTargetFormat(
        "application/fhir+json;canonicalization=http://hl7.org/fhir/canonicalization/json#document",
      ).canonicalization,
    ).toBe("http://hl7.org/fhir/canonicalization/json#document");
    expect(
      parseTargetFormat(
        'application/fhir+json; canonicalization="http://hl7.org/fhir/canonicalization/json#document"',
      ).canonicalization,
    ).toBe("http://hl7.org/fhir/canonicalization/json#document");
  });
});

describe("FHIR R6 signatures.html official worked example cross-check", () => {
  test("verifies the HL7 R6 spec worked JWS signature and Subject DN match", () => {
    const res = verifyLegacyBundleSignature(r6WorkedExample);
    expect(res.valid).toBe(true);
    expect(res.whoMatched).toBe(true);
    expect(res.signerSubject).toBe(
      "OU=IG Publisher,L=Ann Arbor,CN=hl7.org,O=HL7,ST=Missouri,C=us",
    );
  });
});

describe("IPS Document Bundle signing with FHIR R6 embedded Provenance", () => {
  test("signs and verifies IPS Bundle with ES256 (r4-compat, json#document)", () => {
    const { ca, practitioner, practitionerFullUrl, custodianFullUrl } = createTestPki();
    const { signedBundle, provenanceFullUrl } = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: practitioner.privateKeyPem,
        certificateChainPem: [practitioner.certificatePem, ca.certificatePem],
        alg: "ES256",
        who: {
          reference: practitionerFullUrl,
          identifier: { system: "urn:ietf:rfc:4514", value: practitioner.rfc4514Subject },
        },
        onBehalfOf: { reference: custodianFullUrl },
      },
      profile: "r4-compat",
      canonicalization: CANONICALIZATION_URIS.JSON_DOCUMENT,
    });

    // Verify R4 compatibility elements are present on Provenance and Signature
    const provEntry = signedBundle.entry!.find((e) => e.fullUrl === provenanceFullUrl)!;
    const prov = provEntry.resource as FhirProvenance;
    expect(prov.recorded).toBeDefined();
    expect(prov.target).toEqual([{ reference: "#/" }]);
    expect(prov.signature?.[0]?.type?.[0]?.code).toBe(ASTM_SIGNATURE_TYPES.AUTHOR.code);
    expect(prov.signature?.[0]?.when).toBe(prov.occurredDateTime);
    expect(prov.signature?.[0]?.who?.reference).toBe(practitionerFullUrl);

    const verified = verifyIpsBundle(signedBundle, { trustedCaPems: [ca.certificatePem] });
    expect(verified.valid).toBe(true);
    expect(verified.signatureCount).toBe(1);
    expect(verified.signatures[0]!.chainTrusted).toBe(true);
  });

  test("signs and verifies IPS Bundle in r6-strict mode (no redundant Signature.type/when/who)", () => {
    const { ca, practitioner, practitionerFullUrl } = createTestPki();
    const { signedBundle, provenanceFullUrl } = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: practitioner.privateKeyPem,
        certificateChainPem: [practitioner.certificatePem],
        alg: "ES256",
        who: { reference: practitionerFullUrl }, // Matches X.509 SAN URI!
      },
      profile: "r6-strict",
      why: "Clinician attestation of International Patient Summary",
    });

    const prov = signedBundle.entry!.find((e) => e.fullUrl === provenanceFullUrl)!
      .resource as FhirProvenance;
    expect(prov.recorded).toBeUndefined();
    expect(prov.signature?.[0]?.type).toBeUndefined();
    expect(prov.signature?.[0]?.when).toBeUndefined();
    expect(prov.signature?.[0]?.who).toBeUndefined();

    const verified = verifyIpsBundle(signedBundle, { trustedCaPems: [ca.certificatePem] });
    expect(verified.valid).toBe(true);
    expect(verified.signatures[0]!.chainTrusted).toBe(true);
  });

  test("json#document survives server Bundle.id / Bundle.meta mutation, but exposes Bundle.meta.security trade-off", () => {
    const { ca, practitioner, practitionerFullUrl } = createTestPki();

    // Add an IPS High Water Mark confidentiality tag to Bundle.meta.security
    const hwmIps = structuredClone(ipsBundle01);
    hwmIps.meta = {
      ...hwmIps.meta,
      security: [
        {
          system: "http://terminology.hl7.org/CodeSystem/v3-Confidentiality",
          code: "R",
          display: "restricted",
        },
      ],
    };

    // 1. Signed with json#document: survives Bundle.id/meta changes, does NOT protect meta.security
    const docSigned = signIpsBundle(hwmIps, {
      signer: {
        privateKeyPem: practitioner.privateKeyPem,
        certificateChainPem: [practitioner.certificatePem],
        alg: "ES256",
        who: { reference: practitionerFullUrl },
      },
      canonicalization: CANONICALIZATION_URIS.JSON_DOCUMENT,
    });
    const migratedDoc = structuredClone(docSigned.signedBundle);
    migratedDoc.id = "reassigned-by-fhir-server";
    migratedDoc.meta!.lastUpdated = "2026-12-07T12:00:00Z";
    migratedDoc.meta!.security = [
      { system: "http://terminology.hl7.org/CodeSystem/v3-Confidentiality", code: "N" },
    ];
    expect(verifyIpsBundle(migratedDoc, { trustedCaPems: [ca.certificatePem] }).valid).toBe(true);

    // 2. Signed with full json: DOES protect Bundle.meta.security High Water Mark!
    const fullSigned = signIpsBundle(hwmIps, {
      signer: {
        privateKeyPem: practitioner.privateKeyPem,
        certificateChainPem: [practitioner.certificatePem],
        alg: "ES256",
        who: { reference: practitionerFullUrl },
      },
      canonicalization: CANONICALIZATION_URIS.JSON,
    });
    const downgradedHwm = structuredClone(fullSigned.signedBundle);
    downgradedHwm.meta!.security = [
      { system: "http://terminology.hl7.org/CodeSystem/v3-Confidentiality", code: "N" },
    ];
    expect(verifyIpsBundle(downgradedHwm, { trustedCaPems: [ca.certificatePem] }).valid).toBe(false);
  });

  test("self-signing (targets ['#/', '#']) detects tampering with Provenance metadata", () => {
    const { ca, practitioner, practitionerFullUrl } = createTestPki();
    const { signedBundle, provenanceFullUrl } = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: practitioner.privateKeyPem,
        certificateChainPem: [practitioner.certificatePem],
        alg: "ES256",
        who: { reference: practitionerFullUrl },
      },
      additionalTargets: ["#"],
      profile: "r6-strict",
      why: "Original clinical summary attestation",
    });

    expect(verifyIpsBundle(signedBundle, { trustedCaPems: [ca.certificatePem] }).valid).toBe(true);

    // Tamper with Provenance.why
    const tampered = structuredClone(signedBundle);
    const prov = tampered.entry!.find((e) => e.fullUrl === provenanceFullUrl)!
      .resource as FhirProvenance;
    prov.why = "Tampered attestation reason";

    const res = verifyIpsBundle(tampered, { trustedCaPems: [ca.certificatePem] });
    expect(res.valid).toBe(false);
    expect(res.signatures[0]!.checks.find((c) => c.name === "jws-cryptographic-verify")?.passed).toBe(
      false,
    );
  });

  test("counter-signing (targets ['#/', prov1FullUrl]) detects tampering with clinical data OR first signature", () => {
    const { ca, practitioner, practitionerFullUrl, custodian, custodianFullUrl } = createTestPki();

    const first = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: practitioner.privateKeyPem,
        certificateChainPem: [practitioner.certificatePem, ca.certificatePem],
        alg: "ES256",
        who: { reference: practitionerFullUrl },
      },
      signatureType: ASTM_SIGNATURE_TYPES.AUTHOR,
    });

    const second = signIpsBundle(first.signedBundle, {
      signer: {
        privateKeyPem: custodian.privateKeyPem,
        certificateChainPem: [custodian.certificatePem, ca.certificatePem],
        alg: "RS256",
        who: { reference: custodianFullUrl },
      },
      signatureType: ASTM_SIGNATURE_TYPES.VALIDATION,
      additionalTargets: [first.provenanceFullUrl],
    });

    const ok = verifyIpsBundle(second.signedBundle, { trustedCaPems: [ca.certificatePem] });
    expect(ok.valid).toBe(true);
    expect(ok.signatureCount).toBe(2);

    // Tamper with first Provenance's recorded timestamp (which wasn't covered by first sig since `#` wasn't set,
    // BUT IS covered by the second counter-signature!)
    const tamperedProv1 = structuredClone(second.signedBundle);
    const prov1 = tamperedProv1.entry!.find((e) => e.fullUrl === first.provenanceFullUrl)!
      .resource as FhirProvenance;
    prov1.recorded = "2099-01-01T00:00:00Z";

    const res = verifyIpsBundle(tamperedProv1, { trustedCaPems: [ca.certificatePem] });
    expect(res.valid).toBe(false);
    expect(res.signatures[0]!.valid).toBe(true); // Author sig didn't target `#`
    expect(res.signatures[1]!.valid).toBe(false); // Counter-sig DID target prov1FullUrl!
  });

  test("detects clinical narrative tampering, untrusted CA, and metadata mismatch", () => {
    const { ca, practitioner, practitionerFullUrl } = createTestPki();
    const untrustedCa = generateX509Certificate({
      subject: { C: "US", O: "Rogue CA", CN: "Untrusted Root" },
      isCa: true,
    });

    const { signedBundle, provenanceFullUrl } = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: practitioner.privateKeyPem,
        certificateChainPem: [practitioner.certificatePem],
        alg: "ES256",
        who: { reference: practitionerFullUrl },
      },
      canonicalization: CANONICALIZATION_URIS.JSON_DOCUMENT,
    });

    // 1. Narrative edit inside Composition.section.text breaks json#document signature
    const tamperedNarrative = structuredClone(signedBundle);
    const comp = tamperedNarrative.entry![0]!.resource as {
      section: { text: { div: string } }[];
    };
    expect(comp.section[0]!.text.div).toContain("Hot flushes");
    comp.section[0]!.text.div = comp.section[0]!.text.div.replace("Hot flushes", "Cold flushes");
    expect(
      verifyIpsBundle(tamperedNarrative, { trustedCaPems: [ca.certificatePem] }).valid,
    ).toBe(false);

    // 1b. Same narrative edit does NOT break a json#data signature (because Narratives are excluded)
    const dataSigned = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: practitioner.privateKeyPem,
        certificateChainPem: [practitioner.certificatePem],
        alg: "ES256",
        who: { reference: practitionerFullUrl },
      },
      canonicalization: CANONICALIZATION_URIS.JSON_DATA,
    });
    const dataNarrativeEdit = structuredClone(dataSigned.signedBundle);
    const dataComp = dataNarrativeEdit.entry![0]!.resource as {
      section: { text: { div: string } }[];
    };
    dataComp.section[0]!.text.div = dataComp.section[0]!.text.div.replace(
      "Hot flushes",
      "Translated narrative text",
    );
    expect(
      verifyIpsBundle(dataNarrativeEdit, { trustedCaPems: [ca.certificatePem] }).valid,
    ).toBe(true);

    // 2. Untrusted CA fails trust chain check
    const untrustedRes = verifyIpsBundle(signedBundle, {
      trustedCaPems: [untrustedCa.certificatePem],
    });
    expect(untrustedRes.valid).toBe(false);
    expect(untrustedRes.signatures[0]!.chainTrusted).toBe(false);

    // 3. Mismatched Provenance.occurredDateTime vs JWS sigT fails consistency check
    const mismatchedTime = structuredClone(signedBundle);
    const prov = mismatchedTime.entry!.find((e) => e.fullUrl === provenanceFullUrl)!
      .resource as FhirProvenance;
    prov.occurredDateTime = "2020-01-01T00:00:00Z";
    const mismatchRes = verifyIpsBundle(mismatchedTime, { trustedCaPems: [ca.certificatePem] });
    expect(mismatchRes.valid).toBe(false);
    expect(
      mismatchRes.signatures[0]!.checks.find((c) => c.name === "when-provenance-signature-agreement")
        ?.passed,
    ).toBe(false);
  });
});
