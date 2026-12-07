import fs from "node:fs";
import path from "node:path";
import { signIpsBundle } from "./sign.ts";
import {
  ASTM_SIGNATURE_TYPES,
  CANONICALIZATION_URIS,
  type FhirBundle,
} from "./types.ts";
import { verifyIpsBundle } from "./verify.ts";
import { generateX509Certificate } from "./x509.ts";

const rootDir = path.resolve(import.meta.dir, "..");
const fixturePath = path.join(rootDir, "fixtures", "ips-bundle-01.json");
const outPath = path.join(rootDir, "out", "signed-ips-bundle.json");

const ipsBundle: FhirBundle = JSON.parse(fs.readFileSync(fixturePath, "utf8"));

console.log("=== 1. Provisioning Dev PKI (P-384 Root CA -> P-384 Practitioner + RSA-2048 Custodian Org) ===");
const ca = generateX509Certificate({
  subject: { C: "NL", O: "IPS Demo Trust Anchor", CN: "IPS Demo Root CA" },
  keyType: "ec-p384",
  isCa: true,
});

// Matches Practitioner/1c616b24-3895-48c4-9a02-9a64110351ef in ips-bundle-01.json
const practitionerFullUrl = "urn:uuid:1c616b24-3895-48c4-9a02-9a64110351ef";
const practitionerCert = generateX509Certificate({
  subject: {
    C: "NL",
    O: "Anorg Aniza Tion BV",
    OU: "Clinical Authoring",
    CN: "Beetje van Hulp",
  },
  issuer: { dn: ca.dn, privateKeyPem: ca.privateKeyPem },
  keyType: "ec-p384",
  sans: [
    { type: "uri", value: practitionerFullUrl },
    { type: "uri", value: "urn:oid:2.16.528.1.1007.3.1:129854633" },
  ],
});

// Matches Organization/890751f4-2924-4636-bab7-efffc7f3cf15 (Custodian) in ips-bundle-01.json
const custodianFullUrl = "urn:uuid:890751f4-2924-4636-bab7-efffc7f3cf15";
const custodianCert = generateX509Certificate({
  subject: {
    C: "NL",
    O: "Anorg Aniza Tion BV",
    OU: "Document Custodian",
    CN: "custodian.anorganiza.example",
  },
  issuer: { dn: ca.dn, privateKeyPem: ca.privateKeyPem },
  keyType: "rsa-2048",
  sans: [
    { type: "uri", value: custodianFullUrl },
    { type: "dns", value: "custodian.anorganiza.example" },
  ],
});

console.log(`Root CA Subject:      ${ca.rfc4514Subject}`);
console.log(`Practitioner Subject: ${practitionerCert.rfc4514Subject}`);
console.log(`Custodian Subject:    ${custodianCert.rfc4514Subject}\n`);

console.log("=== 2. Author Signs IPS Bundle (ES384, json#document, targets: ['#/', '#']) ===");
const authorSign = signIpsBundle(ipsBundle, {
  signer: {
    privateKeyPem: practitionerCert.privateKeyPem,
    certificateChainPem: [practitionerCert.certificatePem, ca.certificatePem],
    alg: "ES384",
    who: {
      reference: practitionerFullUrl,
      identifier: {
        system: "urn:ietf:rfc:4514",
        value: practitionerCert.rfc4514Subject,
      },
      display: "Beetje van Hulp",
    },
    onBehalfOf: {
      reference: custodianFullUrl,
      display: "Anorg Aniza Tion BV",
    },
  },
  signatureType: ASTM_SIGNATURE_TYPES.AUTHOR,
  canonicalization: CANONICALIZATION_URIS.JSON_DOCUMENT,
  additionalTargets: ["#"], // Also self-signs the Provenance metadata (minus digital signature)
  profile: "r4-compat", // Populates Provenance.recorded + Signature.type/when/who for R4 IPS compat
});

console.log(`Author Provenance fullUrl: ${authorSign.provenanceFullUrl}`);
console.log(`Canonical payload length:  ${authorSign.canonicalPayload.length} bytes`);
console.log(`Detached JWS length:       ${authorSign.compactDetachedJws.length} chars\n`);

console.log("=== 3. Custodian Counter-Signs IPS Bundle + Author Provenance (RS256) ===");
const counterSign = signIpsBundle(authorSign.signedBundle, {
  signer: {
    privateKeyPem: custodianCert.privateKeyPem,
    certificateChainPem: [custodianCert.certificatePem, ca.certificatePem],
    alg: "RS256",
    who: {
      reference: custodianFullUrl,
      identifier: {
        system: "urn:ietf:rfc:4514",
        value: custodianCert.rfc4514Subject,
      },
      display: "Anorg Aniza Tion BV",
    },
  },
  signatureType: ASTM_SIGNATURE_TYPES.VALIDATION,
  canonicalization: CANONICALIZATION_URIS.JSON_DOCUMENT,
  // Counter-signing: targets both `#/` (the IPS document) and the Author's Provenance entry
  additionalTargets: [authorSign.provenanceFullUrl],
  profile: "r4-compat",
});

console.log(`Custodian Provenance fullUrl: ${counterSign.provenanceFullUrl}`);
console.log(`Total Bundle entries:         ${counterSign.signedBundle.entry?.length} (20 clinical + 2 signing Provenance)\n`);

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(counterSign.signedBundle, null, 2) + "\n");
console.log(`Wrote signed IPS Bundle to: ${outPath}\n`);

console.log("=== 4. Verify Signed IPS Bundle Against Trusted CA ===");
const verifyResult = verifyIpsBundle(counterSign.signedBundle, {
  trustedCaPems: [ca.certificatePem],
});
console.log(`Overall valid: ${verifyResult.valid} (${verifyResult.signatureCount} signatures verified)`);
for (const sig of verifyResult.signatures) {
  console.log(`  - Provenance ${sig.provenanceFullUrl} [${sig.algorithm}] targets=${JSON.stringify(sig.targets)} valid=${sig.valid}`);
  console.log(`    Signer: ${sig.signerSubject} | SANs: ${sig.signerSans.join(", ")}`);
  for (const c of sig.checks) {
    console.log(`    [${c.passed ? "PASS" : "FAIL"}] ${c.name}: ${c.detail}`);
  }
}

console.log("\n=== 5. Cross-Server Mobility Check (mutate Bundle.id & Bundle.meta) ===");
const migrated = structuredClone(counterSign.signedBundle);
migrated.id = "server-reassigned-bundle-id-999";
migrated.meta = {
  ...migrated.meta,
  versionId: "42",
  lastUpdated: "2026-12-07T15:00:00Z",
};
const migratedVerify = verifyIpsBundle(migrated, { trustedCaPems: [ca.certificatePem] });
console.log(`Valid after server re-ID / meta.lastUpdated update (json#document): ${migratedVerify.valid}`);

console.log("\n=== 6. Tamper Detection Check (alter a Condition code in the IPS) ===");
const tampered = structuredClone(counterSign.signedBundle);
const conditionEntry = tampered.entry?.find((e) => e.resource?.resourceType === "Condition");
if (conditionEntry?.resource) {
  (conditionEntry.resource as Record<string, unknown>).clinicalStatus = {
    coding: [{ system: "http://terminology.hl7.org/CodeSystem/condition-clinical", code: "resolved" }],
  };
}
const tamperedVerify = verifyIpsBundle(tampered, { trustedCaPems: [ca.certificatePem] });
console.log(`Valid after tampering with Condition.clinicalStatus: ${tamperedVerify.valid}`);
for (const sig of tamperedVerify.signatures) {
  const failed = sig.checks.filter((c) => !c.passed).map((c) => `${c.name}: ${c.detail}`);
  console.log(`  - Provenance ${sig.provenanceFullUrl} valid=${sig.valid} -> ${failed.join("; ")}`);
}
