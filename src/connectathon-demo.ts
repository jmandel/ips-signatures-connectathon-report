/**
 * Live Connectathon Interop Demo:
 * 1. Fetches a freshly signed IPS Bundle from Grahame Grieve's FHIRsmith server
 *    (https://www.healthintersections.com.au/ips/general/Bundle/15/$document?system-sign=true)
 * 2. Resolves FHIRsmith's public JWK from `who.identifier.value` via allowlisted HTTPS fetch
 * 3. Verifies FHIRsmith's signature in OUR Bun verifier
 * 4. Counter-signs FHIRsmith's Bundle with OUR signer (ES384 + P-384 X.509 x5c, targeting #/ + FHIRsmith Provenance)
 * 5. Verifies the cross-implementation dual-signed IPS Bundle in OUR verifier and writes it to out/
 */
import fs from "node:fs";
import path from "node:path";
import { signIpsBundle } from "./sign.ts";
import {
  ASTM_SIGNATURE_TYPES,
  CANONICALIZATION_URIS,
  type FhirBundle,
} from "./types.ts";
import { createPermalinkKeyResolver, verifyIpsBundleAsync } from "./verify.ts";
import { generateX509Certificate } from "./x509.ts";

const LIVE_URL =
  "https://www.healthintersections.com.au/ips/general/Bundle/15/$document?system-sign=true&format-type=json";

console.log(`=== 1. Fetching live signed IPS Bundle from HealthIntersections ===\nGET ${LIVE_URL}`);
const resp = await fetch(LIVE_URL);
if (!resp.ok) {
  throw new Error(`HTTP ${resp.status} fetching live signed IPS bundle`);
}
const fhirsmithSigned: FhirBundle = await resp.json();
const grahameProv = fhirsmithSigned.entry!.find((e) => e.resource?.resourceType === "Provenance")!;
console.log(`Received Bundle/${fhirsmithSigned.id} with ${fhirsmithSigned.entry!.length} entries.`);
console.log(`FHIRsmith Provenance fullUrl: ${grahameProv.fullUrl}\n`);

console.log("=== 2. Verifying FHIRsmith signature via allowlisted permalink key resolver ===");
const keyResolver = createPermalinkKeyResolver({
  allowedHosts: ["www.healthintersections.com.au"],
});
const v1 = await verifyIpsBundleAsync(fhirsmithSigned, { keyResolver });
console.log(`FHIRsmith Bundle valid in our verifier: ${v1.valid}`);
for (const c of v1.signatures[0]!.checks) {
  console.log(`  [${c.passed ? "PASS" : "FAIL"}] (${c.severity}) ${c.name}: ${c.detail}`);
}

console.log("\n=== 3. Counter-signing FHIRsmith Bundle with our Bun R6 signer (ES384 / P-384 CA + leaf) ===");
const ca = generateX509Certificate({
  subject: { C: "US", O: "Connectathon Demo CA", CN: "Connectathon Root CA" },
  keyType: "ec-p384",
  isCa: true,
});
const reviewer = generateX509Certificate({
  subject: { C: "US", O: "Connectathon Participant", CN: "Dr. Interop Reviewer" },
  issuer: { dn: ca.dn, privateKeyPem: ca.privateKeyPem },
  keyType: "ec-p384",
  sans: [{ type: "email", value: "interop@connectathon.example" }],
});

const counterSigned = signIpsBundle(fhirsmithSigned, {
  signer: {
    privateKeyPem: reviewer.privateKeyPem,
    certificateChainPem: [reviewer.certificatePem, ca.certificatePem],
    alg: "ES384",
    who: {
      identifier: { system: "urn:ietf:rfc:4514", value: reviewer.rfc4514Subject },
      display: "Dr. Interop Reviewer <interop@connectathon.example>",
    },
  },
  signatureType: ASTM_SIGNATURE_TYPES.REVIEW,
  canonicalization: CANONICALIZATION_URIS.JSON_DOCUMENT,
  additionalTargets: [grahameProv.fullUrl!],
  profile: "r4-compat",
});

console.log(`Added counter-signature Provenance: ${counterSigned.provenanceFullUrl}`);
console.log(`Targets: ["#/", "${grahameProv.fullUrl}"]`);

const outPath = path.resolve(
  import.meta.dir,
  "..",
  "out",
  "connectathon-dual-signed-bundle-15.json",
);
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(counterSigned.signedBundle, null, 2) + "\n");

console.log("\n=== 4. Verifying cross-implementation dual-signed IPS Bundle ===");
const v2 = await verifyIpsBundleAsync(counterSigned.signedBundle, {
  keyResolver,
  trustedCaPems: [ca.certificatePem],
});
console.log(`Overall valid: ${v2.valid} (${v2.signatureCount} signatures verified)`);
for (const sig of v2.signatures) {
  console.log(
    `  - ${sig.provenanceFullUrl} [${sig.algorithm}] targets=${JSON.stringify(sig.targets)} valid=${sig.valid}`,
  );
}
console.log(`\nSaved cross-implementation dual-signed IPS Bundle to: ${outPath}`);
