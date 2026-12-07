import { describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { signIpsBundle } from "../src/sign.ts";
import {
  ASTM_SIGNATURE_TYPES,
  CANONICALIZATION_URIS,
  PROVENANCE_PARTICIPANT_TYPE_SYSTEM,
  type FhirBundle,
  type FhirProvenance,
} from "../src/types.ts";
import {
  createPermalinkKeyResolver,
  verifyIpsBundle,
  verifyIpsBundleAsync,
} from "../src/verify.ts";
import { generateX509Certificate } from "../src/x509.ts";

const rootDir = path.resolve(import.meta.dir, "..");
const bundle15Signed: FhirBundle = JSON.parse(
  fs.readFileSync(
    path.join(rootDir, "fixtures", "connectathon", "fhirsmith-bundle-15-signed.json"),
    "utf8",
  ),
);
const bundle6Signed: FhirBundle = JSON.parse(
  fs.readFileSync(
    path.join(rootDir, "fixtures", "connectathon", "fhirsmith-bundle-6-signed.json"),
    "utf8",
  ),
);
const fhirsmithJwk: JsonWebKey & { kid: string } = JSON.parse(
  fs.readFileSync(
    path.join(rootDir, "fixtures", "connectathon", "fhirsmith-system-jwk.json"),
    "utf8",
  ),
);
const ipsBundle01: FhirBundle = JSON.parse(
  fs.readFileSync(path.join(rootDir, "fixtures", "ips-bundle-01.json"), "utf8"),
);

describe("Connectathon Interop: HealthIntersections FHIRsmith <-> Bun R6 Signer/Verifier", () => {
  test("verifies FHIRsmith live-captured Bundle/15 (dual-coded agent.type, quoted targetFormat, kid-only ES256)", () => {
    const res = verifyIpsBundle(bundle15Signed, {
      keyResolver: (kid) => (kid === fhirsmithJwk.kid ? fhirsmithJwk : undefined),
    });

    expect(res.valid).toBe(true);
    expect(res.signatureCount).toBe(1);
    const sig = res.signatures[0]!;
    expect(sig.valid).toBe(true);
    expect(sig.algorithm).toBe("ES256");
    expect(sig.canonicalization).toBe(CANONICALIZATION_URIS.JSON_DOCUMENT);
    expect(
      sig.checks.find((c) => c.name === "type-provenance-signature-agreement")?.passed,
    ).toBe(true);
    expect(
      sig.checks.find((c) => c.name === "jws-cryptographic-verify")?.passed,
    ).toBe(true);
  });

  test("verifies FHIRsmith live-captured Bundle/6 (legacy R4 Bundle.signature image/png) with ambiguity warning", () => {
    // With fallback enabled (default), Bundle/6 verifies and emits a clear warning
    const res = verifyIpsBundle(bundle6Signed, {
      keyResolver: (kid) => (kid === fhirsmithJwk.kid ? fhirsmithJwk : undefined),
    });
    expect(res.valid).toBe(true);
    expect(
      res.signatures[0]!.checks.find((c) => c.name === "legacy-bundle-signature-stripped")?.severity,
    ).toBe("warning");

    // With strict R6 mode (no legacy Bundle.signature stripping), verification fails — proving the R4/R6 divergence
    const strictRes = verifyIpsBundle(bundle6Signed, {
      keyResolver: (kid) => (kid === fhirsmithJwk.kid ? fhirsmithJwk : undefined),
      allowLegacyBundleSignatureStripping: false,
    });
    expect(strictRes.valid).toBe(false);
  });

  test("async permalink resolver resolves allowlisted host and blocks non-allowlisted hosts (SSRF guard)", async () => {
    const mockFetch = (async (url: string | URL | Request) => {
      if (String(url).startsWith("https://www.healthintersections.com.au/keys/key/")) {
        return new Response(JSON.stringify(fhirsmithJwk), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      throw new Error(`Unexpected fetch to ${url}`);
    }) as typeof fetch;

    const allowedResolver = createPermalinkKeyResolver({
      allowedHosts: ["www.healthintersections.com.au"],
      fetchImpl: mockFetch,
    });
    const ok = await verifyIpsBundleAsync(bundle15Signed, { keyResolver: allowedResolver });
    expect(ok.valid).toBe(true);

    const blockedResolver = createPermalinkKeyResolver({
      allowedHosts: ["trusted.example.org"],
      fetchImpl: mockFetch,
    });
    const blocked = await verifyIpsBundleAsync(bundle15Signed, { keyResolver: blockedResolver });
    expect(blocked.valid).toBe(false);
  });

  test("cross-implementation counter-signing: our signer counter-signs FHIRsmith Bundle/15 and both signatures verify", () => {
    const grahameProvEntry = bundle15Signed.entry!.find(
      (e) => e.resource?.resourceType === "Provenance",
    )!;
    const ca = generateX509Certificate({
      subject: { C: "US", O: "Connectathon Reviewer CA", CN: "Reviewer CA" },
      isCa: true,
    });
    const reviewer = generateX509Certificate({
      subject: { C: "US", O: "Connectathon Clinic", CN: "Dr. Connectathon" },
      issuer: { dn: ca.dn, privateKeyPem: ca.privateKeyPem },
      sans: [{ type: "email", value: "reviewer@connectathon.example" }],
    });

    const counterSigned = signIpsBundle(bundle15Signed, {
      signer: {
        privateKeyPem: reviewer.privateKeyPem,
        certificateChainPem: [reviewer.certificatePem, ca.certificatePem],
        alg: "ES256",
        who: {
          identifier: { system: "urn:ietf:rfc:4514", value: reviewer.rfc4514Subject },
          display: "Dr. Connectathon <reviewer@connectathon.example>",
        },
      },
      signatureType: ASTM_SIGNATURE_TYPES.REVIEW,
      canonicalization: CANONICALIZATION_URIS.JSON_DOCUMENT,
      additionalTargets: [grahameProvEntry.fullUrl!],
      profile: "r4-compat",
    });

    // Verify our r4-compat Provenance includes the provenance-participant-type coding just like FHIRsmith
    const ourProv = counterSigned.signedBundle.entry!.at(-1)!.resource as FhirProvenance;
    expect(
      ourProv.agent[0]!.type!.coding!.some(
        (c) => c.system === PROVENANCE_PARTICIPANT_TYPE_SYSTEM && c.code === "verifier",
      ),
    ).toBe(true);

    // Verify BOTH signatures (Signature 0 = FHIRsmith, Signature 1 = Our counter-signature)
    const verified = verifyIpsBundle(counterSigned.signedBundle, {
      keyResolver: (kid) => (kid === fhirsmithJwk.kid ? fhirsmithJwk : undefined),
      trustedCaPems: [ca.certificatePem],
    });
    expect(verified.valid).toBe(true);
    expect(verified.signatureCount).toBe(2);
    expect(verified.signatures[0]!.valid).toBe(true);
    expect(verified.signatures[1]!.valid).toBe(true);
  });

  test("supports Ed25519 (RFC 9864) kid-only signing & verification matching FHIRsmith", () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const pubJwk = publicKey.export({ format: "jwk" }) as JsonWebKey;
    const kid = "SHA256:ed25519-demo-key";

    const signed = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: privPem,
        alg: "Ed25519",
        kid,
        who: {
          identifier: { system: "urn:ietf:rfc:3986", value: `https://example.org/keys/${kid}` },
          display: "Ed25519 Demo Server",
        },
      },
      signatureType: ASTM_SIGNATURE_TYPES.SOURCE,
    });

    const verified = verifyIpsBundle(signed.signedBundle, {
      keyResolver: (k) => (k === kid ? { ...pubJwk, kid } : undefined),
    });
    expect(verified.valid).toBe(true);
    expect(verified.signatures[0]!.algorithm).toBe("Ed25519");
  });

  test("enforces RFC 7515 crit header understanding and rejects b64:false & alg:none", () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const pubJwk = publicKey.export({ format: "jwk" }) as JsonWebKey;
    const kid = "ed-crit-test";

    const base = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: privPem,
        alg: "Ed25519",
        kid,
        who: { identifier: { system: "urn:ietf:rfc:3986", value: "https://example.org/k" } },
      },
    });

    const mutateHeader = (patch: Record<string, unknown>) => {
      const clone = structuredClone(base.signedBundle);
      const prov = clone.entry!.at(-1)!.resource as FhirProvenance;
      const jws = Buffer.from(prov.signature![0]!.data!, "base64").toString("utf8");
      const [h, , s] = jws.split(".") as [string, string, string];
      const hdr = { ...JSON.parse(Buffer.from(h, "base64url").toString("utf8")), ...patch };
      const newH = Buffer.from(JSON.stringify(hdr), "utf8").toString("base64url");
      prov.signature![0]!.data = Buffer.from(`${newH}..${s}`, "utf8").toString("base64");
      return clone;
    };

    // Unknown crit header MUST fail
    const badCrit = verifyIpsBundle(mutateHeader({ crit: ["sigT", "unknownExt"] }), {
      keyResolver: () => pubJwk,
    });
    expect(badCrit.valid).toBe(false);
    expect(badCrit.signatures[0]!.checks.find((c) => c.name === "jws-crit-understood")?.passed).toBe(
      false,
    );

    // b64: false MUST fail
    const badB64 = verifyIpsBundle(mutateHeader({ b64: false }), {
      keyResolver: () => pubJwk,
    });
    expect(badB64.valid).toBe(false);
    expect(badB64.signatures[0]!.checks.find((c) => c.name === "jws-b64-encoded")?.passed).toBe(
      false,
    );

    // alg: none MUST fail
    const badAlg = verifyIpsBundle(mutateHeader({ alg: "none" }), {
      keyResolver: () => pubJwk,
    });
    expect(badAlg.valid).toBe(false);
    expect(badAlg.signatures[0]!.checks.find((c) => c.name === "jws-alg-asymmetric")?.passed).toBe(
      false,
    );
  });
});
