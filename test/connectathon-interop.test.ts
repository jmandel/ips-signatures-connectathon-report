import { describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { signIpsBundle } from "../src/sign.ts";
import {
  ASTM_SIGNATURE_TYPES,
  CANONICALIZATION_URIS,
  PROVENANCE_PARTICIPANT_TYPE_SYSTEM,
  type AkpJsonWebKey,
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
    // Dec 2026 P-256 advisory surfaced at severity "info" (zero errors)
    const p256Advisory = sig.checks.find((c) => c.name === "crypto-p256-advisory");
    expect(p256Advisory?.severity).toBe("info");
    expect(p256Advisory?.passed).toBe(true);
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

  test("cross-implementation counter-signing: our ES384 (P-384 CA + leaf) signer counter-signs FHIRsmith Bundle/15 and both signatures verify", () => {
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

    // Confirm default keyType is ec-p384 (secp384r1) on both CA and leaf
    const caCert = new crypto.X509Certificate(ca.certificatePem);
    const leafCert = new crypto.X509Certificate(reviewer.certificatePem);
    expect(caCert.publicKey.asymmetricKeyDetails?.namedCurve).toBe("secp384r1");
    expect(leafCert.publicKey.asymmetricKeyDetails?.namedCurve).toBe("secp384r1");

    const counterSigned = signIpsBundle(bundle15Signed, {
      signer: {
        privateKeyPem: reviewer.privateKeyPem,
        certificateChainPem: [reviewer.certificatePem, ca.certificatePem],
        alg: "ES384",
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

    // Verify BOTH signatures (Signature 0 = FHIRsmith ES256, Signature 1 = Our ES384 counter-signature)
    const verified = verifyIpsBundle(counterSigned.signedBundle, {
      keyResolver: (kid) => (kid === fhirsmithJwk.kid ? fhirsmithJwk : undefined),
      trustedCaPems: [ca.certificatePem],
    });
    expect(verified.valid).toBe(true);
    expect(verified.signatureCount).toBe(2);
    expect(verified.signatures[0]!.valid).toBe(true);
    expect(verified.signatures[0]!.algorithm).toBe("ES256");
    expect(verified.signatures[1]!.valid).toBe(true);
    expect(verified.signatures[1]!.algorithm).toBe("ES384");
    expect(verified.signatures[1]!.chainTrusted).toBe(true);
    expect(
      verified.signatures[1]!.checks.find((c) => c.name === "crypto-p256-advisory"),
    ).toBeUndefined();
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

  test("ES384 (P-384 CA + leaf) verifies with zero P-256 advisories, while P-256 x5c CA cert surfaces Chrome 164+ info advisory", () => {
    // 1. P-384 CA + P-384 leaf (FHIRsmith-compatible r4-compat rules)
    const p384Ca = generateX509Certificate({
      subject: { C: "US", O: "IPS P-384 CA", CN: "IPS P-384 Root CA" },
      keyType: "ec-p384",
      isCa: true,
    });
    const p384Leaf = generateX509Certificate({
      subject: { C: "US", O: "IPS Clinic", CN: "Dr. P384 Signer" },
      issuer: { dn: p384Ca.dn, privateKeyPem: p384Ca.privateKeyPem },
      keyType: "ec-p384",
      sans: [{ type: "uri", value: "urn:uuid:1c616b24-3895-48c4-9a02-9a64110351ef" }],
    });

    const signed384 = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: p384Leaf.privateKeyPem,
        certificateChainPem: [p384Leaf.certificatePem, p384Ca.certificatePem],
        alg: "ES384",
        who: {
          reference: "urn:uuid:1c616b24-3895-48c4-9a02-9a64110351ef",
          identifier: { system: "urn:ietf:rfc:4514", value: p384Leaf.rfc4514Subject },
        },
      },
      signatureType: ASTM_SIGNATURE_TYPES.AUTHOR,
      canonicalization: CANONICALIZATION_URIS.JSON_DOCUMENT,
      profile: "r4-compat",
    });

    // IEEE P1363 raw ES384 signature is 96 bytes (48-byte r || 48-byte s)
    const sig384Bytes = Buffer.from(signed384.compactDetachedJws.split(".")[2]!, "base64url");
    expect(sig384Bytes.length).toBe(96);

    const verified384 = verifyIpsBundle(signed384.signedBundle, {
      trustedCaPems: [p384Ca.certificatePem],
    });
    expect(verified384.valid).toBe(true);
    expect(verified384.signatures[0]!.algorithm).toBe("ES384");
    expect(verified384.signatures[0]!.chainTrusted).toBe(true);
    expect(
      verified384.signatures[0]!.checks.find((c) => c.name === "crypto-p256-advisory"),
    ).toBeUndefined();

    // 2. P-256 CA issuing an RSA-2048 leaf: verifies cleanly, but flags the P-256 CA cert at severity "info"
    const p256Ca = generateX509Certificate({
      subject: { C: "US", O: "Legacy P-256 CA", CN: "Legacy P-256 Root CA" },
      keyType: "ec-p256",
      isCa: true,
    });
    const rsaLeaf = generateX509Certificate({
      subject: { C: "US", O: "IPS Clinic", CN: "rsa-signer.example" },
      issuer: { dn: p256Ca.dn, privateKeyPem: p256Ca.privateKeyPem },
      keyType: "rsa-2048",
      sans: [{ type: "dns", value: "rsa-signer.example" }],
    });

    const signedUnderP256Ca = signIpsBundle(ipsBundle01, {
      signer: {
        privateKeyPem: rsaLeaf.privateKeyPem,
        certificateChainPem: [rsaLeaf.certificatePem, p256Ca.certificatePem],
        alg: "RS256",
        who: { identifier: { system: "urn:ietf:rfc:4514", value: rsaLeaf.rfc4514Subject } },
      },
    });
    const verifiedP256Ca = verifyIpsBundle(signedUnderP256Ca.signedBundle, {
      trustedCaPems: [p256Ca.certificatePem],
    });
    expect(verifiedP256Ca.valid).toBe(true);
    const caAdvisory = verifiedP256Ca.signatures[0]!.checks.find(
      (c) => c.name === "crypto-p256-advisory",
    );
    expect(caAdvisory?.severity).toBe("info");
    expect(caAdvisory?.detail).toContain("2027-03-15");
  });

  test("RFC 9964 ML-DSA-65 post-quantum counter-signing of FHIRsmith classical ES256 Bundle/15 (both verify, tampering breaks both)", () => {
    const grahameProvEntry = bundle15Signed.entry!.find(
      (e) => e.resource?.resourceType === "Provenance",
    )!;

    const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65" as never);
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const pubJwk = publicKey.export({ format: "jwk" }) as unknown as AkpJsonWebKey;
    expect(pubJwk.kty).toBe("AKP");
    expect(pubJwk.alg).toBe("ML-DSA-65");
    expect(typeof pubJwk.pub).toBe("string");

    const pqcKid = "SHA256:pqc-mldsa65-archive-key";
    const fixedWhen = "2026-12-07T19:45:00Z";

    const pqcCounterSigned = signIpsBundle(bundle15Signed, {
      signer: {
        privateKeyPem: privPem,
        alg: "ML-DSA-65",
        kid: pqcKid,
        who: {
          identifier: {
            system: "urn:ietf:rfc:3986",
            value: `https://pqc.connectathon.example/keys/${pqcKid}`,
          },
          display: "Post-Quantum Archive Notary (ML-DSA-65 / RFC 9964)",
        },
      },
      signatureType: ASTM_SIGNATURE_TYPES.VALIDATION,
      canonicalization: CANONICALIZATION_URIS.JSON_DOCUMENT,
      additionalTargets: [grahameProvEntry.fullUrl!],
      when: fixedWhen,
      profile: "r4-compat",
    });

    // Exact raw signature size for FIPS 204 ML-DSA-65 is 3,309 bytes
    const mldsaRawSig = Buffer.from(pqcCounterSigned.compactDetachedJws.split(".")[2]!, "base64url");
    expect(mldsaRawSig.length).toBe(3309);

    // Verify BOTH signatures (FHIRsmith classical ES256 + our post-quantum ML-DSA-65 via AKP JWK)
    const resolver = (kid: string) => {
      if (kid === fhirsmithJwk.kid) return fhirsmithJwk;
      if (kid === pqcKid) return { ...pubJwk, kid: pqcKid };
      return undefined;
    };

    const verified = verifyIpsBundle(pqcCounterSigned.signedBundle, { keyResolver: resolver });
    expect(verified.valid).toBe(true);
    expect(verified.signatureCount).toBe(2);
    expect(verified.signatures[0]!.valid).toBe(true);
    expect(verified.signatures[0]!.algorithm).toBe("ES256");
    expect(verified.signatures[1]!.valid).toBe(true);
    expect(verified.signatures[1]!.algorithm).toBe("ML-DSA-65");
    expect(
      verified.signatures[1]!.checks.find((c) => c.name === "crypto-p256-advisory"),
    ).toBeUndefined();

    // Tampering with clinical content breaks BOTH classical ES256 and PQC ML-DSA-65
    const tamperedClinical = structuredClone(pqcCounterSigned.signedBundle);
    const patientEntry = tamperedClinical.entry!.find(
      (e) => e.resource?.resourceType === "Patient",
    )!;
    (patientEntry.resource as Record<string, unknown>).gender = "other";

    const tamperedClinicalRes = verifyIpsBundle(tamperedClinical, { keyResolver: resolver });
    expect(tamperedClinicalRes.valid).toBe(false);
    expect(tamperedClinicalRes.signatures[0]!.valid).toBe(false);
    expect(tamperedClinicalRes.signatures[1]!.valid).toBe(false);

    // Tampering with FHIRsmith's Provenance entry breaks the ML-DSA-65 counter-signature
    const tamperedProv = structuredClone(pqcCounterSigned.signedBundle);
    const firstProv = tamperedProv.entry!.find(
      (e) => e.fullUrl === grahameProvEntry.fullUrl,
    )!.resource as FhirProvenance;
    firstProv.recorded = "2099-01-01T00:00:00Z";

    const tamperedProvRes = verifyIpsBundle(tamperedProv, { keyResolver: resolver });
    expect(tamperedProvRes.valid).toBe(false);
    expect(tamperedProvRes.signatures[1]!.valid).toBe(false);

    // Apples-to-apples detached compact JWS size comparison (identical kid-only header shape)
    const p256Key = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const p384Key = crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
    const es256SameShape = signIpsBundle(bundle15Signed, {
      signer: {
        privateKeyPem: p256Key.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        alg: "ES256",
        kid: pqcKid,
        who: { identifier: { system: "urn:ietf:rfc:3986", value: "https://example.org/k" } },
      },
      signatureType: ASTM_SIGNATURE_TYPES.VALIDATION,
      additionalTargets: [grahameProvEntry.fullUrl!],
      when: fixedWhen,
    });
    const es384SameShape = signIpsBundle(bundle15Signed, {
      signer: {
        privateKeyPem: p384Key.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        alg: "ES384",
        kid: pqcKid,
        who: { identifier: { system: "urn:ietf:rfc:3986", value: "https://example.org/k" } },
      },
      signatureType: ASTM_SIGNATURE_TYPES.VALIDATION,
      additionalTargets: [grahameProvEntry.fullUrl!],
      when: fixedWhen,
    });

    expect(es256SameShape.compactDetachedJws.length).toBeLessThan(
      es384SameShape.compactDetachedJws.length,
    );
    expect(es384SameShape.compactDetachedJws.length).toBeLessThan(
      pqcCounterSigned.compactDetachedJws.length,
    );
    expect(pqcCounterSigned.compactDetachedJws.length).toBeGreaterThan(4500);
  });

  test("supports RFC 9964 ML-DSA-44 and ML-DSA-87 (SPKI PEM & AKP JWK) and rejects mismatched ML-DSA alg", () => {
    const variants = [
      { keyAlg: "ml-dsa-44", jwsAlg: "ML-DSA-44" as const, rawSigBytes: 2420 },
      { keyAlg: "ml-dsa-87", jwsAlg: "ML-DSA-87" as const, rawSigBytes: 4627 },
    ];

    for (const v of variants) {
      const { publicKey, privateKey } = crypto.generateKeyPairSync(v.keyAlg as never);
      const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
      const kid = `SHA256:${v.keyAlg}-test`;

      const signed = signIpsBundle(ipsBundle01, {
        signer: {
          privateKeyPem: privPem,
          alg: v.jwsAlg,
          kid,
          who: {
            identifier: { system: "urn:ietf:rfc:3986", value: `https://example.org/keys/${kid}` },
          },
        },
        signatureType: ASTM_SIGNATURE_TYPES.SOURCE,
      });

      expect(Buffer.from(signed.compactDetachedJws.split(".")[2]!, "base64url").length).toBe(
        v.rawSigBytes,
      );

      // Verify using SPKI PEM key resolution
      const verified = verifyIpsBundle(signed.signedBundle, {
        keyResolver: (k) => (k === kid ? pubPem : undefined),
      });
      expect(verified.valid).toBe(true);
      expect(verified.signatures[0]!.algorithm).toBe(v.jwsAlg);
    }

    // Mismatched ML-DSA parameter set must throw at signing time
    const kp65 = crypto.generateKeyPairSync("ml-dsa-65" as never);
    expect(() =>
      signIpsBundle(ipsBundle01, {
        signer: {
          privateKeyPem: kp65.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
          alg: "ML-DSA-44",
          kid: "mismatch",
          who: { identifier: { system: "urn:ietf:rfc:3986", value: "https://example.org/k" } },
        },
      }),
    ).toThrow(/incompatible/);
  });
});
