# FHIR R6 Digital Signatures on HL7 IPS

**[Read the interactive Connectathon Field Report → https://jmandel.github.io/ips-signatures-connectathon-report/](https://jmandel.github.io/ips-signatures-connectathon-report/)**

Zero-dependency Bun + TypeScript reference implementation of **FHIR R6 Digital Signatures** (embedded `Provenance`, RFC 8785 JCS, detached compact JWS) for **HL7 International Patient Summary (IPS v2.0.1 / FHIR R4)** Document Bundles, tested bidirectionally against Grahame Grieve's live **HealthIntersections FHIRsmith** server (`https://www.healthintersections.com.au/ips/general`) on 2026-12-07.

---

## Results at a Glance

| Milestone | Outcome |
| --- | --- |
| **First-try wire-format match** | Unmodified clean-room verifier validated FHIRsmith's live `ES256` signature over **17,379 canonical bytes** of `Bundle/15`; FHIRsmith `verify()` passed our dual-signed Bundle with **0 errors / 0 warnings**. |
| **Cross-implementation & post-quantum counter-signing** | Live FHIRsmith-signed `Bundle/15` (`kid`-only P-256 JWK) → counter-signed by our signer (`["#/", fhirsmithProvFullUrl]`, P-384 X.509 `ES384` and IETF RFC 9964 `ML-DSA-65` `AKP` JWK) → verified cleanly across toolchains ([`out/connectathon-dual-signed-bundle-15.json`](./out/connectathon-dual-signed-bundle-15.json)). |
| **Cataloged findings & HL7 trackers** | **21 findings** (8 spec gaps `S1`–`S6`, `A4`, `A6`; 6 local fixes `M1`–`M6`; 6 FHIRsmith bugs `G1`–`G4`, `G6`–`G7`; 1 `org.hl7.fhir.core` blocker `G5`) → **7 ready-to-file HL7 Jira tickets + 5 multi-WG proposals** in the [interactive report](https://jmandel.github.io/ips-signatures-connectathon-report/#findings). |

---

## Quick Start (Zero npm Dependencies)

Requires [Bun](https://bun.sh/) (`>= 1.4` for native `ML-DSA` post-quantum `node:crypto`). No `bun install` step required.

```bash
git clone https://github.com/jmandel/ips-signatures-connectathon-report.git
cd ips-signatures-connectathon-report

# 1. Offline unit + Connectathon interop + P-384 / ML-DSA-65 PQC suite (19 tests, 110 assertions)
bun test

# 2. Local P-384 ES384 ('#' self-sign) + RS256 (counter-sign) IPS demo -> out/signed-ips-bundle.json
bun run demo

# 3. Live HealthIntersections Bundle/15 verify -> P-384 ES384 counter-sign -> re-verify -> out/connectathon-dual-signed-bundle-15.json
bun run connectathon
```

---

## Repository Map

| Path | Role |
| --- | --- |
| [`index.html`](./index.html) · [`report-data.js`](./report-data.js) | Single-stream interactive Connectathon report ([GitHub Pages](https://jmandel.github.io/ips-signatures-connectathon-report/), works offline via `file://`) |
| [`CONNECTATHON_REPORT.md`](./CONNECTATHON_REPORT.md) | Markdown archival report: interop scorecard, `S1`–`G7` attribution, and 7 Jira + 5 multi-WG drafts |
| [`IMPLEMENTATION_NOTES.md`](./IMPLEMENTATION_NOTES.md) | Pre-interop clean-room spec analysis (`A1`–`A11`) + P-384 / RFC 9964 `ML-DSA` addendum |
| [`src/jcs.ts`](./src/jcs.ts) · [`src/canonicalize.ts`](./src/canonicalize.ts) | Pure-TS RFC 8785 JCS serializer, all 5 R6 JSON canonicalization transforms, `#` digital-only filter, RFC 9110 `targetFormat` |
| [`src/x509.ts`](./src/x509.ts) | Zero-dep ASN.1 DER X.509v3 CA/leaf generator (`ec-p384` default, `ec-p256`, `rsa-2048`, SAN URIs) and RFC 4514 Subject DN matching |
| [`src/sign.ts`](./src/sign.ts) · [`src/verify.ts`](./src/verify.ts) | `r4-compat` / `r6-strict` signer and sync/async strict verifier (`ES384/256/512`, `RS/PS256/384/512`, `Ed25519`, RFC 9964 `ML-DSA-44/65/87`, `AKP` JWK, Dec 2026 P-256 advisory) |
| [`src/demo.ts`](./src/demo.ts) · [`src/connectathon-demo.ts`](./src/connectathon-demo.ts) | Local P-384 `ES384`+`RS256` dual-signing runner and live HealthIntersections counter-signing pipeline |
| [`test/`](./test/) · [`fixtures/`](./fixtures/) · [`out/`](./out/) | 19 tests (110 assertions), R6 §6.1.2.3.1 vector, IPS root fixtures, captured FHIRsmith `Bundle/15` & `Bundle/6`, and dual-signed outputs |
