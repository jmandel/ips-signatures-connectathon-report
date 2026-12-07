# Connectathon Interoperability Report: FHIR R6 IPS Signing (`ips-r6-signing` ↔ HealthIntersections FHIRsmith)

- **Date:** 2026-12-07
- **Counterparty Tested:** Grahame Grieve's **FHIRsmith** (`1.1.3-snapshot`) live at `https://www.healthintersections.com.au/ips/general` (`github.com/HealthIntersections/FHIRsmith`, specifically `ips/signatures.js`, `ips/signature-keys.js`, and `ips/readme.md`)
- **Local Implementation:** `ips-r6-signing` (Bun + TypeScript, zero external dependencies)
- **Specs Under Test:** FHIR R6 CI Build `signatures.html` (`6.0.0-snapshot1`) + HL7 IPS IG v2.0.1 (FHIR R4 `4.0.1`)

---

## 1. Executive Summary & Interop Scorecard

We ran a full Connectathon-style bidirectional interoperability test against `https://www.healthintersections.com.au/ips/general`, fetching live signed IPS documents from `GET /ips/general/Bundle/{id}/$document?system-sign=true&format-type=json`, cross-verifying them in our Bun verifier, counter-signing them with our Bun signer, and running FHIRsmith's `ips/signatures.js#verify()` against our signed bundles.

### Headline Result

- **Core cryptographic wire format matched byte-for-byte on the very first attempt.** Both implementations independently converged on embedded `Provenance` (`target: [{ reference: "#/" }]`), `json#document` canonicalization over RFC 8785 JCS, detached compact JWS (`header..signature`), double-Base64 encoding in `Signature.data`, `typ: "JOSE"`, `sigT`, `canon`, `srCms` (`urn:oid:...`), R4-compatible `Provenance.recorded` + `Signature.type/when/who`, and multi-target canonical arrays for counter-signing (`["#/", prov1FullUrl]`).
- **Four concrete interop incompatibilities / divergences** were uncovered during live testing (two caused initial failure when verifying FHIRsmith's `Bundle/15`, a third broke cryptographic verification on AU `Bundle/6`, and a fourth broke `#` self-signing with accompanying `image/png` signatures in FHIRsmith).
- After updating our implementation, **100% bidirectional verification passes**—including a **cross-implementation dual-signed IPS Bundle** (`Bundle/15` signed by FHIRsmith `ES256` -> counter-signed by `ips-r6-signing` with P-384 `ES384` and verified by **both** verifiers) plus **RFC 9964 `ML-DSA-65` post-quantum counter-signing** prompted by Dec 2–5, 2026 NSA/NIST/Chrome advisories against ECDSA P-256.

| Test Scenario | Before Interop Fixes | After Interop Fixes | Notes |
| --- | --- | --- | --- |
| Our verifier ← FHIRsmith live `Bundle/15` (`system-sign=true`) | **FAIL** (2 failures: `agent.type` dual-coding mismatch + `kid`-only key discovery; **crypto itself PASSED!**) | **PASS** (0 errors, 0 warnings) | Verified live via allowlisted JWK permalink resolver + offline fixture |
| Our verifier ← FHIRsmith live `Bundle/6` (has legacy R4 `Bundle.signature` `image/png`) | **FAIL** (crypto FAILED because FHIRsmith strips `Bundle.signature` while we kept it!) | **PASS with warning** (strict R6 mode still flags divergence) | Exposes undocumented R4-to-R6 `Bundle.signature` canonicalization ambiguity |
| FHIRsmith `verify()` ← Our dual-signed `out/signed-ips-bundle.json` (`#` self-sign + RS256 counter-sign) | **PASS** (0 errors, 0 warnings) | **PASS** (0 errors, 0 warnings) | Worked out-of-the-box; upgraded CA & Practitioner to P-384 `ES384` (`M6`) |
| FHIRsmith `verify()` ← Our `r6-strict` Bundle (omits `Signature.type/when/who`) | **PASS** (0 errors, 0 warnings — *but see FHIRsmith bug G2 below*) | **PASS** | FHIRsmith skipped `srCms` & `sigT` checks when `Signature.type/when` absent |
| Bidirectional / PQC: FHIRsmith signs `Bundle/15` (`ES256`) → We counter-sign (`#/` + FHIRsmith `fullUrl`) with `ES384` & RFC 9964 `ML-DSA-65` | N/A | **PASS** (`ES384` in BOTH verifiers; `ML-DSA-65` PQC verified) | Saved to `out/connectathon-dual-signed-bundle-15.json` (`M6`, `CC-5`) |
| FHIRsmith `verify()` ← `#` self-signed Provenance with forged `image/png` added | **FALSE POSITIVE in FHIRsmith!** | Documented as FHIRsmith bug **G1** | FHIRsmith deletes all of `Provenance.signature` instead of only digital sigs |

---

## 2. Forensic Attribution: Spec Ambiguity vs. Our Mistakes vs. Grahame's Bugs

### A. Spec Ambiguities & Gaps That Caused Divergent Implementations

These divergences happened because two careful readers of `https://build.fhir.org/signatures.html` + IPS IG v2.0.1 made different, reasonable interpretations where the spec is silent or contradictory:

1. **S1 — `Provenance.agent.type` vs. `Signature.type` under R4's extensible binding** *(caused initial FAIL on FHIRsmith `Bundle/15`)*
   - **What happened:** In R4 (which IPS v2.0.1 uses), `Provenance.agent.type` has an extensible binding to `provenance-participant-type` (`custodian`, `verifier`, `author`). To satisfy BOTH R4 validation and R6's `agent.type` = ASTM signature purpose rule, FHIRsmith puts **two codings** in `Provenance.agent[0].type.coding` (`[ASTM 1.2.840.10065.1.12.1.14, provenance-participant-type#custodian]`), while putting **only** the ASTM coding in `Signature.type`.
   - **Why it broke:** R6 §6.1.2.2.8 merely states *"If they are present, they SHALL agree"* without defining whether `Provenance.agent.type` may carry an additional participant-role coding alongside the ASTM coding. Our verifier initially checked exact set equality (`sigSet.size === provSet.size`) and rejected FHIRsmith's Provenance!
   - **Resolution:** Updated our verifier to match on **ASTM signature-purpose codings** while permitting additional `provenance-participant-type` role codings on `Provenance.agent.type`, and updated our `r4-compat` signer to emit the same dual-coding pattern.

2. **S2 — No Standard Key Discovery Mechanism for `kid`-only JWS (and `who` X.509 Rule Conflict)** *(caused initial FAIL on FHIRsmith `Bundle/15`)*
   - **What happened:** R6 §6.1.2.2.6 allows `kid` without `x5c`, saying only that the key *"must be retrieved from some key management arrangement"*, while simultaneously stating that `Signature.who` *"SHALL contain a value ... that matches an identifier found in the X509 certificate"*.
   - **Divergence:** We used `x5c` + X.509 certificates with SAN URIs; FHIRsmith uses raw JWK keys (`kid: "SHA256:..."`, no `x5c`, no X.509 cert at all) and places a content-negotiated JWK permalink in `who.identifier.value` (`https://www.healthintersections.com.au/keys/key/SHA256%3A...`, returning JWK on `Accept: application/json`), while refusing to fetch URLs inside `verify()` to prevent SSRF!
   - **Resolution:** Added `verifyIpsBundleAsync()`, JWK support in `keyResolver`, and an opt-in, SSRF-guarded `createPermalinkKeyResolver({ allowedHosts })` helper (defaulting to no network access, matching FHIRsmith's security posture).

3. **S3 — Legacy R4 `Bundle.signature` Canonicalization Under `json#document`** *(broke crypto on FHIRsmith live `Bundle/6`!)*
   - **What happened:** Real-world R4 IPS Bundles can carry a legacy `Bundle.signature` (e.g., Australian `Bundle/6` on HealthIntersections has an `image/png` handwritten signature in `Bundle.signature`). FHIR R6 removed `Bundle.signature`, so R6 `signatures.html` §6.1.2.2.4 (`#document`) only says to omit `Bundle.id` and `Bundle.meta` (`Bundle.metadata` [sic]).
   - **Divergence:** FHIRsmith's `documentToSign()` also runs `delete doc.signature;` (stripping legacy `Bundle.signature` before canonicalizing), whereas our signer/verifier did not — causing a cryptographic hash mismatch on `Bundle/6`! Note the security nuance too: stripping a graphical `image/png` `Bundle.signature` leaves the ink signature image unsigned and mutable!
   - **Resolution:** Added explicit `stripLegacyBundleSignature` support: our verifier checks strict R6 first and, when `Bundle.signature` is present and `allowLegacyBundleSignatureStripping` is enabled (default `true`), retries with `Bundle.signature` stripped and emits a **warning** documenting the R4/R6 ambiguity.

4. **S4 — `Signature.targetFormat` Parameter Quoting (RFC 9110 vs. R6 Spec Examples)**
   - **What happened:** R6 `signatures.html` shows unquoted `application/fhir+json;canonicalization=http://...`, whereas RFC 9110 / RFC 2045 require quoting parameter values containing `:` or `/` (`application/fhir+json; canonicalization="http://..."`). FHIRsmith emits the RFC 9110 quoted form (and accepts unquoted).
   - **Interop outcome:** Both verifiers already accepted both forms! We updated our signer's `formatTargetFormat()` to emit RFC 9110 quoted format for cleaner standards conformance.

5. **S5 — Timestamp Equality Tolerance (`sigT` vs `Signature.when` vs `Provenance.occurredDateTime`)**
   - **What happened:** R6 says they *"SHALL agree"* without specifying precision or clock-skew tolerance. We initially required exact millisecond equality (`0ms`); FHIRsmith and HL7 core's validator allow `TIME_TOLERANCE_MS = 2000` (2 seconds).
   - **Resolution:** Added configurable `timeToleranceMs` (default `2000ms`) in `verify.ts`.

6. **S6 — No Post-Quantum / Algorithm-Deprecation Roadmap or RFC 9964 (`ML-DSA` / `AKP`) Guidance**
   - **What happened:** R6 `signatures.html` illustrates `RS256` without algorithm-agility or deprecation guidance and omits IETF RFC 9964 (`ML-DSA-44`/`65`/`87` + `kty: "AKP"` JWK), despite 7–30+ year clinical retention mandates and Dec 2–5, 2026 advisories against ECDSA P-256 (NSA/CISA `PP-26-4956` naming P-384/P-521 interim + CNSA 2.0 `ML-DSA` while omitting P-256/Ed25519; NIST accelerating IR 8547 deprecation timelines; Chrome 164+/Edge banning ECDSA P-256 CA chains starting 2027-03-15).
   - **Resolution:** Upgraded our PKI/demos to `ES384` (P-384), implemented RFC 9964 `ML-DSA-44`/`65`/`87` + `AKP` JWK, added non-blocking P-256 `info` advisories, and drafted `JIRA-3` + `CC-5`.

---

### B. Mistakes & Oversights in OUR Implementation (Fixed)

Honest self-critique from comparing line-by-line with `fhirsmith-signatures.js` and Dec 2–5, 2026 cryptographic advisories:

1. **M1 — Missing RFC 7515 §4.1.11 `crit` Header Validation and `b64: false` Rejection:** Our initial `verify.ts` ignored `header.crit` (violating RFC 7515, which *requires* rejecting unrecognized critical headers!) and did not reject `header.b64 === false` (RFC 7797 unencoded detached payloads) or `alg: "none"` / symmetric `HS*` algorithms. **Fixed in `src/verify.ts`** (now accepts `crit` subset of `['sigT', 'srCms', 'canon']`, rejects unknown `crit`, `b64: false`, `none`, and `HS*`).
2. **M2 — Missing Key-Type / Curve vs. `alg` Consistency Check:** Our initial `verify.ts` passed `header.alg` straight to `crypto.verify` without validating that `alg` matches the public key's type and curve (e.g., P-384 ↔ `ES384`). **Fixed in `src/sign.ts` & `src/verify.ts`** via `allowedJwsAlgsForKey()`.
3. **M3 — Missing `Ed25519` / `EdDSA` (RFC 9864) and `RS384`/`RS512`/`PS384`/`PS512` Support:** FHIRsmith supports `Ed25519` (RFC 9864) and all standard RSA/PSS SHA-384/512 variants; our initial implementation only supported `ES256`/`ES384`/`ES512`/`RS256`/`PS256`. **Fixed in `src/sign.ts` & `src/verify.ts`.**
4. **M4 — Overly Rigid `type-provenance-signature-agreement` Check:** Checking exact full-set equality on `Provenance.agent.type.coding` vs `Signature.type` rejected valid dual-coded R4 Provenances (`ASTM + provenance-participant-type`). **Fixed in `src/verify.ts`.**
5. **M5 — Synchronous-only `keyResolver` Limited to PEM Strings:** Our initial `keyResolver` only accepted synchronous PEM strings (not JWKs or async lookups). **Fixed** with `ResolvedPublicKey` (PEM/cert/JWK including `AKP`) and `verifyIpsBundleAsync()`.
6. **M6 — Defaulted Demo & X.509 CA/Leaf Keys to ECDSA P-256 (`ES256`) and Lacked RFC 9964 `ML-DSA`:** Our initial `src/x509.ts` and demos defaulted Root CA and Practitioner certs to `ec-p256` (`ES256`) — the exact ECDSA P-256 CA key class Chrome 164+/Edge bans on 2027-03-15. **Fixed:** Upgraded `generateX509Certificate()` and both demos to `ec-p384` (`ES384`: 96 B raw sig, 462-char `kid`-only detached JWS vs. 420-char `ES256`), added RFC 9964 `ML-DSA-44`/`65`/`87` (`AKP` JWK & SPKI PEM), and proved `ML-DSA-65` post-quantum counter-signing (3,309 B raw sig, 4,752-char detached JWS, 6,336-char `Signature.data`) over FHIRsmith's `ES256` `Bundle/15`.

---

### C. Bugs, Gaps & Concerns Found in GRAHAME'S FHIRsmith (and `org.hl7.fhir.core`)

1. **G1 (Bug in FHIRsmith `ips/signatures.js:238-240`) — `#` Self-Signing Strips ALL `Provenance.signature` Elements, Leaving Accompanying Image Signatures Unsigned:**
   - **Code:** `else if (ref === '#') { const p = { ...provenance }; delete p.signature; items.push(p); }`
   - **Spec violation:** R6 §6.1.2.2.8 & §6.1.2.2.9 explicitly state `#` removes only `Provenance.signature` elements *containing a digital signature*, specifically so that accompanying graphical/text signatures (`image/png`, etc.) **are signed** by the digital signature.
   - **Verified live:** Appending a forged `image/png` signature to our `#`-self-signed Author Provenance still passed FHIRsmith's `verify()` as *"a valid signature"*!

2. **G2 (Bug in FHIRsmith `ips/signatures.js:518-544`) — `srCms` and `sigT` Cross-Checks Silently Skipped on R6-Strict Provenances:**
   - When an R6-strict signer follows §6.1.2.2.8 (*"The Signature elements `type`, `when`, `who`, and `onBehalfOf` ... SHOULD not be used"*), `sig.type` and `sig.when` are absent.
   - FHIRsmith only compares `sigT` against `sig.when` (never falling back to `provenance.occurredDateTime`), and only compares `srCms` against `sig.type` (never falling back to `provenance.agent[].type`). Thus tampered `Provenance.occurredDateTime` or `Provenance.agent.type` go completely undetected in R6-strict mode!
   - Also at line 533, FHIRsmith only checks `header.srCms[0]`, ignoring additional commitments if multiple ASTM codes are present.

3. **G3 (Gap in FHIRsmith `ips/signatures.js:460-467, 564-566`) — No `who`-to-X.509 Certificate Binding Check or Cert Validity Check:**
   - For `x5c` signatures, FHIRsmith does not verify `Signature.who` / `Provenance.agent.who` against the X.509 certificate Subject DN or SAN (required by R6 §6.1.2.2.6), nor does it check whether the `x5c` certificate is expired or not-yet-valid at signing time.

4. **G4 (Major Ecosystem Interop Risk in FHIRsmith `ips/signatures.js:102-107` & `ips/readme.md:306`) — Post-Signing Insertion of Patient Notes Section (`LOINC 51855-5`):**
   - When downloading/sharing with `patient-notes=true&system-sign=true`, FHIRsmith strips LOINC `51855-5` before signing, signs the Bundle, and then **mutates `Composition.section` to prepend the patient notes section AFTER signing**, relying on FHIRsmith's own pipeline to strip `51855-5` again before calling `verify()`.
   - **Interop consequence:** **Any** standard FHIR R6 verifier outside FHIRsmith will report a **cryptographically INVALID signature** on a FHIRsmith IPS downloaded with `patient-notes=true&system-sign=true`, because stripping `LOINC 51855-5` is not part of `http://hl7.org/fhir/canonicalization/json#document`! If patient notes must be unsigned and mutable, they should either be carried outside the signed document (e.g., as a separate resource/file in the SHL manifest or ZIP) or use a distinct canonicalization URI.

5. **G5 (Known Blocker in `org.hl7.fhir.core`, Documented by Grahame at `ips/signatures.js:22-23, 207-208`) — HL7 Java Validator / IG Publisher Stripping Bug:**
   - Grahame explicitly notes in comments that `org.hl7.fhir.core`'s `BundleValidator` and `PublisherSigner` currently **leave the signing Provenance's `Bundle.entry` wrapper in place (with only `.resource` removed, leaving `{ "fullUrl": "..." }` stubs!)**, instead of removing the whole `entry` element as R6 §6.1.2.2.9 requires — and do not yet support counter-signatures or `Ed25519`.
   - **Interop consequence:** Until `org.hl7.fhir.core` is fixed, signatures generated by the HL7 Java validator / IG Publisher will **NOT** interoperate with either FHIRsmith or `ips-r6-signing`!

6. **G6 (Policy Tension in FHIRsmith `ips/signatures.js:431-434`) — Hard Rejection of Non-`#document` Canonicalizations (IPS High Water Mark Impact):**
   - FHIRsmith rejects full `http://hl7.org/fhir/canonicalization/json` with an error because the server replaces `Bundle.id` and `Bundle.meta` on `POST /Bundle`. While completely understandable for a RESTful `/Bundle` repository, it means a sender who uses full `json` canonicalization to protect IPS **"High Water Mark"** confidentiality/refrain labels in `Bundle.meta.security` cannot verify cleanly if ingested via `POST /ips/general/Bundle` (only via immutable `/Binary` storage or if a future canonicalization preserves `Bundle.meta.security` while omitting `Bundle.id`/`versionId`/`lastUpdated`).

7. **G7 (Crypto Posture Gap in FHIRsmith `ips/signatures.js:148` & `algsForKey()`) — `signingKeyTypes` Ranks `EC-P256` #1 ("best first"), Runs a Live P-256 System Key, and Lacks `ML-DSA`:**
   - FHIRsmith orders `signingKeyTypes` with `EC-P256` ranked #1 ("best first"), signs live `$document?system-sign=true` bundles with an ECDSA P-256 JWK, and omits RFC 9964 `ML-DSA-44`/`65`/`87` (`kty: "AKP"`) from `algsForKey()`. Following Dec 2–5, 2026 NSA (`PP-26-4956`), NIST, and Chrome 164+ P-256 advisories, `EC-P384` should be reordered ahead of `EC-P256` immediately, the system signing key rotated to P-384 (keeping the P-256 JWK permalink active for historical verification), and `ML-DSA-65`/`87` added.

---

## 3. Recommended Action Items / Trackers for HL7 Connectathon Report-Out

### For FHIR R6 (`signatures.html` / Security WG)
1. **Clarify `Provenance.agent.type` vs. `Signature.type` (§6.1.2.2.6 & §6.1.2.2.8):** Resolve the SHALL vs. SHOULD-NOT contradiction, and explicitly allow `Provenance.agent.type.coding` to carry a `provenance-participant-type` role coding (`author`/`verifier`/`custodian`) alongside the ASTM E1762-95(2013) coding without violating agreement.
2. **Fix `targetFormat` quoting & typos:** Quote the `canonicalization="..."` parameter per RFC 9110; fix `"Bundle.metadata"` → `"Bundle.meta"` (§6.1.2.2.4); remove stale *"where id is the id of the Bundle"* after `#/` (§6.1.2.2.9); update the §6.1.2.3 worked examples to use embedded `Provenance` with `#/`.
3. **Resolve Compact JWS vs. JAdES-B-T / B-LTA impossibility (§6.1.2.2.6):** Either permit `application/jose+json` (Flattened JWS JSON Serialization with `etsiU`) for JAdES-B-T/B-LTA, or scope Compact Serialization explicitly to JAdES-B-B.
4. **Clarify `kid`-only (non-X.509) `Signature.who` semantics, key discovery & post-quantum algorithms:** Specify how `who` binds to a raw JWK when `x5c` is absent, add SSRF host-allowlist guidance, recommend `ES384` (P-384) as interim classical baseline + IETF RFC 9964 `ML-DSA-65`/`87` (`AKP` JWK) for long-lived records, and warn against ECDSA P-256 CA roots.
5. **Specify `Bundle.signature` handling for R4-migrated Bundles** and document `TIME_TOLERANCE_MS` (or instant comparison rules) for `sigT` vs. `when` / `occurredDateTime`.
6. **Consider a canonicalization variant (or guidance) for `Bundle.meta.security`:** Document clearly that `json#document` leaves IPS "High Water Mark" security labels unsigned.

### For `org.hl7.fhir.core` (`BundleValidator` / `PublisherSigner`)
- Remove the **entire** `Bundle.entry` object (not just `entry.resource`) for embedded signing Provenances, and add counter-signing (`target` array), `ES384` defaults, `Ed25519`, and RFC 9964 `ML-DSA` support.

### For HealthIntersections FHIRsmith (`ips/signatures.js`)
- **Fix `#` self-signing (line 239):** Filter out only digital signatures from `Provenance.signature` (keeping `image/*` / non-digital signatures covered by `#`), deleting `signature` only if empty.
- **Fix R6-strict fallback checks (lines 518–540):** Fall back to `Provenance.occurredDateTime` and `Provenance.agent[].type` when `Signature.when` / `Signature.type` are omitted, and check all `srCms` entries.
- **Add X.509 `who` matching & validity-window check** for `x5c` certificates.
- **Reorder `EC-P384` ahead of `EC-P256` (line 148)**, rotate the live system signing key to P-384, and add RFC 9964 `ML-DSA-65`/`87` (`kty: "AKP"`) in `algsForKey()`.
- **Reconsider mutating `Composition.section` post-signing for `patient-notes=true`:** Appending LOINC `51855-5` after signing breaks every standard external R6 verifier.

---

## 4. Reproducing Our Connectathon Tests

```bash
git clone https://github.com/jmandel/ips-signatures-connectathon-report.git
cd ips-signatures-connectathon-report

# 1. Run full offline unit + Connectathon interop + P-384 / ML-DSA-65 PQC suite (19 tests, 110 assertions)
bun test

# 2. Run LIVE Connectathon round-trip against https://www.healthintersections.com.au/ips/general
#    (fetches live signed Bundle/15, resolves FHIRsmith JWK, verifies, counter-signs with P-384 ES384, re-verifies)
bun run connectathon
```

---

## 5. Draft HL7 Jira Issues & Cross-Cutting Improvement Proposals

The following draft issues are structured for filing in HL7 Jira (and companion reference-tooling repositories). They separate **spec-specific FHIR R6 tickets**, **IPS IG tickets**, and **cross-cutting ecosystem proposals** where multiple Work Groups and toolchains need to align.

---

### 5.1 FHIR R6 Core Specification (`signatures.html` — Security WG)

#### Draft Jira 1: Resolve `Signature` vs. `Provenance` Duplication Contradiction & Dual-Coded `Provenance.agent.type`
- **Specification:** FHIR Core (R6 — `6.0.0-snapshot1`)
- **Work Group:** Security
- **Issue Type:** Change Request
- **Artifact / Page:** `signatures.html` (§6.1.2.2.6 *JWS/JSON Signatures*, §6.1.2.2.8 *Digital Signatures in Provenance Resources*)
- **Summary:** Resolve contradiction between §6.1.2.2.6 (`Signature.type` SHALL match `srCms`) and §6.1.2.2.8 (SHOULD NOT duplicate on `Signature`), and define agreement rules for dual-coded `Provenance.agent.type`
- **Description:**
  - §6.1.2.2.6 states *"The `Signature.type` SHALL come from ASTM E1762-95(2013). The `Signature.type` SHALL contain the same values as the `srCms` element"*, and says `Signature.who` and `Signature.when` SHOULD be populated.
  - §6.1.2.2.8 directly contradicts this by stating *"The Signature elements `type`, `when`, `who`, and `onBehalfOf` duplicate the Provenance elements `agent.type`, `occurredDateTime`, `agent.who`, and `agent.onBehalfOf` and SHOULD not be used. If they are present, they SHALL agree with the values in the Provenance resource."*
  - During Connectathon testing between `ips-r6-signing` and HealthIntersections FHIRsmith (`ips/signatures.js`), two concrete interop failures resulted:
    1. To satisfy R4 IPS's extensible binding on `Provenance.agent.type` (`provenance-participant-type`), FHIRsmith places **two codings** in `Provenance.agent[0].type.coding` (`[ASTM 1.2.840.10065.1.12.1.14, provenance-participant-type#custodian]`), while placing only the ASTM coding in `Signature.type`. A verifier enforcing strict set equality between `Signature.type` and `Provenance.agent.type` rejected FHIRsmith's signed Bundle.
    2. Conversely, when an R6-strict signer omits `Signature.type` and `Signature.when` per §6.1.2.2.8, FHIRsmith's verifier never falls back to `Provenance.agent.type` / `Provenance.occurredDateTime`, silently skipping `srCms` and `sigT` agreement checks.
- **Proposed Resolution:**
  1. Reconcile §6.1.2.2.6 with §6.1.2.2.8 by changing §6.1.2.2.6 to reference the effective metadata (`Signature.type` if present, otherwise `Provenance.agent.type`; similarly for `when`/`occurredDateTime` and `who`/`agent.who`), removing the unconditional SHALL/SHOULD requiring duplication inside `Provenance.signature`.
  2. Explicitly state in §6.1.2.2.8 that **"agreement" between `Signature.type`, `Provenance.agent.type`, and `srCms` is evaluated on the ASTM E1762-95(2013) signature-purpose codings**: `Provenance.agent.type.coding` MAY include additional participant-role codings (e.g., from `provenance-participant-type` such as `author`, `verifier`, `custodian`) without violating agreement.
  3. Explicitly state that verifiers SHALL cross-check `srCms`, `sigT`, and signer identity against `Provenance` elements whenever the corresponding `Signature` elements are omitted.

---

#### Draft Jira 2: Resolve Impossible Requirement Combining JWS Compact Serialization with JAdES-B-T / JAdES-B-LTA
- **Specification:** FHIR Core (R6 — `6.0.0-snapshot1`)
- **Work Group:** Security
- **Issue Type:** Technical Correction / Change Request
- **Artifact / Page:** `signatures.html` (§6.1.2.2.6 *JWS/JSON Signatures*)
- **Summary:** JWS Compact Serialization cannot carry `etsiU` unprotected headers required by JAdES-B-T and JAdES-B-LTA
- **Description:**
  - §6.1.2.2.6 bullet 1 requires: *"The `Signature.data` is base64 encoded **compact serialization** JWS-Signature as specified in RFC 7515."*
  - §6.1.2.2.6 bullets 9–10 state the Signature MAY conform to **JAdES-B-T** and SHOULD conform to **JAdES-B-LTA** (ETSI TS 119 182-1) for timestamps and revocation data.
  - Per ETSI TS 119 182-1 §3.1 and §5.2, JAdES-B-T (`sigTst`), JAdES-B-LT (`xVals`/`rVals`), and JAdES-B-LTA (`arcTst`) **require** JWS JSON Serialization (Flattened or General) because these attributes live in the **unprotected header (`etsiU`)**. JWS Compact Serialization has no unprotected header, making JAdES-B-T and JAdES-B-LTA structurally impossible under bullet 1 (only **JAdES-B-B** is achievable in Compact Serialization).
- **Proposed Resolution:**
  Choose one of two clean paths (Option A preferred):
  - **Option A:** Allow `Signature.sigFormat = "application/jose+json"` (Flattened JWS JSON Serialization, detached with empty `"payload": ""`) when JAdES-B-T / B-LT / B-LTA (`etsiU`) is required, while keeping `application/jose` (Compact Serialization) scoped explicitly to **JAdES-B-B**.
  - **Option B:** Scope §6.1.2.2.6 Compact JWS strictly to JAdES-B-B (`sigT`, `srCms`, `x5c`) and specify long-term timestamping via a separate counter-signing `Provenance` (`ASTM 1.2.840.10065.1.12.1.18` *Timestamp Signature*) or enveloping JAdES-B-LTA outside the Bundle.

---

#### Draft Jira 3: Specify Interoperable JWS Protected Header Rules (`srCms` URN, `crit`, `b64`, `sigT` Tolerance, `Ed25519`, and `kid`-Only `who` Binding)
- **Specification:** FHIR Core (R6 — `6.0.0-snapshot1`)
- **Work Group:** Security
- **Issue Type:** Change Request
- **Artifact / Page:** `signatures.html` (§6.1.2.2.6 *JWS/JSON Signatures*, §6.1.2.3.1 *JWS Example*)
- **Summary:** Underspecified JWS protected header rules (`srCms` `urn:oid:` prefix, `crit`, `b64`, `sigT` tolerance, `Ed25519`, and `kid`-only non-X.509 `who` binding) cause verifier divergence
- **Description:**
  Connectathon testing surfaced six concrete JWS header ambiguities not specified in normative prose:
  1. **`srCms.commId.id` format:** FHIR `Signature.type.code` carries bare OIDs (`1.2.840.10065.1.12.1.1`), whereas the §6.1.2.3.1 example and FHIRsmith emit `urn:oid:1.2.840.10065.1.12.1.1` in `srCms[].commId.id`. The normative bullet does not specify the `urn:oid:` mapping.
  2. **`crit` header (RFC 7515 §4.1.11):** JAdES requires `crit: ["sigT", "srCms"]`, while the R6 worked example omits `crit`. Specifying which header extensions FHIR verifiers MUST understand if listed in `crit` (`sigT`, `srCms`, `canon`) prevents compliant RFC 7515 libraries from rejecting valid JAdES signatures.
  3. **`b64: false` (RFC 7797) and `alg` safety:** `signatures.html` does not explicitly forbid `b64: false` (unencoded detached payload) or symmetric/none algorithms (`alg: "none"`, `HS256`), nor note RFC 9864 (`Ed25519` over deprecated `EdDSA`).
  4. **`sigT` vs. `Signature.when` / `Provenance.occurredDateTime` equality:** Does "SHALL agree" require identical strings, exact millisecond epoch equality, or a small tolerance (HL7 core validator and FHIRsmith both use ±2000ms)?
  5. **`kid`-only (raw JWK) signatures vs. X.509 `who` rule:** §6.1.2.2.6 allows `kid` without `x5c` (as FHIRsmith uses with raw JWKs), yet unconditionally requires `who` to match an identifier *"found in the X509 certificate"*. When no X.509 certificate exists, this rule cannot be evaluated.
  6. **Key discovery & SSRF guidance:** `signatures.html` gives no guidance on how `kid` keys are discovered or the SSRF risk of fetching arbitrary URLs (`jku`, `x5u`, or `who.identifier.value` permalinks) inside automated verifiers.
- **Proposed Resolution:**
  Add explicit normative bullets in §6.1.2.2.6:
  - `srCms[].commId.id` SHALL encode ASTM OIDs as `urn:oid:<oid>` (and verifiers SHALL match all `srCms` entries, not only index 0).
  - JWS signatures SHALL use base64url-encoded payloads (`b64: false` SHALL NOT be used) and asymmetric algorithms (`alg` SHALL NOT be `none` or `HS*`); enforce key-curve/parameter-set `alg` consistency and recommend **`ES384` (ECDSA P-384)** as the preferred interim classical default plus **`ML-DSA-65` / `ML-DSA-87` (RFC 9964, `kty: "AKP"`)** for post-quantum clinical durability (retaining legacy `ES256`/`RS256`/`PS256`/`Ed25519` verification during migration while warning against ECDSA P-256 CA trust anchors ahead of Chrome 164+/Edge's 2027-03-15 cutoff).
  - Verifiers SHALL enforce RFC 7515 `crit` processing and recognize `sigT`, `srCms`, and `canon` if present in `crit`.
  - Define timestamp agreement on UTC instant value (recommending UTC `YYYY-MM-DDTHH:MM:SSZ` emission and permitting a small tolerance such as ±2 seconds when comparing `sigT`, `when`, and `occurredDateTime`).
  - Scope the X.509 Subject DN / SAN matching requirement on `who` to signatures backed by an X.509 certificate (`x5c` or cert-backed `kid`), and add a Security Note warning verifiers NOT to dereference untrusted URLs (`x5u`, `jku`, `who.identifier.value`) without an explicit host allowlist (SSRF prevention).

---

#### Draft Jira 4: Clarify Canonicalization & Multi-Target Edge Cases (`Bundle.meta` Typo, Legacy `Bundle.signature`, `#narrative`, `#data`, `#` Digital-Only Stripping, RFC 8785 Decimals)
- **Specification:** FHIR Core (R6 — `6.0.0-snapshot1`)
- **Work Group:** Security (with FHIR Infrastructure review)
- **Issue Type:** Change Request
- **Artifact / Page:** `signatures.html` (§6.1.2.2.1, §6.1.2.2.4 *Canonicalization Variants*, §6.1.2.2.9 *Signing Bundles*)
- **Summary:** Fix `#document` `Bundle.metadata` typo and clarify legacy `Bundle.signature`, `#narrative`, `#data`, `#` self-signing, and RFC 8785 decimal rules
- **Description:**
  1. **Typo in `#document` (§6.1.2.2.4):** Reads *"The Document `Bundle.id` and `Bundle.metadata` on the root Bundle are omitted"*. FHIR has `Bundle.meta`, not `Bundle.metadata`.
  2. **Legacy R4 `Bundle.signature` in `#document`:** Real-world R4 IPS documents (e.g., HealthIntersections `Bundle/6`, which carries an `image/png` `Bundle.signature`) fail cryptographic interop when one implementation strips `Bundle.signature` (FHIRsmith) and another preserves it (`ips-r6-signing`), because R6 removed `Bundle.signature` and says nothing about it.
  3. **Self-contradiction in `#narrative` (§6.1.2.2.4):** The table warns *"NOTE: any bundle entries are removed"*, while the next paragraph states *"the `Bundle.entry`, `.resource` and `Composition.text` nodes needed to reach those elements would be retained"*. It is also unspecified whether `resourceType` is retained alongside `Resource.id` and `Narrative`.
  4. **Implementer trap in `#data` / `#static`:** Stripping "Narrative elements" can easily be misimplemented as stripping any JSON property named `"text"`, which corrupts `CodeableConcept.text`, `Annotation.text`, and `Questionnaire.item.text`.
  5. **`#` self-signing digital-signature filter (§6.1.2.2.9):** FHIRsmith mistakenly ran `delete p.signature` (stripping accompanying `image/png` signatures), allowing forged graphical signatures to pass verification. The spec should clearly state which `sigFormat` values (or criteria) count as digital signatures and confirm that an empty `Provenance.signature` array MUST be omitted from JSON (not serialized as `[]`).
  6. **Counter-signing multi-target element shape (§6.1.2.2.9):** Clarify explicitly that for `target: ["#/", "<prov1-fullUrl>"]`, the JSON array contains `[strippedBundle, prov1Resource]` (the `entry.resource` with its `signature` intact — NOT the `Bundle.entry` wrapper) and that `#document` strips `id`/`meta` only on the root `Bundle`, not on counter-signed `Provenance` resources.
  7. **RFC 8785 decimal precision:** Add an explicit note that RFC 8785 normalizes JSON numbers via IEEE-754 (e.g., `70.50` → `70.5`), so non-JS FHIR serializers (Java/Python `BigDecimal`) MUST normalize decimals per RFC 8785 §3.2.2.3 during canonicalization.
- **Proposed Resolution:**
  Apply all seven clarifications to §6.1.2.2.1, §6.1.2.2.4, and §6.1.2.2.9.

---

#### Draft Jira 5: Editorial Cleanup & Working Embedded-Provenance Examples on `signatures.html`
- **Specification:** FHIR Core (R6 — `6.0.0-snapshot1`)
- **Work Group:** Security
- **Issue Type:** Technical Correction
- **Artifact / Page:** `signatures.html` (§6.1.2.1.4, §6.1.2.2, §6.1.2.2.9, §6.1.2.3)
- **Summary:** Quote `targetFormat` canonicalization per RFC 9110, remove stale `where id is the id of the Bundle` prose, fix `ST=Michigan`/`Missouri`, and update §6.1.2.3 worked examples to valid `#/` Provenance + counter-signature
- **Description:**
  - §6.1.2.2 shows unquoted `"targetFormat": "application/fhir+json;canonicalization=http://..."`, whereas RFC 9110 / RFC 2045 require quotes around parameter values containing `:` or `/` (`canonicalization="http://..."`). FHIRsmith emits quoted and accepts both.
  - §6.1.2.2.9 reads *"a `reference` value of exactly `#/` where id is the id of the Bundle"* — leftover text from before `FHIR-52810`.
  - §6.1.2.1.4 prose says `ST=Michigan`, whereas the worked example JSON & certificate use `ST=Missouri`.
  - §6.1.2.3's worked examples still use `"target": [{ "reference": "Bundle/signed" }]` (marked invalid) and the removed `Bundle.signature` element.
- **Proposed Resolution:**
  1. Quote `canonicalization="..."` in §6.1.2.2 and §6.1.2.3 examples (noting verifiers SHOULD accept unquoted for tolerance).
  2. Delete *"where id is the id of the Bundle"* in §6.1.2.2.9 and fix `ST=Michigan` → `ST=Missouri`.
  3. Replace §6.1.2.3 with two verified, normative worked examples: (a) an embedded `Provenance` signing a Document Bundle (`target: ["#/", "#"]`, `json#document`, `ES256` or `RS256`), and (b) a counter-signing `Provenance` (`target: ["#/", "urn:uuid:<prov1>"]`).

---

### 5.2 HL7 International Patient Summary IG (`hl7.fhir.uv.ips` — Patient Care WG)

#### Draft Jira 6: Add Digital Signature Guidance & Optional Signing `Provenance` Slice to IPS IG (Relates to `FHIR-40610`)
- **Specification:** HL7 IPS IG (`hl7.fhir.uv.ips`, currently v2.0.1 STU 2)
- **Work Group:** Patient Care (coordinating with Security WG)
- **Issue Type:** Change Request
- **Artifact / Page:** `StructureDefinition-Bundle-uv-ips`, `Privacy-and-Security-Considerations.html`, `Known-Issues-and-Future-Development.html`
- **Summary:** Document how to digitally sign an IPS Document Bundle using FHIR R6 embedded `Provenance`, including R4 compatibility rules and the `Bundle.meta.security` High Water Mark trade-off
- **Description:**
  - IPS v2.0.1 currently contains no guidance on digitally signing an IPS Document Bundle (open issue `FHIR-40610` tracks Provenance exploration), yet multiple real-world implementers (including HealthIntersections FHIRsmith and Connectathon participants) are already applying FHIR R6 embedded `Provenance` signatures to R4 IPS Bundles.
  - Without explicit IPS guidance, implementers face four recurring questions:
    1. Whether to use R4 `Bundle.signature` vs. R6 embedded `Provenance` (`target: ["#/" ]`).
    2. How `Composition.attester` and `Composition.author` (human-curated vs. `Device`-generated `$summary`) relate to signing `Provenance` and counter-signatures (noting `Composition.attester` cannot be edited after the first signature without breaking it).
    3. Which ASTM E1762-95(2013) signature purpose codes + `provenance-participant-type` roles apply to human authors (`1.2.840.10065.1.12.1.1` + `author`), reviewing clinicians (`1.2.840.10065.1.12.1.13` / `.5` / `.6` + `verifier`), and automated `$summary` servers (`1.2.840.10065.1.12.1.14` + `custodian`).
    4. **Security trade-off with IPS High Water Mark:** IPS's *Privacy and Security Considerations* page recommends placing High Water Mark confidentiality and DS4P refrain tags on `Bundle.meta.security`, **but** `json#document` omits `Bundle.meta`, leaving `Bundle.meta.security` unsigned and vulnerable to silent downgrade (`R` → `N`).
- **Proposed Resolution:**
  1. Add a **Digital Signatures** guidance section to the IPS IG recommending the FHIR R6 embedded `Provenance` pattern (`target: ["#/" ]`, `json#document`, detached compact JWS), with an explicit R4 compatibility profile (`Provenance.recorded`, dual-coded `Provenance.agent.type`, matching `Signature.type/when/who`).
  2. Add an optional `entry:signing-provenance` (`0..*`) slice to `Bundle-uv-ips` (while keeping entry slicing open) so validators and implementers recognize signing `Provenance` entries as first-class IPS document citizens.
  3. Add a prominent security callout in `Privacy-and-Security-Considerations.html` explaining the `json#document` vs. `Bundle.meta.security` High Water Mark trade-off (and recommending full `json` canonicalization with `/Binary` or enveloping transport — or a future security-label-preserving canonicalization — when High Water Mark integrity is mandatory).

---

#### Draft Jira 7: Published Multilingual `/en/` IPS Example JSON Artifacts Strip `Narrative.div`
- **Specification:** HL7 IPS IG (`hl7.fhir.uv.ips`, v2.0.1 STU 2)
- **Work Group:** Patient Care (with IG Publisher / FHIR Infrastructure)
- **Issue Type:** Technical Correction
- **Artifact / Page:** `https://hl7.org/fhir/uv/ips/en/Bundle-IPS-examples-Bundle-01.json` (and `en/Bundle-bundle-minimal.json`)
- **Summary:** `/en/` example JSON bundles omit mandatory `Narrative.div` (`"text": { "status": "generated" }`), breaking narrative validation and signature testing
- **Description:**
  - The IPS IG redirects browsers from `/ips/` to `/ips/en/`. Downloading `https://hl7.org/fhir/uv/ips/en/Bundle-IPS-examples-Bundle-01.json` yields invalid FHIR `Narrative` objects (`"text": { "status": "generated" }` with `"div"` completely stripped — `div` is `1..1` in FHIR `Narrative`), whereas the root URL `https://hl7.org/fhir/uv/ips/Bundle-IPS-examples-Bundle-01.json` retains full XHTML narratives.
- **Proposed Resolution:**
  Ensure the multilingual IG Publisher build preserves `Narrative.div` in `/en/*.json` example downloads (or redirects example JSON links to the canonical root JSON files).

---

### 5.3 Cross-Cutting Ecosystem & Tooling Issues (Multi-WG)

These issues span **multiple specifications and reference implementations** and cannot be solved cleanly by a single IG in isolation:

#### Cross-Cutting Proposal 1: Official "R4 IG + R6 Embedded Signature" Backport Profile & Validator Support
- **Affected Specs / Groups:** FHIR Infrastructure WG + Security WG + Patient Care (IPS) + Core Validator (`org.hl7.fhir.core`)
- **Problem:** Nearly all production FHIR ecosystems (IPS v2.0.1, US Core, AU Core, EU IPS, WHO GDHCN) remain on **FHIR R4**, while the normative Bundle signing mechanism (`Provenance` with `target.reference = "#/"`, removal of `Bundle.signature`) is defined only in **FHIR R6**. Today, R4 FHIR validators reject `#/` as an unresolved contained reference, R4 `documents.html` does not explicitly exempt Bundle-targeting `Provenance` from graph-connectivity checks, and implementers must guess how to bridge R4's mandatory `Provenance.recorded`, `Signature.type/when/who`, extensible `Provenance.agent.type`, and legacy `Bundle.signature`.
- **Proposed Change:**
  1. Publish a short, normative **Cross-Version Backport Guidance** subsection in `signatures.html` (or the HL7 Cross-Version Extensions/Backport guide) blessed for R4/R5 IGs adopting R6 embedded `Provenance` signatures — standardizing: (a) `target.reference = "#/"`, (b) `Provenance.recorded` = signing instant, (c) dual-coded `Provenance.agent.type` (`ASTM + provenance-participant-type`), (d) matching `Signature.type/when/who`, and (e) explicit handling of legacy R4 `Bundle.signature`.
  2. Update `org.hl7.fhir.core` so the R4/R5 validator recognizes `Provenance.target.reference = "#/"` and `"#"` without flagging unresolved contained-reference or disconnected-document-graph errors.

#### Cross-Cutting Proposal 2: Protecting `Bundle.meta.security` (High Water Mark / DS4P) Without Breaking Server Mobility
- **Affected Specs / Groups:** Security WG (Signatures + DS4P / Security Labels) + FHIR Infrastructure WG + IPS IG
- **Problem:** Today, implementers face a binary choice:
  - `json#document` omits ALL of `Bundle.id` and `Bundle.meta` → portable across RESTful `/Bundle` servers, **but leaves `Bundle.meta.security` (confidentiality/obligation/refrain High Water Mark) and `Bundle.meta.profile` unsigned**.
  - Full `json` signs `Bundle.meta.security` → **but breaks immediately on `POST /Bundle`** because servers assign `Bundle.id`, `Bundle.meta.versionId`, and `Bundle.meta.lastUpdated` (which is why FHIRsmith flatly rejects non-`#document` canonicalizations).
- **Proposed Change:**
  Evaluate defining a canonicalization variant (e.g., `http://hl7.org/fhir/canonicalization/json#document-labeled` or revising `#document` guidance) that strips only server-managed transport metadata (`Bundle.id`, `Bundle.meta.versionId`, `Bundle.meta.lastUpdated`, `Bundle.meta.source`) while **preserving** `Bundle.meta.security` and `Bundle.meta.profile` — allowing RESTful storage mobility **without** exposing DS4P / IPS High Water Mark labels to tampering.

#### Cross-Cutting Proposal 3: Standardized Packaging for Unattested / Post-Signing Patient Annotations on Signed IPS Documents
- **Affected Specs / Groups:** Patient Care WG (IPS) + Security WG + SMART Health Links (SHL)
- **Problem:** FHIRsmith's `patient-notes=true&system-sign=true` feature illustrates a genuine clinical need: letting a patient attach personal comments to a clinician-signed or server-signed IPS without invalidating the clinical signature. However, mutating `Composition.section` after signing and relying on a server-specific rule to strip `LOINC 51855-5` before verification **breaks every standard R6 signature verifier**.
- **Proposed Change:**
  Define an interoperable pattern for attaching patient comments alongside a signed IPS without mutating the signed Bundle — e.g.:
  - Carrying patient notes as a separate entry/file in a **SMART Health Link (SHL)** manifest or ZIP container alongside the unmodified signed IPS `Bundle`, OR
  - Wrapping the signed IPS or attaching a separate patient-authored `DocumentReference`/`Composition` referencing the signed IPS `Bundle.identifier`, rather than injecting sections inside the signed `Composition`.

#### Cross-Cutting Proposal 4: Reference Tooling Alignment (`org.hl7.fhir.core` + `FHIRsmith`) & Official HL7 Conformance Test Vector Suite
- **Affected Repos / Groups:** `hapifhir/org.hl7.fhir.core`, `HealthIntersections/FHIRsmith`, Security WG / FHIR Infrastructure WG
- **Problem:** Even when two teams read the same spec carefully, subtle bugs linger silently until live Connectathon testing:
  - `org.hl7.fhir.core` (`BundleValidator` / `PublisherSigner`) currently leaves `{ "fullUrl": "..." }` stubs in `Bundle.entry[]` when stripping signing Provenances (instead of removing the entire `entry`), and lacks counter-signature & `Ed25519` support — breaking interop with both FHIRsmith and `ips-r6-signing`.
  - `FHIRsmith` (`ips/signatures.js`) currently strips non-digital `image/png` signatures during `#` self-signing (line 239), skips `srCms`/`sigT` checks in `r6-strict` mode when `Signature.type`/`when` are omitted (lines 518–540), checks only `srCms[0]`, and omits X.509 `who`/validity checks on `x5c`.
- **Proposed Change:**
  1. Fix the entry-removal stub bug + add counter-signing & `Ed25519` in `org.hl7.fhir.core`.
  2. Fix the `#` digital-only filter, `r6-strict` fallback checks, multi-`srCms`, and `x5c` `who`/validity checks in `FHIRsmith`.
  3. Publish an **official HL7 FHIR R6 Digital Signature Conformance Test Vector Suite** (JSON files + test keys/certs) covering: (1) single `#/` signature (`r4-compat` and `r6-strict`), (2) `#` self-signing with accompanying `image/png`, (3) counter-signing `["#/", prov1FullUrl]`, (4) dual-coded `Provenance.agent.type`, (5) `ES384`/`ML-DSA-65`/`RS256`/`ES256`/`Ed25519`, (6) `crit` header positive/negative cases, (7) decimal normalization (`70.50`), and (8) tamper-detection negative vectors.

#### Cross-Cutting Proposal 5: Post-Quantum & P-256 Migration Roadmap for Healthcare Signatures (FHIR R6, IPS, SMART Health Cards / VHL)
- **Affected Specs / Groups:** HL7 Security WG + Patient Care WG (IPS) + SMART Health Cards / Links + WHO GDHCN (Verifiable Health Links)
- **Problem:** Dec 2–5, 2026 advisories — NSA/CISA/ONCD `PP-26-4956` (*Immediate Actions to Push Toward Post-Quantum*, Dec 2) accelerating CNSA 2.0 (`ML-KEM`, `ML-DSA`) and naming **P-384 / P-521** interim while **omitting P-256 and Ed25519**; NIST (Dec 3) announcing an accelerated deprecation timeline faster than Oct 27 NIST IR 8547; and Chrome 164+ / Edge (Dec 3–5) setting a **March 15, 2027** cutoff to distrust ECDSA P-256 CA chains — collide directly with 7–30+ year medical record retention. Today FHIRsmith defaults to `EC-P256`, FHIR R6 `signatures.html` omits RFC 9964 (`ML-DSA-44`/`65`/`87` + `AKP` JWK), and **SMART Health Cards & WHO GDHCN VHL hardcode `ES256` (P-256)**.
- **Proposed Change:**
  1. **Immediate classical baseline (`ES384` / P-384):** Shift new FHIR R6 and IPS signing keys and PKI hierarchies to P-384 (`ES384`: 462-char `kid`-only detached JWS vs. 420-char `ES256`) and prohibit new ECDSA P-256 CA roots ahead of 2027-03-15.
  2. **Post-quantum profiling & archive counter-signing (`ML-DSA-65` / RFC 9964):** Profile IETF RFC 9964 `ML-DSA-65` and `ML-DSA-87` (`kty: "AKP"`) in FHIR R6 and IPS IG, and endorse FHIR R6 multi-target counter-signing (`["#/", prov1FullUrl]`) as a non-destructive PQC archive notary path over legacy `ES256` bundles (verified over FHIRsmith `Bundle/15`: 3,309 B raw sig, 4,752-char detached JWS, 6,336-char `Signature.data`).
  3. **Algorithm agility in SMART Health Cards & WHO GDHCN VHL:** Un-hardcode `ES256` to permit `ES384` immediately and support `ML-DSA-65` for SMART Health Links (SHL) and non-QR payloads.

