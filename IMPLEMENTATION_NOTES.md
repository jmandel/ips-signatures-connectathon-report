# Implementation Notes: Signing an HL7 IPS Document Using FHIR R6 Digital Signatures

This document analyzes how to digitally sign an **HL7 International Patient Summary (IPS)** FHIR Document Bundle using the **FHIR R6 Digital Signatures** specification, documents every specification ambiguity, contradiction, and edge case encountered, and records the engineering decisions made to get an end-to-end Bun + TypeScript reference implementation working.

---

## 1. Specifications Analyzed

| Specification | Version / URL | Key Relevance |
| --- | --- | --- |
| **FHIR R6 Digital Signatures** | CI Build (`6.0.0-snapshot1`) — `https://build.fhir.org/signatures.html` | Defines embedded signing `Provenance` entries, `#/` and `#` targets, RFC 8785 JSON canonicalization variants, detached compact JWS, JAdES header properties, and counter-signing. |
| **FHIR R6 Documents & Bundle** | CI Build (`6.0.0-snapshot1`) — `https://build.fhir.org/documents.html`, `bundle.profile.json`, `provenance.profile.json`, `signature.profile.json` | Removes `Bundle.signature`; explicitly permits Bundle-targeting `Provenance` entries in Document Bundles (§3.4.1); relaxes `Provenance.recorded` and `Signature.type`/`when`/`who` to `0..*` / `0..1`. |
| **HL7 IPS Implementation Guide** | v2.0.1 STU 2 (based on **FHIR R4 4.0.1**) — `https://hl7.org/fhir/uv/ips/` | Defines `Bundle-uv-ips` (`type = document`, open `Bundle.entry` slicing, `bdl-ips-1`), `Composition-uv-ips` (Must Support `author`, `attester`, `custodian`, narrative sections), and Privacy & Security Considerations (High Water Mark in `Bundle.meta.security`). Does **not** yet specify digital signatures or a `Provenance` profile (tracked under `FHIR-40610`). |
| **RFC 8785 (JCS)** | JSON Canonicalization Scheme | Normative JSON canonicalization algorithm for FHIR R6 JSON signatures. |
| **RFC 7515 (JWS)** & **ETSI TS 119 182-1 (JAdES)** | Detached Compact JWS (Appendix F) + JAdES-B-B / B-T / B-LTA | Referenced by FHIR R6 §6.1.2.2.6 for JWS format and header properties (`srCms`, `sigT`, `x5c`). |

---

## 2. How Signing an IPS Document Works Under FHIR R6

1. **Start with a conformant IPS Document Bundle (`Bundle-uv-ips`)**:
   - `Bundle.type = "document"`, `Bundle.identifier` (1..1), `Bundle.timestamp` (1..1).
   - `Bundle.entry[0]` is the IPS `Composition` (no additional Compositions per `bdl-ips-1`), followed by the `Patient`, `Practitioner`/`Organization`, and clinical section entries.
   - `Bundle-uv-ips` defines `Bundle.entry` slicing with `rules: "open"`, so adding one or more `Provenance` entries does **not** violate `Bundle-uv-ips` entry slicing.
2. **Create an embedded signing `Provenance` entry in `Bundle.entry`** (replacing the removed `Bundle.signature` from R4/R5):
   - Set `Provenance.target` to include `{ "reference": "#/" }` (meaning "the enclosing Bundle itself").
   - Optionally include `{ "reference": "#" }` to also self-sign the `Provenance` resource metadata (minus digital signatures), and/or another signing Provenance's `fullUrl` to **counter-sign** an earlier signature.
   - Populate `Provenance.occurredDateTime`, `Provenance.agent[0].type` (ASTM E1762-95(2013) signature purpose), `Provenance.agent[0].who` (referencing the signing Practitioner/Organization and matching the X.509 certificate), and optional `onBehalfOf`.
3. **Construct the canonical payload**:
   - For `#/`: clone the Bundle and remove **all** embedded signing `Provenance` entries (every entry whose `resourceType === "Provenance"` and whose `target` includes `"#/"`).
   - For `#`: clone the current `Provenance` and remove digital `Signature` items from `Provenance.signature` (removing `signature` entirely if empty).
   - For a counter-signed `fullUrl`: select that entry's `resource` (keeping its `Provenance.signature` intact!).
   - Apply the chosen FHIR R6 canonicalization transform (default for IPS: `http://hl7.org/fhir/canonicalization/json#document`, which strips root `Bundle.id` and `Bundle.meta`).
   - If `Provenance.target` has 1 element, serialize that single resource with **RFC 8785 (JCS)**. If multiple targets exist, wrap them in a JSON array preserving `Provenance.target` order and serialize the array with RFC 8785 (JCS).
4. **Create a detached compact JWS & double-encode into `Signature.data`**:
   - Construct the JWS protected header (`typ: "JOSE"`, `alg`, `sigT`, `srCms`, `canon`, `x5c` and/or `kid`).
   - Compute `signingInput = base64url(header) + "." + base64url(canonicalPayload)` and sign it.
   - Emit detached compact JWS (`RFC 7515 Appendix F`): `<base64url(header)>..<base64url(sig)>` (empty middle payload segment!).
   - Base64-encode that compact JWS ASCII string into `Provenance.signature[0].data` (double-encoding is explicitly required by R6 §6.1.2.2.6).
   - Set `sigFormat: "application/jose"` and `targetFormat: "application/fhir+json;canonicalization=<uri>"`.
5. **Append the `Provenance` entry to `Bundle.entry`** with a `fullUrl` (e.g. `urn:uuid:...`).

---

## 3. Ambiguities, Spec Contradictions, and Engineering Decisions

### A1. Cross-Version Mismatch: IPS IG v2.0.1 is FHIR R4, Signatures Page is FHIR R6

**The Problem:**
The current published IPS IG (`v2.0.1`, STU 2) and its CI build are both built on **FHIR R4 (`4.0.1`)**, while the new embedded-`Provenance` signing design lives in **FHIR R6 (`6.0.0-snapshot1`)**:

| Element / Rule | FHIR R4 (IPS IG v2.0.1) | FHIR R6 (`signatures.html`) |
| --- | --- | --- |
| `Bundle.signature` | Exists (`0..1`), not constrained by IPS | **Removed completely** from `Bundle` |
| `Provenance.recorded` | **Mandatory (`1..1`)** | Optional (`0..1`), omitted in R6 worked example |
| `Signature.type` | **Mandatory (`1..*`)** | Optional (`0..*`) |
| `Signature.when` | **Mandatory (`1..1`)** | Optional (`0..1`) |
| `Signature.who` | **Mandatory (`1..1`)** | Optional (`0..1`) |
| `Provenance.target.reference = "#/"` | Not defined in R4; R4 validators typically flag `#/` as an unresolved contained-resource reference | Defined by R6 §6.1.2.2.9 (FHIR-52810) to mean "the enclosing Bundle" |
| Document Bundle graph connectivity | R4 `documents.html` does not explicitly exempt Bundle-targeting `Provenance` | R6 `documents.html` §3.4.1 explicitly allows *"Any Provenance resources that have a target of the Bundle itself"* |

**Decision in this implementation:**
- We follow the **R6 embedded `Provenance` architecture** (`target: [{ reference: "#/" }]`, no `Bundle.signature`).
- We introduce a configurable `profile` option in `signIpsBundle` (`src/sign.ts`):
  - **`"r4-compat"` (default for IPS v2.0.1)**: Populates `Provenance.recorded` (satisfying R4 `1..1`) AND populates `Signature.type`, `Signature.when`, `Signature.who` (and `onBehalfOf`) identically to `Provenance` — satisfying R4 `Signature` mandatory cardinalities while remaining compliant with R6 §6.1.2.2.8 (*"If they are present, they SHALL agree with the values in the Provenance resource"*). Also links `Provenance.agent.who.reference` to an existing `Practitioner`/`Organization` `fullUrl` inside the IPS Bundle so the Bundle stays graph-connected even under R4 document rules.
  - **`"r6-strict"`**: Omits `Provenance.recorded` and omits redundant `Signature.type`/`when`/`who`/`onBehalfOf` per R6 §6.1.2.2.8's SHOULD-not-duplicate rule.
- **Unavoidable R4 validator caveat:** Using `target.reference = "#/"` is an R6 construct and will likely raise a reference-resolution error in strict R4 FHIR validators until IPS moves to R6 or validators adopt the `#/` rule. (Prior to FHIR-52810, R6 drafts used `Bundle/{id}`, which broke whenever a server reassigned `Bundle.id`!)

---

### A2. Internal Contradiction in FHIR R6 §6.1.2.2.6 vs §6.1.2.2.8 on `Signature.type` / `when` / `who`

**The Ambiguity:**
- **§6.1.2.2.6 (JWS/JSON Signatures)** states:
  - *"The `Signature.type` **SHALL** come from ASTM E1762-95(2013). The `Signature.type` **SHALL** contain the same values as the `srCms` element."*
  - *"The `Signature.who` **SHOULD** be populated..."* and *"the `Signature.when` **SHOULD** be populated..."*
- **§6.1.2.2.8 (Digital Signatures in Provenance Resources)** states:
  - *"The Signature elements `type`, `when`, `who`, and `onBehalfOf` duplicate the Provenance elements `agent.type`, `occurredDateTime`, `agent.who`, and `agent.onBehalfOf` and **SHOULD not be used**. If they are present, they **SHALL** agree with the values in the Provenance resource."*

These two subsections directly contradict each other (especially the `SHALL` on `Signature.type` in §6.1.2.2.6 vs `SHOULD not be used` in §6.1.2.2.8).

**Decision in this implementation:**
- `signIpsBundle` supports both `"r4-compat"` (populates them identically, satisfying §6.1.2.2.6's `SHALL` and §6.1.2.2.8's agreement rule) and `"r6-strict"` (omits them on `Signature` and carries them on `Provenance`, matching the R6 §6.1.2.3 worked example).
- `verifyIpsBundle` (`src/verify.ts`) accepts **both** styles: if `Signature.type`/`when`/`who` are present, it enforces strict agreement with `Provenance.agent.type` / `occurredDateTime` / `agent.who` AND with the JWS protected header (`srCms` / `sigT` / X.509 cert); if omitted on `Signature`, it falls back to the `Provenance` elements and cross-checks those against the JWS header.

---

### A3. `Provenance.agent.type` Terminology Binding Mismatch

**The Ambiguity:**
- R6 §6.1.2.2.8 equates `Signature.type` with `Provenance.agent.type`, and the R6 worked example puts ASTM E1762-95(2013) (`system: "urn:iso-astm:E1762-95:2013"`, `code: "1.2.840.10065.1.12.1.1"`) into `Provenance.agent.type`.
- However, in **FHIR R4**, `Provenance.agent.type` has an **extensible** binding to `http://hl7.org/fhir/ValueSet/provenance-agent-type` (codes like `author`, `verifier`, `attester`), whereas in **FHIR R6** it was loosened to an **example** binding (`http://hl7.org/fhir/ValueSet/participation-role-type`). An R4 validator may warn or error on ASTM OIDs in `Provenance.agent.type` if a concept in `provenance-agent-type` (like `author`) covers the same meaning.

**Decision in this implementation:**
- Follow the FHIR R6 worked example and put the ASTM E1762-95(2013) coding in `Provenance.agent.type` so that `Provenance.agent.type`, `Signature.type` (when present), and JWS `srCms` share a single authoritative code system. (An R4-only IG profile could alternatively put `provenance-agent-type#author` in `Provenance.agent.type` and ASTM in `Signature.type`, but that breaks R6 §6.1.2.2.8's agreement rule.)

---

### A4. Technical Contradiction: JWS Compact Serialization vs. JAdES-B-T / JAdES-B-LTA

**The Problem:**
FHIR R6 §6.1.2.2.6 contains two mutually incompatible rules:
1. Bullet 1: *"The `Signature.data` is base64 encoded **compact serialization** JWS-Signature as specified in RFC 7515."*
2. Bullet 10: *"The Signature **SHOULD** conform to **JAdES-B-LTA** for support of long term signatures. The JAdES-B-LTA specification adds the timestamp of the signing, inclusion of the signing certificate, and statement of revocation."*

Per **ETSI TS 119 182-1 (JAdES)**, JAdES-B-T (`sigTst`), JAdES-B-LT (`xVals`, `rVals`), and JAdES-B-LTA (`arcTst`) carry their timestamp and revocation components inside the **unprotected JWS header (`etsiU`)**, which **does not exist in JWS Compact Serialization** — JAdES requires **JWS JSON Serialization** (flattened or general) for any level above JAdES-B-B!

**Decision in this implementation:**
- Follow R6's normative compact serialization requirement (matching the R6 worked example), producing a **JAdES-B-B-aligned** detached compact JWS (`typ`, `alg`, `sigT`, `srCms`, `canon`, `x5c`).
- For real-world long-term archival of signed IPS documents (e.g., legal retention across decades), either FHIR R6 needs to allow `application/jose+json` (Flattened JWS JSON Serialization with `etsiU`), or a separate external RFC 3161 Timestamp Signature (`ASTM 1.2.840.10065.1.12.1.18`) must be applied as a counter-signing Provenance / archive mechanism.

---

### A5. JWS Protected Header Details (`typ`, `crit`, `srCms`, `sigT`, `alg`)

Several minor but interoperability-breaking details are underspecified in R6 §6.1.2.2.6:

1. **`typ`**: R6's worked example uses `"typ": "JOSE"` (uppercase), whereas ETSI JAdES TS 119 182-1 §5.1.3 recommends lowercase `"jose"` (or `"jose+json"`). **Decision:** Emit `"typ": "JOSE"` to match the R6 worked example; do not reject `"jose"` on verification.
2. **`crit` header**: JAdES requires `sigT` and `srCms` to be listed in RFC 7515 `crit` (`"crit": ["sigT", "srCms"]`), whereas R6's worked example **omits `crit`** (likely because standard JOSE libraries reject any `crit` parameter they don't natively recognize, especially FHIR's custom `canon` header). **Decision:** Omit `crit` to match the R6 worked example and avoid breaking generic JOSE verifiers.
3. **`srCms.commId.id` prefix**: FHIR `Signature.type.code` uses bare OIDs (`"1.2.840.10065.1.12.1.1"` with `system: "urn:iso-astm:E1762-95:2013"`), whereas the R6 worked example's JWS `srCms[0].commId.id` prefixes `urn:oid:` (`"urn:oid:1.2.840.10065.1.12.1.1"`). The prose says *"SHALL contain the same values"* without specifying the `urn:oid:` transform. **Decision:** Emit `urn:oid:<oid>` in `srCms` (matching the worked example) and normalize away any leading `urn:oid:` when checking agreement in `verify.ts`.
4. **`sigT` vs FHIR timestamp equality**: `Signature.when` is a FHIR `instant`, `Provenance.occurredDateTime` is a FHIR `dateTime`, and JAdES `sigT` is UTC RFC 3339. **Decision:** Emit UTC second-precision ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) for all three, and compare by parsed UTC epoch millisecond in `verify.ts` (so `+00:00` vs `Z` or `.000Z` won't cause false failures).
5. **Signing algorithm (`alg`) & Dec 2026 Post-Quantum / P-384 Upgrade**: R6 does not mandate a specific `alg` (its worked example uses `RS256`; healthcare profiles like SMART Health Cards historically defaulted to `ES256`). **Baseline decision:** Support `ES256`, `ES384`, `ES512`, `RS256`, and `PS256` (IEEE P1363 raw `r||s` ECDSA encoding per RFC 7515/7518). **Dec 7 Afternoon PQC Addendum:** Following Dec 2–5, 2026 advisories—NSA/CISA `PP-26-4956` naming P-384/P-521 interim + CNSA 2.0 `ML-DSA` while omitting P-256/Ed25519, NIST accelerating IR 8547 deprecation timelines, and Chrome 164+/Edge distrusting ECDSA P-256 CA chains starting 2027-03-15—we upgraded `generateX509Certificate()` and our demos to **`ec-p384` (`ES384`)** by default and added **IETF RFC 9964 `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`** (`kty: "AKP"` JWK + SPKI PEM) plus `Ed25519` and `RS/PS384/512`.

---

### A6. Canonicalization Choice & IPS Security/Data Trade-Offs

1. **Spec typo in `#document` (§6.1.2.2.4):** The table says *"The Document `Bundle.id` and `Bundle.metadata` on the root Bundle are omitted prior to signing."* FHIR has no `Bundle.metadata` element — this is clearly a typo for **`Bundle.meta`**. We strip root `Bundle.id` and `Bundle.meta`.
2. **Critical Trade-Off — `json#document` vs. IPS "High Water Mark" (`Bundle.meta.security`)**:
   - The IPS IG's *Privacy and Security Considerations* page defines the IPS **"High Water Mark"** confidentiality/obligation/refrain tags on `Bundle.meta.security` (e.g., `R` restricted, DS4P refrain codes), and IPS Bundles declare conformance in `Bundle.meta.profile`.
   - Using `http://hl7.org/fhir/canonicalization/json#document` omits root `Bundle.id` and `Bundle.meta` — enabling cross-server RESTful storage (`POST /Bundle` without breaking the signature), **but leaving `Bundle.meta.security` and `Bundle.meta.profile` unsigned**! An intermediary could downgrade a `R` (restricted) High Water Mark tag to `N` (normal) without invalidating a `json#document` signature (explicitly demonstrated in `test/signing.test.ts`!).
   - Using full `http://hl7.org/fhir/canonicalization/json` protects `Bundle.meta.security` and `Bundle.meta.profile`, **but** breaks if a FHIR server rewrites `Bundle.id`, `Bundle.meta.versionId`, or `Bundle.meta.lastUpdated` (so the Bundle must be stored as an immutable `Binary` or exchanged out-of-band, e.g., via SMART Health Links).
   - **Decision:** Default to **`json#document`** for IPS Document Bundles (since R6 specifically created `#document` for portable Document Bundles and preserves all clinical data and Composition narratives), while supporting all 5 JSON canonicalization URIs and recommending full **`json`** whenever `Bundle.meta.security` High Water Mark integrity is required.
3. **Why `json#data` and `json#static` are risky for IPS clinical attestation:**
   - Both strip all `Narrative` elements (`Resource.text` and `Composition.section.text`). Per FHIR Documents §3.4.1.2 and Signatures §6.1.2.1.2, the collated narrative of `Patient`, `Composition`, and `Composition.section.text` **is** the human-attested document presentation! Stripping it allows altering what a clinician sees without breaking the signature.
   - **Implementation trap in `#data` / `#static`:** A naive recursive filter stripping every JSON key named `"text"` will destroy `CodeableConcept.text`, `Annotation.text`, and `Questionnaire.item.text` (which are strings, NOT `Narrative`!). Our `src/canonicalize.ts` checks `isNarrativeObject(v)` (`{ status: string, div: string }`) before stripping `text`.
4. **Contradiction & ambiguity in `json#narrative` (§6.1.2.2.4):**
   - The table cell warns *"NOTE: any bundle entries are removed, so narrative links are likely to be broken"*, while the paragraph immediately beneath it states *"if the Narrative elements `Composition.text` or `Composition.section.text` exist, then the `Bundle.entry`, `.resource` and `Composition.text` nodes needed to reach those elements would be retained."* It is also unclear whether `resourceType` is kept alongside `Resource.id` and `Narrative`. Our implementation follows the path-retention paragraph literally (retaining `Resource.id`, `Narrative` objects, and the ancestor path needed to reach them).
5. **RFC 8785 (JCS) decimal precision vs. FHIR `decimal` trailing zeros:**
   - FHIR preserves significant trailing zeros in `decimal` (e.g., an IPS lab `Observation.valueQuantity.value` of `5.00`). RFC 8785 serializes numbers via ES2015 IEEE-754 `Number.prototype.toString()`, which normalizes `5.00` to `5`. Standard JavaScript `JSON.parse()` already produces IEEE-754 numbers, matching RFC 8785, **but** non-JS FHIR serializers (Java/Python `Decimal`) must be careful to normalize numbers to IEEE-754 JCS representation when canonicalizing or signatures will fail cross-platform verification!

---

### A7. Stale Prose & Worked Examples in FHIR R6 `signatures.html`

Reading `https://build.fhir.org/signatures.html` directly surfaced several draft artifacts still present in the CI build:
- §6.1.2.2.9 says: *"The `Provenance.target` with a `reference` value of exactly `#/` **where id is the id of the Bundle**"* — leftover text from before `FHIR-52810` changed `Bundle/{id}` to `#/`.
- §6.1.2.3's first worked example still uses `"target": [{ "reference": "Bundle/signed" }]` (flagged with a ballot note as invalid), and §6.1.2.3.1's JWS worked example still uses the removed `Bundle.signature` element.
- §6.1.2.1.4 prose quotes `ST=Michigan`, while the actual worked example JSON and X.509 certificate contain `ST=Missouri`.
- Despite those editorial bugs, the §6.1.2.3.1 JWS worked example's cryptographic test vector (`RS256` over RFC 8785 JCS) **does** verify cleanly — we included it in `fixtures/r6-worked-example.json` and cross-checked our canonicalizer + JWS verifier against it in `test/signing.test.ts`!

---

### A8. `#` Self-Signing and Counter-Signing Edge Cases (§6.1.2.2.9)

When a signing `Provenance` has multiple targets (e.g., `["#/", "#"]` for self-signing, or `["#/", "urn:uuid:<prov1>"]` for counter-signing):
1. **Stripping digital signatures from `#`**: R6 §6.1.2.2.9 says `#` signs the Provenance itself *"not including any `Provenance.signature` containing a digital signature"*.
   - **Ambiguity:** What defines a "digital signature" vs. an electronic image signature, and what happens if `Provenance.signature` becomes empty?
   - **Decision:** Identify digital signatures by `sigFormat` (`application/jose`, `application/jose+json`, `application/pkcs7-signature`, `application/xmldsig+xml`, `application/xml`) with a fallback sniff on `data`; omit the `"signature"` property completely when no non-digital signatures remain (since empty arrays `[]` are forbidden in FHIR JSON).
2. **Counter-signing payload shape**: When Provenance 2 targets `["#/", prov1FullUrl]`, §6.1.2.2.1 + §6.1.2.2.9 say the signed payload is a JSON array in `Provenance.target` order containing the stripped Bundle followed by the referenced resource (`prov1` **including** `prov1.signature`, i.e., `[strippedBundle, prov1Resource]`, not the `Bundle.entry` wrapper).
3. **Transform scope on multi-target arrays**: Under `json#document`, `#document` strips `id` and `meta` only on the root `Bundle` (`resourceType === "Bundle"`), leaving `prov1.id` / self `Provenance.id` intact.

---

### A9. Binding `Signature.who` / `Provenance.agent.who` to X.509 Certificates

**The Ambiguity:**
R6 §6.1.2.2.6 says `who` *"SHALL contain a value in either `Reference.reference` or `Reference.identifier` that matches an identifier found in the X509 certificate. e.g., the Subject Name (`SN`), or one of the Subject Alternative Names (`SAN`)"*.
- Subject DN stringification varies widely across libraries (OpenSSL top-down `/C=us/ST=...` or newline-separated vs. RFC 4514 bottom-up `OU=...,C=us`, spacing, escaping). In fact, Node/Bun's `X509Certificate.subject` is newline-separated top-down, the exact reverse of the comma-separated RFC 4514 string in the R6 worked example!
- Meanwhile, in an IPS Bundle, the signing `Practitioner` or `Organization` is typically already an entry in the Bundle (`fullUrl: "urn:uuid:..."`) with national registry identifiers (`Practitioner.identifier`).

**Decision in this implementation:**
- Put the signer's Bundle `fullUrl` (e.g., `URI:urn:uuid:1c616b24-3895-48c4-9a02-9a64110351ef`) and/or institutional OID URI in the X.509 certificate's **Subject Alternative Name (`SAN`)**, AND also populate `who.identifier.value` with the RFC 4514 Subject DN.
- During verification (`src/x509.ts#matchWhoAgainstX509`), match `who.reference` or `who.identifier.value` against: (1) any SAN entry (`URI`, `DNS`, `email`), (2) full Subject DN via order-independent RDN attribute set comparison, or (3) Subject `CN`.

---

### A10. `Signature.targetFormat` MIME Parameter Quoting

`Signature.targetFormat` is bound to MIME types (`code`), and R6 §6.1.2.2 writes:
```json
"targetFormat": "application/fhir+json;canonicalization=http://hl7.org/fhir/canonicalization/json"
```
Under strict RFC 2045 §5.1, parameter values containing `:` or `/` (`tspecials`) must be quoted (`canonicalization="http://..."`), yet FHIR R6 omits quotes.
- **Decision:** Emit unquoted `application/fhir+json;canonicalization=<uri>` to match FHIR R6 examples, and accept **both** unquoted and quoted values in `parseTargetFormat()` (`src/canonicalize.ts`).

---

### A11. IPS-Specific Workflow Considerations

1. **`Composition.attester` vs. `Provenance.signature`**:
   - IPS `Composition-uv-ips` marks `Composition.attester` (`mode`, `time`, `party`) as Must Support. `Composition.attester` is logical/clinical attestation and lives **inside** the signed Bundle.
   - Any initial `Composition.attester` entries must be populated **before** signing. A subsequent signer (e.g., custodian or reviewing physician) **cannot** add themselves to `Composition.attester` without invalidating earlier signatures — they must add a new embedded signing `Provenance` entry instead (optionally counter-signing the first Provenance).
2. **Human-curated vs. Software-assembled IPS (`$summary`)**:
   - IPS distinguishes human-authored summaries (`Practitioner`) from automated summaries (`Device` author via `$summary`). Automated `$summary` generators can sign with an organizational/device certificate using ASTM `1.2.840.10065.1.12.1.14` (*Source Signature*) or `1.2.840.10065.1.12.1.1` (*Author's Signature*); a reviewing clinician can later counter-sign with `1.2.840.10065.1.12.1.5` (*Verification Signature*) or `1.2.840.10065.1.12.1.6` (*Validation Signature*).
3. **Embedded R6 `Provenance` vs. SMART Health Cards / SMART Health Links (SHL)**:
   - FHIR R6 §6.1.2.2.5 explicitly notes SMART Health Cards as an enveloping alternative for FHIR Bundles. Embedded R6 `Provenance` signatures keep the artifact a standard, directly parseable FHIR Document `Bundle` (supporting multiple independent signatures and counter-signatures), whereas enveloping JWS/SHC wraps and compresses the whole Bundle inside a single signed token.
4. **Published IPS IG Multilingual Fixture Quirk**:
   - During development, we discovered that `https://hl7.org/fhir/uv/ips/en/Bundle-IPS-examples-Bundle-01.json` (under `/en/`) has stripped `text.div` from narratives (`{ "status": "generated" }`), whereas the root `https://hl7.org/fhir/uv/ips/Bundle-IPS-examples-Bundle-01.json` contains the complete XHTML narratives. Always fetch root example JSONs when testing narrative canonicalization!

---

## 4. Summary of Key Decisions

| Topic | Decision Made | Code Location |
| --- | --- | --- |
| Signature placement | Embedded `Provenance` in `Bundle.entry` with `target: [{ reference: "#/" }]` (no `Bundle.signature`) | `src/sign.ts` |
| R4 IPS vs. R6 schema | Default `"r4-compat"` populates `Provenance.recorded` & matching `Signature.type`/`when`/`who`; `"r6-strict"` omits them | `src/sign.ts`, `src/verify.ts` |
| Default canonicalization | `http://hl7.org/fhir/canonicalization/json#document` (all 5 JSON variants implemented) | `src/canonicalize.ts`, `src/jcs.ts` |
| JWS format & level | Detached compact JWS (`<hdr>..<sig>`), double-Base64 in `Signature.data`, JAdES-B-B-aligned header (`typ`, `alg`, `sigT`, `srCms`, `canon`, `x5c`) | `src/sign.ts`, `src/verify.ts` |
| Multi-target (`#` & counter-sign) | RFC 8785 JSON array preserving `Provenance.target` order; `#` strips digital sigs; `fullUrl` retains target's `signature` | `src/canonicalize.ts` |
| Signer identity binding | X.509 SAN URI (`urn:uuid:...`) + RFC 4514 Subject DN matching | `src/x509.ts` |
| Dependencies | Zero external runtime dependencies — pure Bun + TypeScript (`node:crypto` for ECDSA/RSA/X.509 + pure-TS RFC 8785 JCS & DER X.509v3 generator) | `src/*.ts` |

---

## 5. Connectathon Interoperability Testing & Post-Quantum Hardening (HealthIntersections FHIRsmith)

See [CONNECTATHON_REPORT.md](./CONNECTATHON_REPORT.md) for the full bidirectional interoperability test report against Grahame Grieve's live FHIRsmith server (`https://www.healthintersections.com.au/ips/general`), including exact attribution of spec ambiguities, fixes made to this codebase (`provenance-participant-type` dual coding, RFC 9110 quoted `targetFormat`, P-384 `ES384` PKI defaults, RFC 9964 `ML-DSA-44`/`65`/`87` + `AKP` JWK, `Ed25519`, `crit`/`b64:false`/`alg` security checks, async JWK permalink resolution, legacy `Bundle.signature` handling), and bugs found in FHIRsmith and `org.hl7.fhir.core`.

## 6. Running the End-to-End Examples

```bash
# Run full test suite (19 tests, 110 assertions: HL7 R6 worked example + IPS signing +
# Connectathon interop with FHIRsmith Bundle/15 & Bundle/6, P-384 ES384, & RFC 9964 ML-DSA-65 PQC)
bun test

# Run the local P-384 ES384 + RS256 dual-signed IPS demo (writes out/signed-ips-bundle.json)
bun run demo

# Run the live Connectathon round-trip against https://www.healthintersections.com.au/ips/general
# (writes out/connectathon-dual-signed-bundle-15.json)
bun run connectathon
```
