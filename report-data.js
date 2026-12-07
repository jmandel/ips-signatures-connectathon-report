// Single-source data bundle for the FHIR R6 IPS Digital Signatures Connectathon Report.
// Every URI, OID, line number, byte count, file path, and timestamp reflects the 2026-12-07 session.
(() => {
const REPO_BLOB = "https://github.com/jmandel/ips-signatures-connectathon-report/blob/main/";
const codeLink = (path, label = path, anchor = "") => ({
  label,
  path,
  url: REPO_BLOB + path + anchor,
});

window.REPORT_DATA = {
  meta: {
    title: "FHIR R6 Digital Signatures on HL7 IPS",
    subtitle:
      "Clean-room Bun + TypeScript implementation & live bidirectional Connectathon report against HealthIntersections FHIRsmith",
    date: "2026-12-07",
    author: "Josh Mandel (ips-r6-signing) ↔ Grahame Grieve (HealthIntersections FHIRsmith 1.1.3-snapshot)",
    repoUrl: "https://github.com/jmandel/ips-signatures-connectathon-report",
    pagesUrl: "https://jmandel.github.io/ips-signatures-connectathon-report/",
    liveEndpoint: "https://www.healthintersections.com.au/ips/general",
    specs: [
      {
        name: "FHIR R6 Digital Signatures",
        version: "6.0.0-snapshot1 (CI Build)",
        url: "https://build.fhir.org/signatures.html",
      },
      {
        name: "FHIR R6 Documents & Bundle",
        version: "6.0.0-snapshot1 (CI Build)",
        url: "https://build.fhir.org/documents.html",
      },
      {
        name: "HL7 International Patient Summary (IPS) IG",
        version: "v2.0.1 STU 2 (FHIR R4 4.0.1)",
        url: "https://hl7.org/fhir/uv/ips/",
      },
      {
        name: "RFC 8785 (JCS), RFC 7515 (JWS) & RFC 9964 (ML-DSA)",
        version: "Detached Compact JWS + Post-Quantum AKP + ETSI JAdES",
        url: "https://datatracker.ietf.org/doc/html/rfc9964",
      },
    ],
    kpis: [
      {
        value: "17,379 B",
        label: "First-Try Crypto Match",
        sublabel: "Byte-for-byte ES256 JWS match on live FHIRsmith Bundle/15",
      },
      {
        value: "19 / 19",
        label: "Tests Passing",
        sublabel: "110 assertions incl. P-384 ES384 & RFC 9964 ML-DSA-65 PQC",
      },
      {
        value: "21",
        label: "Findings Cataloged",
        sublabel: "8 spec gaps, 6 local fixes, 6 FHIRsmith bugs, 1 core blocker",
      },
      {
        value: "7 + 5",
        label: "Jira & WG Proposals",
        sublabel: "7 HL7 Jira tickets + 5 multi-WG ecosystem proposals",
      },
    ],
  },

  narrative: {
    executiveSummary: [
      "On 2026-12-07 we ran a clean-room interoperability experiment: build a zero-dependency Bun + TypeScript implementation of FHIR R6 Digital Signatures for R4 HL7 International Patient Summary (IPS) Document Bundles strictly from normative specs, then test it live against Grahame Grieve's HealthIntersections FHIRsmith (1.1.3-snapshot) server.",
      "The core cryptographic wire format matched byte-for-byte on the first attempt—our unmodified verifier validated FHIRsmith's live ES256 signature over 17,379 canonical bytes of Bundle/15, and FHIRsmith verified our dual-signed Bundle with zero errors. Following Dec 2–5, 2026 NSA/NIST/Chrome advisories accelerating migration off ECDSA P-256, we upgraded our X.509 PKI and demos to P-384 (ES384) and proved RFC 9964 ML-DSA-65 post-quantum counter-signing over FHIRsmith's ES256 Bundle/15—bringing the final tally to 21 attributed findings, 7 ready-to-file HL7 Jira tickets, and 5 multi-WG proposals.",
    ],

    part1Title: "Part 1 — Clean-Room Build from Specs Alone",
    part1Intro: [
      "During the initial 10-minute build we inspected zero counterparty code: we read the normative specifications, verified the R6 §6.1.2.3.1 RS256 test vector first, recorded baseline spec gaps in IMPLEMENTATION_NOTES.md, and built a pure-TypeScript signer and verifier.",
      "The defining architectural tension is a cross-version split—IPS v2.0.1 is built on FHIR R4 while embedded Provenance signing lives in FHIR R6—which we bridged via 'r4-compat' (default) and 'r6-strict' profiles across all five R6 JSON canonicalization variants (S1, CC-1).",
    ],
    part1SpecsRead: [
      {
        spec: "FHIR R6 signatures.html",
        version: "6.0.0-snapshot1",
        keyTakeaway:
          "Embedded Provenance targeting '#/' and '#', multi-target canonical arrays, detached double-Base64 JWS, and §6.1.2.3.1 RS256 vector (JIRA-5).",
        url: "https://build.fhir.org/signatures.html",
      },
      {
        spec: "FHIR R6 documents.html & Core Profiles",
        version: "6.0.0-snapshot1",
        keyTakeaway:
          "Retires Bundle.signature, exempts '#/' Provenance from Document graph-connectivity checks (§3.4.1), and relaxes R4 Signature/Provenance cardinalities.",
        url: "https://build.fhir.org/documents.html",
      },
      {
        spec: "HL7 IPS IG (Bundle-uv-ips & Security)",
        version: "v2.0.1 STU 2 (R4)",
        keyTakeaway:
          "Open Bundle.entry slicing permits Provenance entries without violating bdl-ips-1; defines Bundle.meta.security High Water Mark labels (A6, JIRA-6).",
        url: "https://hl7.org/fhir/uv/ips/",
      },
      {
        spec: "RFC 8785 (JCS), RFC 7515 (JWS), RFC 9964 & JAdES",
        version: "RFC 8785 / RFC 9964 / ETSI 119 182-1",
        keyTakeaway:
          "UTF-16 key sorting + IEEE-754 number formatting, RFC 7515 Appendix F detached compact JWS, RFC 9964 ML-DSA/AKP, and JAdES-B-B vs. B-T/B-LTA header rules (A4, S6).",
        url: "https://datatracker.ietf.org/doc/html/rfc8785",
      },
    ],
    part1Built: [
      {
        file: "src/jcs.ts",
        role: "RFC 8785 Canonicalizer",
        detail: "Pure-TS JCS serializer (UTF-16 code-unit key sorting and ES2015 IEEE-754 numbers).",
        codeLinks: [codeLink("src/jcs.ts")],
      },
      {
        file: "src/canonicalize.ts",
        role: "R6 Transforms & Target Assembly",
        detail: "All 5 JSON canonicalization variants, Narrative-safe filtering, multi-target arrays, '#' digital-only strip, and RFC 9110 targetFormat.",
        codeLinks: [codeLink("src/canonicalize.ts")],
      },
      {
        file: "src/x509.ts",
        role: "Zero-Dep X.509v3 & Identity Binding",
        detail: "Pure-TS ASN.1 DER CA + leaf cert generator (ec-p384 default, ec-p256, rsa-2048) with SAN URIs and RFC 4514 Subject DN matching.",
        codeLinks: [codeLink("src/x509.ts")],
      },
      {
        file: "src/sign.ts",
        role: "IPS Embedded Provenance Signer",
        detail: "Supports r4-compat & r6-strict, '#' self-signing, counter-signing, ES384/256/512, RS/PS256/384/512, Ed25519, and RFC 9964 ML-DSA-44/65/87.",
        codeLinks: [codeLink("src/sign.ts"), codeLink("src/types.ts")],
      },
      {
        file: "src/verify.ts",
        role: "Sync + Async Strict Verifier",
        detail: "Crypto + metadata cross-checks, crit/b64/alg hardening, AKP & EC/RSA JWK resolver, Dec 2026 P-256 advisory, and legacy Bundle.signature fallback.",
        codeLinks: [codeLink("src/verify.ts")],
      },
      {
        file: "src/demo.ts & src/connectathon-demo.ts",
        role: "Local & Live Round-Trip Runners",
        detail: "Local P-384 ES384+RS256 dual-sign demo and live HealthIntersections Bundle/15 verify → ES384 counter-sign → re-verify pipeline.",
        codeLinks: [
          codeLink("src/demo.ts"),
          codeLink("src/connectathon-demo.ts"),
          codeLink("out/signed-ips-bundle.json"),
          codeLink("out/connectathon-dual-signed-bundle-15.json"),
        ],
      },
      {
        file: "test/signing.test.ts & test/connectathon-interop.test.ts",
        role: "Automated Suite (19 tests, 110 assertions)",
        detail: "R6 official vector, IPS tamper matrix, FHIRsmith Bundle/15 & Bundle/6, SSRF guard, P-384 ES384, and RFC 9964 ML-DSA-44/65/87 PQC counter-signing.",
        codeLinks: [
          codeLink("test/signing.test.ts"),
          codeLink("test/connectathon-interop.test.ts"),
          codeLink("fixtures/r6-worked-example.json"),
        ],
      },
    ],

    part2Title: "Part 2 — Live Connectathon Against HealthIntersections FHIRsmith",
    part2Intro: [
      "At 15:36Z we pointed our unmodified clean-room verifier at live FHIRsmith, ran FHIRsmith's ips/signatures.js#verify() against our signed Bundles, audited both codebases side by side, and followed up with a post-quantum & P-384 hardening pass. Each milestone below references its canonical technical entry in Findings (S1–S6, A4, A6, M1–M6, G1–G7) and reproducible commands in the Verification Lab.",
    ],
    part2Moments: [
      {
        badge: "FIRST CONTACT",
        title: "Bundle/15: First-Try ES256 Crypto Match; Metadata Exposed (S1) & (S2)",
        story:
          "Fetching live Bundle/15 ($document?system-sign=true) proved immediate convergence on the JCS + detached JWS wire format: our unmodified verifier validated FHIRsmith's ES256 signature over all 17,379 canonical bytes on run #1, while metadata checks flagged R4 agent-type dual-coding (S1, M4) and kid-only JWK discovery (S2, M5).",
        snippetId: "bun-verify-live",
      },
      {
        badge: "BIDIRECTIONAL WIN",
        title: "FHIRsmith Passed Our Dual-Signed Bundle Out of the Box",
        story:
          "In the reverse direction, FHIRsmith's ips/signatures.js#verify() validated out/signed-ips-bundle.json ('#' self-sign + RS256 counter-sign) with 0 errors and 0 warnings on the first run—confirming identical multi-target counter-signing arrays and tolerant targetFormat parsing (S4).",
        snippetId: "repo-roundtrip",
      },
      {
        badge: "LIVE EDGE CASE",
        title: "AU Bundle/6 Broke Crypto Over a Legacy R4 Signature (S3)",
        story:
          "Scanning Bundles 1–15 uncovered Australian Bundle/6, which pairs a legacy R4 image/png Bundle.signature with a new R6 signing Provenance. Divergent handling of that retired R4 element under json#document produced our only live cryptographic hash mismatch (S3).",
        snippetId: "curl-bundle6",
      },
      {
        badge: "CODE AUDIT",
        title: "Mutual Source Audit Surfaced (G1–G7) & Hardened (M1–M3)",
        story:
          "Comparing ips/signatures.js against src/verify.ts uncovered a live '#' tamper false-positive (G1), skipped r6-strict metadata checks (G2), missing x5c identity/validity checks (G3), post-signing patient-notes mutation (G4), an org.hl7.fhir.core entry-stub blocker (G5), full-json rejection (G6), and EC-P256-first key defaults (G7)—while driving our own header, key-curve, Ed25519, and clock-skew hardening (M1–M3, S5).",
      },
      {
        badge: "CROSS-IMPL DUAL-SIGN",
        title: "Live Counter-Signed Bundle/15 Passed Both Verifiers",
        story:
          "With M1–M5 and S1–S5 landed, bun run connectathon fetched live Bundle/15, verified FHIRsmith's ES256 signature via our allowlisted JWK resolver, appended an X.509 counter-signature over ['#/', fhirsmithProvFullUrl], and passed both verifiers cleanly.",
        snippetId: "repo-roundtrip",
      },
      {
        badge: "PQC VERIFIED",
        title: "Post-Quantum Addendum: Upgraded to P-384 & Proved ML-DSA-65 Counter-Signing (S6, G7, M6)",
        story:
          "Responding to Dec 2–5, 2026 NSA (PP-26-4956), NIST, and Chrome 164+ advisories against ECDSA P-256, we upgraded our X.509 CA and leaf defaults to P-384 (ES384) and added IETF RFC 9964 ML-DSA-44/65/87 (AKP JWK)—proving live ML-DSA-65 post-quantum counter-signing (4,752-char detached JWS vs. 462-char ES384 / 420-char ES256) over FHIRsmith's ES256 Bundle/15 (CC-5).",
        snippetId: "bun-mldsa-pqc",
      },
    ],
  },

  timeline: {
    totalActiveMinutes: "~36 min active work",
    rows: [
      {
        timeUtc: "15:09:44–15:12:28Z",
        timeCst: "09:09–09:12 CST",
        duration: "2m 44s",
        phase: "Spec Research",
        activity: "Read FHIR R6 signatures.html, documents.html, R4/R6 profiles, and IPS v2.0.1 IG.",
        outcome: "Mapped R4-vs-R6 cardinality split, '#/' target, and High Water Mark trade-off (A6).",
      },
      {
        timeUtc: "15:12:28–15:13:41Z",
        timeCst: "09:12–09:13 CST",
        duration: "1m 13s",
        phase: "Spec Vector Check",
        activity: "Verified R6 signatures.html §6.1.2.3.1 RS256 JWS test vector in Bun.",
        outcome: "Confirmed RFC 8785 JCS, detached double-Base64 JWS, and RFC 4514 DN order.",
      },
      {
        timeUtc: "15:13:41–15:18:02Z",
        timeCst: "09:13–09:18 CST",
        duration: "4m 21s",
        phase: "Clean-Room Build",
        activity: "Implemented zero-dep signer, verifier, JCS, X.509, demo, and unit test suite.",
        outcome: "9/10 tests green on run #1; isolated IPS /en/ missing-div defect (JIRA-7).",
      },
      {
        timeUtc: "15:18:02–15:18:45Z",
        timeCst: "09:18–09:18 CST",
        duration: "0m 43s",
        phase: "Fixture Fix",
        activity: "Switched test fixture from /en/ JSON to root Bundle-IPS-examples-Bundle-01.json.",
        outcome: "10/10 baseline tests green (43 assertions); local dual-signed IPS verified.",
      },
      {
        timeUtc: "15:18:45–15:20:09Z",
        timeCst: "09:18–09:20 CST",
        duration: "1m 24s",
        phase: "Baseline Notes",
        activity: "Recorded 11 pre-interop spec ambiguities in IMPLEMENTATION_NOTES.md.",
        outcome: "Locked clean-room analysis (including A4, A6) before viewing FHIRsmith.",
      },
      {
        timeUtc: "15:36:05–15:37:36Z",
        timeCst: "09:36–09:37 CST",
        duration: "1m 31s",
        phase: "Live Bundle/15",
        activity: "Fetched live signed Bundle/15 and system JWK from HealthIntersections.",
        outcome: "ES256 crypto matched over 17,379 B on try #1; surfaced (S1, M4) & (S2, M5).",
      },
      {
        timeUtc: "15:37:36–15:38:18Z",
        timeCst: "09:37–09:38 CST",
        duration: "0m 42s",
        phase: "Reverse & Audit",
        activity: "Ran FHIRsmith verify() on our signed Bundles and audited ips/signatures.js.",
        outcome: "Our dual-signed Bundle passed (0 errors); uncovered (G1–G6) and (M1–M3).",
      },
      {
        timeUtc: "15:38:18–15:39:29Z",
        timeCst: "09:38–09:39 CST",
        duration: "1m 11s",
        phase: "AU Bundle/6",
        activity: "Scanned live Bundles 1–15; tested AU Bundle/6 carrying R4 Bundle.signature.",
        outcome: "Reproduced hash mismatch from undocumented Bundle.signature stripping (S3).",
      },
      {
        timeUtc: "15:39:29–15:42:50Z",
        timeCst: "09:39–09:42 CST",
        duration: "3m 21s",
        phase: "Interop Fixes",
        activity: "Shipped M1–M5 & S1–S5 fixes and ran live counter-signing round-trip.",
        outcome: "16/16 tests green (68 assertions); dual-signed Bundle/15 passed both verifiers.",
      },
      {
        timeUtc: "15:42:50–15:47:05Z",
        timeCst: "09:42–09:47 CST",
        duration: "4m 15s",
        phase: "Report & Jiras",
        activity: "Authored CONNECTATHON_REPORT.md, 7 HL7 Jira tickets, and 4 WG proposals.",
        outcome: "Vote-ready Connectathon package and reproducible verification lab complete.",
      },
      {
        timeUtc: "19:44:09–19:59:00Z",
        timeCst: "13:44–13:59 CST",
        duration: "14m 51s",
        phase: "PQC Upgrade & Report",
        activity: "Upgraded X.509/demos to P-384 (ES384), added RFC 9964 ML-DSA-44/65/87, and logged Dec 2–5 P-256 advisories (S6, G7, M6, CC-5).",
        outcome: "19/19 tests green (110 assertions); ML-DSA-65 PQC counter-sign verified over Bundle/15.",
      },
    ],
  },

  scorecard: [
    {
      scenario: "FHIRsmith live Bundle/15 ($document?system-sign=true)",
      direction: "FHIRsmith → Our Verifier",
      beforeStatus: "fail",
      beforeLabel: "FAIL (2 metadata errors; crypto PASSED)",
      afterStatus: "pass",
      afterLabel: "PASS (0 errors, 0 warnings)",
      notes: "Resolved via ASTM-scoped agent.type matching (S1, M4) + allowlisted JWK resolver (S2, M5).",
    },
    {
      scenario: "FHIRsmith live AU Bundle/6 (legacy R4 image/png Bundle.signature)",
      direction: "FHIRsmith → Our Verifier",
      beforeStatus: "fail",
      beforeLabel: "FAIL (crypto hash mismatch)",
      afterStatus: "warn",
      afterLabel: "PASS with warning",
      notes: "Retries stripped Bundle.signature with explicit warning; strict mode rejects (S3).",
    },
    {
      scenario: "Our dual-signed IPS Bundle (ES384 '#' self-sign + RS256 counter-sign)",
      direction: "Our Signer → FHIRsmith verify()",
      beforeStatus: "pass",
      beforeLabel: "PASS (0 errors, 0 warnings)",
      afterStatus: "pass",
      afterLabel: "PASS (0 errors, 0 warnings)",
      notes: "Verified out of the box; upgraded Root CA & Practitioner to P-384 ES384 (M6).",
    },
    {
      scenario: "Our r6-strict IPS Bundle (omits Signature.type/when/who)",
      direction: "Our Signer → FHIRsmith verify()",
      beforeStatus: "warn",
      beforeLabel: "PASS (skips srCms/sigT checks)",
      afterStatus: "warn",
      afterLabel: "PASS (FHIRsmith bug G2 open)",
      notes: "FHIRsmith lacks fallback to Provenance.agent.type / occurredDateTime (G2).",
    },
    {
      scenario: "Cross-impl dual-signed Bundle/15 (FHIRsmith ES256 + Our ES384 & ML-DSA-65 counter-sign)",
      direction: "Bidirectional / PQC Archive",
      beforeStatus: "na",
      beforeLabel: "Not yet tested",
      afterStatus: "pass",
      afterLabel: "PASS (ES384 bidirectional; ML-DSA-65 PQC verified)",
      notes: "ES384 verified in both toolchains; RFC 9964 ML-DSA-65 PQC counter-sign verified (M6, CC-5).",
    },
    {
      scenario: "Forged image/png appended to '#' self-signed Provenance",
      direction: "Tamper Test → FHIRsmith verify()",
      beforeStatus: "fail",
      beforeLabel: "FALSE POSITIVE in FHIRsmith",
      afterStatus: "fail",
      afterLabel: "FHIRsmith bug G1 open",
      notes: "FHIRsmith deletes entire Provenance.signature instead of digital-only filter (G1).",
    },
  ],

  findings: [
    // --- SPEC AMBIGUITIES (8: S1–S6 + A4 + A6) ---
    {
      id: "S1",
      category: "spec-ambiguity",
      categoryLabel: "Spec Ambiguity",
      severity: "high",
      title: "Dual-coded Provenance.agent.type vs. Signature.type contradiction",
      specRef: "R6 signatures.html §6.1.2.2.6 vs §6.1.2.2.8; R4 extensible binding",
      summary:
        "§6.1.2.2.6 requires Signature.type to match srCms while §6.1.2.2.8 says Signature.type/when/who SHOULD NOT be used and SHALL agree with Provenance if present. To satisfy R4's extensible binding, FHIRsmith dual-codes Provenance.agent[0].type ([ASTM 1.2.840.10065.1.12.1.14, custodian]) while placing only ASTM in Signature.type—breaking strict set-equality checks on Bundle/15.",
      resolution:
        "Compare agreement on ASTM E1762-95(2013) codings while tolerating extra provenance-participant-type role codings, and emit matching dual codes in r4-compat (JIRA-1).",
      snippetId: "curl-bundle15",
      codeLinks: [
        codeLink("src/verify.ts", "src/verify.ts:581–622", "#L581-L622"),
        codeLink("src/sign.ts", "src/sign.ts:163–179", "#L163-L179"),
        codeLink("fixtures/connectathon/fhirsmith-bundle-15-signed.json", "Bundle/15 fixture"),
      ],
    },
    {
      id: "S2",
      category: "spec-ambiguity",
      categoryLabel: "Spec Ambiguity",
      severity: "high",
      title: "No standard kid-only JWK discovery & X.509 who-binding conflict",
      specRef: "R6 signatures.html §6.1.2.2.6",
      summary:
        "§6.1.2.2.6 permits kid without x5c yet unconditionally mandates that Signature.who match an X.509 certificate identifier. FHIRsmith signs Bundle/15 with a raw P-256 JWK (no x5c) advertised via a content-negotiated permalink in who.identifier.value, while blocking automatic URL fetches to prevent SSRF.",
      resolution:
        "Scope X.509 who matching to cert-backed keys and resolve raw JWKs via verifyIpsBundleAsync() plus an opt-in, host-allowlisted createPermalinkKeyResolver() (JIRA-3).",
      snippetId: "curl-jwk",
      codeLinks: [
        codeLink("src/verify.ts", "src/verify.ts:126–150", "#L126-L150"),
        codeLink("src/verify.ts", "src/verify.ts:694–740", "#L694-L740"),
        codeLink("test/connectathon-interop.test.ts", "connectathon-interop.test.ts:86–110", "#L86-L110"),
        codeLink("fixtures/connectathon/fhirsmith-system-jwk.json", "FHIRsmith JWK"),
      ],
    },
    {
      id: "S3",
      category: "spec-ambiguity",
      categoryLabel: "Spec Ambiguity",
      severity: "high",
      title: "Undocumented legacy R4 Bundle.signature stripping under json#document",
      specRef: "R6 signatures.html §6.1.2.2.4; R4 Bundle.signature",
      summary:
        "Because R6 deleted Bundle.signature, json#document specifies omitting only Bundle.id and Bundle.meta without defining behavior on R4-migrated Bundles. On live AU Bundle/6 (carrying a 27,934-byte image/png Bundle.signature), FHIRsmith strips Bundle.signature before hashing while strict R6 keeps it—breaking verification and leaving the handwritten PNG unsigned.",
      resolution:
        "Verify strict R6 first; when Bundle.signature exists and strict verification fails, retry with Bundle.signature stripped and emit an explicit ambiguity warning (JIRA-4, CC-1).",
      snippetId: "curl-bundle6",
      codeLinks: [
        codeLink("src/canonicalize.ts", "src/canonicalize.ts:120–137", "#L120-L137"),
        codeLink("src/verify.ts", "src/verify.ts:821–854", "#L821-L854"),
        codeLink("test/connectathon-interop.test.ts", "connectathon-interop.test.ts:68–84", "#L68-L84"),
        codeLink("fixtures/connectathon/fhirsmith-bundle-6-signed.json", "Bundle/6 fixture"),
      ],
    },
    {
      id: "S4",
      category: "spec-ambiguity",
      categoryLabel: "Spec Ambiguity",
      severity: "low",
      title: "Signature.targetFormat parameter quoting (RFC 9110 vs. R6 examples)",
      specRef: "R6 signatures.html §6.1.2.2; RFC 9110 / RFC 2045 §5.1",
      summary:
        "R6 examples leave canonicalization=http://... unquoted, whereas RFC 9110 and RFC 2045 require quotes around parameter values containing ':' or '/' (as FHIRsmith emits).",
      resolution:
        "Emit RFC 9110 quoted parameters in formatTargetFormat() while accepting both quoted and unquoted forms in parseTargetFormat() (JIRA-5).",
      snippetId: "curl-bundle15",
      codeLinks: [
        codeLink("src/canonicalize.ts", "src/canonicalize.ts:19–48", "#L19-L48"),
        codeLink("test/signing.test.ts", "signing.test.ts:90–101", "#L90-L101"),
      ],
    },
    {
      id: "S5",
      category: "spec-ambiguity",
      categoryLabel: "Spec Ambiguity",
      severity: "low",
      title: "Undefined clock-skew tolerance for sigT vs. when / occurredDateTime",
      specRef: "R6 signatures.html §6.1.2.2.6 & §6.1.2.2.8",
      summary:
        "R6 requires sigT, Signature.when, and Provenance.occurredDateTime to agree without specifying precision or tolerance; our clean-room build enforced 0 ms while FHIRsmith and HL7 core allow ±2000 ms.",
      resolution:
        "Compare parsed UTC instants within a configurable timeToleranceMs (default 2000 ms) and emit UTC second-precision ISO-8601 timestamps (JIRA-3).",
      codeLinks: [
        codeLink("src/verify.ts", "src/verify.ts:39–92", "#L39-L92"),
        codeLink("src/sign.ts", "src/sign.ts:25–27", "#L25-L27"),
      ],
    },
    {
      id: "S6",
      category: "spec-ambiguity",
      categoryLabel: "Spec Ambiguity",
      severity: "high",
      title: "No post-quantum / algorithm-deprecation roadmap or RFC 9964 (ML-DSA / AKP) guidance",
      specRef: "R6 signatures.html §6.1.2.2.6; RFC 9964; NSA PP-26-4956 & NIST PQC Statement (Dec 2–3, 2026)",
      summary:
        "R6 signatures.html lacks algorithm-agility or deprecation guidance and omits IETF RFC 9964 (ML-DSA-44/65/87 + AKP JWK), despite 7–30+ year medical record retention mandates and Dec 2–5, 2026 advisories against P-256 (NSA/CISA PP-26-4956 naming P-384/P-521 interim + ML-DSA while omitting P-256/Ed25519, NIST accelerating IR 8547 deprecation timelines, and Chrome 164+/Edge distrusting ECDSA P-256 CA chains on 2027-03-15).",
      resolution:
        "Recommend ES384 (P-384) as classical baseline plus RFC 9964 ML-DSA-65/87 (AKP JWK) for long-lived clinical records, and endorse R6 counter-signing (['#/', prov1FullUrl]) for PQC archive re-signing (JIRA-3, CC-5).",
      snippetId: "bun-mldsa-pqc",
      codeLinks: [
        codeLink("src/types.ts", "src/types.ts:130–158", "#L130-L158"),
        codeLink("src/verify.ts", "src/verify.ts:771–792", "#L771-L792"),
        codeLink("test/connectathon-interop.test.ts", "connectathon-interop.test.ts:328–441", "#L328-L441"),
      ],
    },
    {
      id: "A4",
      category: "spec-ambiguity",
      categoryLabel: "Spec Ambiguity",
      severity: "high",
      title: "Impossible requirement: JWS Compact Serialization + JAdES-B-T / JAdES-B-LTA",
      specRef: "R6 signatures.html §6.1.2.2.6 bullets 1, 9–10; ETSI TS 119 182-1 §3.1, §5.2",
      summary:
        "§6.1.2.2.6 mandates JWS Compact Serialization AND recommends JAdES-B-LTA, yet ETSI TS 119 182-1 places sigTst, xVals, rVals, and arcTst inside the unprotected etsiU header—which does not exist in Compact Serialization.",
      resolution:
        "Emit JAdES-B-B-aligned detached compact JWS today and propose allowing application/jose+json (Flattened JWS JSON Serialization) for JAdES-B-T/B-LTA (JIRA-2).",
      codeLinks: [
        codeLink("src/sign.ts", "src/sign.ts:216–244", "#L216-L244"),
        codeLink("IMPLEMENTATION_NOTES.md", "IMPLEMENTATION_NOTES.md (§A4)"),
      ],
    },
    {
      id: "A6",
      category: "spec-ambiguity",
      categoryLabel: "Spec Ambiguity",
      severity: "high",
      title: "json#document strips IPS High Water Mark (Bundle.meta.security) + canonicalization traps",
      specRef: "R6 signatures.html §6.1.2.2.4; IPS IG Privacy & Security",
      summary:
        "json#document omits root Bundle.id and Bundle.meta ('Bundle.metadata' [sic]), leaving IPS High Water Mark labels in Bundle.meta.security vulnerable to silent downgrade (R → N). §6.1.2.2.4 also self-contradicts on #narrative, risks corrupting CodeableConcept.text in #data/#static, and omits RFC 8785 decimal normalization (5.00 → 5).",
      resolution:
        "Guard Narrative stripping with isNarrativeObject(), support full json canonicalization when label integrity is required, and propose a security-label-preserving canonicalization variant (JIRA-4, JIRA-6, CC-2).",
      codeLinks: [
        codeLink("src/canonicalize.ts", "src/canonicalize.ts:59–63", "#L59-L63"),
        codeLink("src/canonicalize.ts", "src/canonicalize.ts:161–268", "#L161-L268"),
        codeLink("src/jcs.ts", "src/jcs.ts:24–32", "#L24-L32"),
        codeLink("test/signing.test.ts", "signing.test.ts:173–222", "#L173-L222"),
      ],
    },

    // --- OUR FIXES (6: M1–M6) ---
    {
      id: "M1",
      category: "our-fix",
      categoryLabel: "Our Fix",
      severity: "high",
      title: "Missing RFC 7515 crit validation and b64:false / alg:none / HS* rejection",
      specRef: "RFC 7515 §4.1.11; RFC 7797",
      summary:
        "Our baseline verifier ignored header.crit and did not explicitly reject b64:false unencoded detached payloads, alg:'none', or symmetric HS* algorithms.",
      resolution:
        "Enforce crit subsets of ['sigT', 'srCms', 'canon'] and reject unknown crit, b64:false, none, and HS* in src/verify.ts with negative unit tests (JIRA-3).",
      codeLinks: [
        codeLink("src/verify.ts", "src/verify.ts:455–495", "#L455-L495"),
        codeLink("test/connectathon-interop.test.ts", "connectathon-interop.test.ts:199–251", "#L199-L251"),
      ],
    },
    {
      id: "M2",
      category: "our-fix",
      categoryLabel: "Our Fix",
      severity: "medium",
      title: "Missing key-type / curve vs. JWS alg consistency check",
      specRef: "RFC 7518 §3.1–3.5; RFC 9964",
      summary:
        "Initial verification passed header.alg directly to node:crypto without verifying that alg matched the resolved public key's type and curve (e.g., EC P-384 ↔ ES384).",
      resolution:
        "Enforce strict key-type, curve, and ML-DSA parameter-set alignment via allowedJwsAlgsForKey() across both signing and verification.",
      codeLinks: [
        codeLink("src/sign.ts", "src/sign.ts:41–65", "#L41-L65"),
        codeLink("src/verify.ts", "src/verify.ts:750–769", "#L750-L769"),
      ],
    },
    {
      id: "M3",
      category: "our-fix",
      categoryLabel: "Our Fix",
      severity: "medium",
      title: "Missing Ed25519 (RFC 9864) and RS384/512, PS384/512 support",
      specRef: "RFC 9864; RFC 7518",
      summary:
        "Baseline code supported only ES256/384/512, RS256, and PS256, omitting Ed25519 (supported by FHIRsmith) and SHA-384/512 RSA/PSS variants.",
      resolution:
        "Added Ed25519 (plus EdDSA alias) and RS384/512, PS384/512 in src/sign.ts and src/verify.ts, covered by kid-only Ed25519 round-trip tests.",
      codeLinks: [
        codeLink("src/sign.ts", "src/sign.ts:54–107", "#L54-L107"),
        codeLink("src/verify.ts", "src/verify.ts:41–81", "#L41-L81"),
        codeLink("test/connectathon-interop.test.ts", "connectathon-interop.test.ts:173–197", "#L173-L197"),
      ],
    },
    {
      id: "M4",
      category: "our-fix",
      categoryLabel: "Our Fix",
      severity: "medium",
      title: "Overly rigid exact-set equality on Provenance.agent.type vs. Signature.type",
      specRef: "src/verify.ts (type-provenance-signature-agreement)",
      summary:
        "Requiring exact coding-set equality rejected valid R4 dual-coded Provenances ([ASTM, custodian]) on live FHIRsmith Bundle/15 (S1).",
      resolution:
        "Scoped type-agreement checks to ASTM E1762-95(2013) codings while tolerating supplementary participant-role codings.",
      snippetId: "curl-bundle15",
      codeLinks: [
        codeLink("src/verify.ts", "src/verify.ts:584–607", "#L584-L607"),
        codeLink("test/connectathon-interop.test.ts", "connectathon-interop.test.ts:45–66", "#L45-L66"),
      ],
    },
    {
      id: "M5",
      category: "our-fix",
      categoryLabel: "Our Fix",
      severity: "medium",
      title: "Synchronous PEM-only keyResolver blocked JWK & async lookup workflows",
      specRef: "src/verify.ts (verifyIpsBundleAsync)",
      summary:
        "Our first keyResolver accepted only synchronous PEM strings, blocking raw JWK verification and async permalink lookups on Bundle/15 (S2).",
      resolution:
        "Added ResolvedPublicKey (PEM, X.509 cert, EC/RSA/OKP or AKP JWK), verifyIpsBundleAsync(), and host-allowlisted createPermalinkKeyResolver().",
      snippetId: "bun-verify-live",
      codeLinks: [
        codeLink("src/verify.ts", "src/verify.ts:94–150", "#L94-L150"),
        codeLink("src/verify.ts", "src/verify.ts:273–324", "#L273-L324"),
        codeLink("src/connectathon-demo.ts", "src/connectathon-demo.ts:34–42", "#L34-L42"),
      ],
    },
    {
      id: "M6",
      category: "our-fix",
      categoryLabel: "Our Fix",
      severity: "high",
      title: "Defaulted demo & X.509 CA/leaf keys to ECDSA P-256 (ES256) and lacked RFC 9964 ML-DSA",
      specRef: "src/x509.ts, src/sign.ts, src/verify.ts; Chrome 164+ P-256 CA cutoff (2027-03-15); RFC 9964",
      summary:
        "Our initial x509.ts and demos defaulted Root CA and Practitioner keys to ec-p256 (ES256)—the exact ECDSA P-256 CA key class Chrome 164+ and Edge stop trusting on 2027-03-15—and lacked post-quantum signature support (S6).",
      resolution:
        "Upgraded generateX509Certificate() and both demos to ec-p384 (ES384: 96 B raw sig, 462-char kid-only detached JWS vs. 420-char ES256), surfaced non-blocking P-256 info advisories, added RFC 9964 ML-DSA-44/65/87 (AKP JWK & SPKI PEM), and proved ML-DSA-65 PQC counter-signing (3,309 B raw sig, 4,752-char detached JWS) over FHIRsmith's ES256 Bundle/15.",
      snippetId: "bun-mldsa-pqc",
      codeLinks: [
        codeLink("src/x509.ts", "src/x509.ts:185–194", "#L185-L194"),
        codeLink("src/x509.ts", "src/x509.ts:228–299", "#L228-L299"),
        codeLink("src/sign.ts", "src/sign.ts:41–89", "#L41-L89"),
        codeLink("src/verify.ts", "src/verify.ts:41–58", "#L41-L58"),
        codeLink("test/connectathon-interop.test.ts", "connectathon-interop.test.ts:253–326", "#L253-L326"),
      ],
    },

    // --- FHIRSMITH BUGS & RISKS (6: G1–G4, G6–G7) ---
    {
      id: "G1",
      category: "fhirsmith-bug",
      categoryLabel: "FHIRsmith Bug",
      severity: "high",
      title: "'#' self-signing deletes ALL of Provenance.signature, leaving image/png unsigned",
      specRef: "FHIRsmith ips/signatures.js:238–240; R6 §6.1.2.2.8–9",
      summary:
        "FHIRsmith runs delete p.signature for '#' self-signing instead of stripping only digital signatures. Verified live: appending a forged image/png signature into our '#' self-signed Provenance still passed FHIRsmith verify().",
      resolution:
        "Filter only digital signatures from Provenance.signature and omit signature solely when no non-digital signatures remain, matching stripDigitalSignaturesFromProvenance() (JIRA-4, CC-4).",
      codeLinks: [
        codeLink("src/canonicalize.ts", "src/canonicalize.ts:78–101", "#L78-L101"),
        codeLink("src/canonicalize.ts", "src/canonicalize.ts:144–155", "#L144-L155"),
        codeLink("test/signing.test.ts", "signing.test.ts:224–251", "#L224-L251"),
      ],
    },
    {
      id: "G2",
      category: "fhirsmith-bug",
      categoryLabel: "FHIRsmith Bug",
      severity: "high",
      title: "srCms & sigT cross-checks silently skipped in r6-strict mode (and srCms[0]-only)",
      specRef: "FHIRsmith ips/signatures.js:518–544; R6 §6.1.2.2.8",
      summary:
        "When an r6-strict signer omits Signature.type and Signature.when, FHIRsmith never falls back to Provenance.agent[].type or occurredDateTime—letting tampered Provenance metadata pass—and line 533 checks only header.srCms[0].",
      resolution:
        "Fall back to Provenance elements whenever Signature.* fields are absent and validate all srCms entries (JIRA-1, CC-4).",
      codeLinks: [
        codeLink("src/verify.ts", "src/verify.ts:550–561", "#L550-L561"),
        codeLink("src/verify.ts", "src/verify.ts:609–622", "#L609-L622"),
        codeLink("test/signing.test.ts", "signing.test.ts:148–171", "#L148-L171"),
      ],
    },
    {
      id: "G3",
      category: "fhirsmith-bug",
      categoryLabel: "FHIRsmith Bug",
      severity: "medium",
      title: "Missing X.509 who-to-cert binding and validity-window checks on x5c",
      specRef: "FHIRsmith ips/signatures.js:460–467, 564–566; R6 §6.1.2.2.6",
      summary:
        "For x5c signatures, FHIRsmith neither binds Signature.who / Provenance.agent.who to the certificate's Subject DN or SAN nor checks notBefore/notAfter validity at signing time.",
      resolution:
        "Add X.509 SAN/Subject DN matching and signing-time validity checks for x5c chains, matching matchWhoAgainstX509() and verifyX509Chain() (CC-4).",
      codeLinks: [
        codeLink("src/x509.ts", "src/x509.ts:385–467", "#L385-L467"),
        codeLink("src/verify.ts", "src/verify.ts:650–685", "#L650-L685"),
      ],
    },
    {
      id: "G4",
      category: "fhirsmith-bug",
      categoryLabel: "FHIRsmith Bug",
      severity: "high",
      title: "Post-signing Patient Notes injection (LOINC 51855-5) breaks all external verifiers",
      specRef: "FHIRsmith ips/signatures.js:102–107 & ips/readme.md:306",
      summary:
        "With patient-notes=true&system-sign=true, FHIRsmith strips LOINC 51855-5, signs the Bundle, and then prepends patient notes into Composition.section AFTER signing—causing every external R6 verifier to report an invalid signature.",
      resolution:
        "Carry mutable patient notes alongside rather than inside the signed IPS Bundle (e.g., sibling SMART Health Link manifest entry or separate DocumentReference) (CC-3).",
      codeLinks: [codeLink("CONNECTATHON_REPORT.md", "CONNECTATHON_REPORT.md (§2.C.4)")],
    },
    {
      id: "G6",
      category: "fhirsmith-bug",
      categoryLabel: "FHIRsmith Bug",
      severity: "medium",
      title: "Hard rejection of full json canonicalization blocks IPS High Water Mark protection",
      specRef: "FHIRsmith ips/signatures.js:431–434",
      summary:
        "FHIRsmith rejects non-#document canonicalizations because POST /Bundle rewrites Bundle.id and Bundle.meta, preventing senders from using full json to protect Bundle.meta.security High Water Mark labels (A6).",
      resolution:
        "Support immutable /Binary storage for full-json Bundles or adopt a security-label-preserving canonicalization variant (CC-2).",
      codeLinks: [
        codeLink("test/signing.test.ts", "signing.test.ts:173–222", "#L173-L222"),
        codeLink("CONNECTATHON_REPORT.md", "CONNECTATHON_REPORT.md (§2.C.6)"),
      ],
    },
    {
      id: "G7",
      category: "fhirsmith-bug",
      categoryLabel: "FHIRsmith Bug",
      severity: "high",
      title: "signingKeyTypes ranks EC-P256 #1 ('best first'), runs a live P-256 system key, and lacks ML-DSA",
      specRef: "FHIRsmith ips/signatures.js:148 & algsForKey(); RFC 9964; NSA PP-26-4956 (Dec 2, 2026)",
      summary:
        "FHIRsmith ips/signatures.js:148 orders signingKeyTypes with EC-P256 ranked #1 ('best first'), signs live $document bundles with a P-256 system JWK, and lacks RFC 9964 ML-DSA-44/65/87 (kty: 'AKP') in algsForKey()—contravening Dec 2–5, 2026 NSA/NIST/Chrome P-256 guidance.",
      resolution:
        "Reorder EC-P384 ahead of EC-P256 immediately in signingKeyTypes, rotate the live system signing key to P-384 (retaining the P-256 JWK permalink for historical verification), and add RFC 9964 ML-DSA-65/87 in algsForKey() (CC-4, CC-5).",
      snippetId: "curl-jwk",
      codeLinks: [
        codeLink("fixtures/connectathon/fhirsmith-system-jwk.json", "FHIRsmith P-256 JWK"),
        codeLink("src/sign.ts", "src/sign.ts:41–65", "#L41-L65"),
        codeLink("test/connectathon-interop.test.ts", "connectathon-interop.test.ts:112–171", "#L112-L171"),
      ],
    },

    // --- FHIR CORE BUG (1: G5) ---
    {
      id: "G5",
      category: "core-bug",
      categoryLabel: "FHIR Core Bug",
      severity: "high",
      title: "org.hl7.fhir.core leaves { fullUrl } stubs when stripping signing Provenances",
      specRef: "hapifhir/org.hl7.fhir.core (BundleValidator / PublisherSigner); FHIRsmith ips/signatures.js:22–23, 207–208",
      summary:
        "HL7's Java BundleValidator and PublisherSigner remove only entry.resource instead of the entire Bundle.entry object—leaving orphaned { \"fullUrl\": \"...\" } stubs—and lack counter-signing and Ed25519 support, breaking interop with both FHIRsmith and ips-r6-signing.",
      resolution:
        "Delete the entire Bundle.entry element for signing Provenances (matching stripEmbeddedSigningProvenances()) and add multi-target counter-signing, ES384 defaults, and RFC 9964 ML-DSA in org.hl7.fhir.core (CC-4).",
      codeLinks: [
        codeLink("src/canonicalize.ts", "src/canonicalize.ts:120–137", "#L120-L137"),
        codeLink("CONNECTATHON_REPORT.md", "CONNECTATHON_REPORT.md (§2.C.5)"),
      ],
    },
  ],

  snippets: [
    {
      id: "curl-bundle15",
      title: "1. Inspect Live Signed FHIRsmith Bundle/15",
      lang: "bash",
      description:
        "Fetch live signed Bundle/15 via $document?system-sign=true and inspect Provenance.target, dual-coded agent.type (S1), quoted targetFormat (S4), and the decoded JWS protected header (sigT reflects live UTC signing time).",
      codeLinks: [codeLink("fixtures/connectathon/fhirsmith-bundle-15-signed.json", "Captured Bundle/15 fixture")],
      code: `curl -fsSL --retry 2 --retry-delay 11 'https://www.healthintersections.com.au/ips/general/Bundle/15/$document?system-sign=true&format-type=json' | bun -e '
const b = JSON.parse(await Bun.stdin.text());
const prov = b.entry.find(e => e.resource?.resourceType === "Provenance")?.resource;
const sig = prov.signature[0];
const jws = Buffer.from(sig.data, "base64").toString("utf8");
const [hdrB64, mid] = jws.split(".");
const hdr = JSON.parse(Buffer.from(hdrB64, "base64url").toString("utf8"));
console.log("Bundle entries:", b.entry.length);
console.log("Provenance.target:", JSON.stringify(prov.target));
console.log("Provenance.agent[0].type:", JSON.stringify(prov.agent[0].type.coding));
console.log("Provenance.agent[0].who:", JSON.stringify(prov.agent[0].who));
console.log("Signature.targetFormat:", sig.targetFormat);
console.log("Detached middle segment empty:", mid === "");
console.log("JWS Protected Header:", JSON.stringify(hdr, null, 2));
'`,
      expectedOutput: `Bundle entries: 19
Provenance.target: [{"reference":"#/"}]
Provenance.agent[0].type: [{"system":"urn:iso-astm:E1762-95:2013","code":"1.2.840.10065.1.12.1.14","display":"Source Signature"},{"system":"http://terminology.hl7.org/CodeSystem/provenance-participant-type","code":"custodian","display":"Custodian"}]
Provenance.agent[0].who: {"identifier":{"system":"urn:ietf:rfc:3986","value":"https://www.healthintersections.com.au/keys/key/SHA256%3ATTDjzT7HyJKQiUD%2BQvXmT%2BjxEoQA19gx7KbNZTqH42w%3D"},"type":"Device","display":"FHIRsmith server www.healthintersections.com.au"}
Signature.targetFormat: application/fhir+json; canonicalization="http://hl7.org/fhir/canonicalization/json#document"
Detached middle segment empty: true
JWS Protected Header: {
  "alg": "ES256",
  "typ": "JOSE",
  "kid": "SHA256:TTDjzT7HyJKQiUD+QvXmT+jxEoQA19gx7KbNZTqH42w=",
  "sigT": "2026-12-07T15:59:01Z",
  "canon": "http://hl7.org/fhir/canonicalization/json#document",
  "srCms": [
    {
      "commId": {
        "id": "urn:oid:1.2.840.10065.1.12.1.14",
        "desc": "Source Signature"
      }
    }
  ]
}`,
    },
    {
      id: "curl-jwk",
      title: "2. Fetch Content-Negotiated P-256 JWK Permalink",
      lang: "bash",
      description:
        "Dereference FHIRsmith's key permalink from who.identifier.value with Accept: application/json to retrieve the raw EC P-256 JWK (S2).",
      codeLinks: [codeLink("fixtures/connectathon/fhirsmith-system-jwk.json", "Captured JWK fixture")],
      code: `curl -fsSL --retry 2 --retry-delay 1 -H 'Accept: application/json' \\
  'https://www.healthintersections.com.au/keys/key/SHA256%3ATTDjzT7HyJKQiUD%2BQvXmT%2BjxEoQA19gx7KbNZTqH42w%3D' | bun -e '
console.log(JSON.stringify(JSON.parse(await Bun.stdin.text()), null, 2));
'`,
      expectedOutput: `{
  "kid": "SHA256:TTDjzT7HyJKQiUD+QvXmT+jxEoQA19gx7KbNZTqH42w=",
  "kty": "EC",
  "crv": "P-256",
  "x": "sx43fDBS_nuIpGmUgnMFt1rQwyFuqfj6IfMxyC34CVA",
  "y": "lYmu0EOwQUevjzP7Fur4-bUA8puLBOtCsM1hRhX5pjk",
  "alg": "ES256",
  "use": "sig",
  "status": "active",
  "ownerKind": "system",
  "owner": "System",
  "origin": "created",
  "signs": true,
  "created": "2026-11-21T05:28:52.154Z",
  "fingerprint": "SHA256:TTDjzT7HyJKQiUD+QvXmT+jxEoQA19gx7KbNZTqH42w="
}`,
    },
    {
      id: "bun-verify-live",
      title: "3. Zero-Clone Live ES256 Verification in One Command",
      lang: "bash",
      description:
        "Self-contained Bun one-liner (no repo clone needed): fetches live signed Bundle/15 + JWK, strips id/meta/signing Provenances, RFC 8785 canonicalizes, and verifies the detached ES256 JWS over 17,379 bytes.",
      codeLinks: [codeLink("src/verify.ts"), codeLink("src/connectathon-demo.ts")],
      code: `bun -e '
import crypto from "node:crypto";
const jcs = (v: any): string => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(jcs).join(",") + "]"
  : "{" + Object.keys(v).sort().filter(k => v[k] !== undefined).map(k => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";
const getJson = async (u: string, init?: RequestInit): Promise<any> => {
  let r = await fetch(u, init);
  if (r.status === 429) { await Bun.sleep(10500); r = await fetch(u, init); }
  return r.json();
};

const b = await getJson("https://www.healthintersections.com.au/ips/general/Bundle/15/$document?system-sign=true&format-type=json");
const prov = b.entry.find((e: any) => e.resource?.resourceType === "Provenance" && e.resource.target?.some((t: any) => t.reference === "#/")).resource;
const [hdrB64, , sigB64] = Buffer.from(prov.signature[0].data, "base64").toString("utf8").split(".");
const hdr = JSON.parse(Buffer.from(hdrB64, "base64url").toString("utf8"));

const jwk = await getJson(prov.agent[0].who.identifier.value, { headers: { Accept: "application/json" } });
const pubKey = crypto.createPublicKey({ key: jwk, format: "jwk" });

const stripped = structuredClone(b);
delete stripped.id; delete stripped.meta;
stripped.entry = stripped.entry.filter((e: any) => !(e.resource?.resourceType === "Provenance" && e.resource.target?.some((t: any) => t.reference === "#/")));
const canonical = jcs(stripped);
const signingInput = Buffer.from(\`\${hdrB64}.\${Buffer.from(canonical, "utf8").toString("base64url")}\`, "ascii");
const ok = crypto.verify("sha256", signingInput, { key: pubKey, dsaEncoding: "ieee-p1363" }, Buffer.from(sigB64, "base64url"));
console.log(JSON.stringify({ alg: hdr.alg, kid: hdr.kid, canonicalBytes: Buffer.byteLength(canonical), verified: ok }, null, 2));
'`,
      expectedOutput: `{
  "alg": "ES256",
  "kid": "SHA256:TTDjzT7HyJKQiUD+QvXmT+jxEoQA19gx7KbNZTqH42w=",
  "canonicalBytes": 17379,
  "verified": true
}`,
    },
    {
      id: "curl-bundle6",
      title: "4. Inspect Live AU Bundle/6 Legacy R4 Bundle.signature",
      lang: "bash",
      description:
        "Inspect live signed AU Bundle/6 showing its 27,934-byte legacy R4 image/png Bundle.signature alongside the new R6 signing Provenance (S3).",
      codeLinks: [codeLink("fixtures/connectathon/fhirsmith-bundle-6-signed.json", "Captured Bundle/6 fixture")],
      code: `curl -fsSL --retry 2 --retry-delay 11 'https://www.healthintersections.com.au/ips/general/Bundle/6/$document?system-sign=true&format-type=json' | bun -e '
const b = JSON.parse(await Bun.stdin.text());
const prov = b.entry?.find(e => e.resource?.resourceType === "Provenance")?.resource;
console.log("resourceType:", b.resourceType, "entries:", b.entry?.length);
console.log("Legacy R4 Bundle.signature:", JSON.stringify({
  sigFormat: b.signature?.sigFormat,
  when: b.signature?.when,
  who: b.signature?.who,
  dataBytes: b.signature?.data ? Buffer.from(b.signature.data, "base64").length : 0
}, null, 2));
console.log("New R6 Provenance.target:", JSON.stringify(prov?.target));
console.log("New R6 Provenance.signature[0].targetFormat:", prov?.signature?.[0]?.targetFormat);
'`,
      expectedOutput: `resourceType: Bundle entries: 20
Legacy R4 Bundle.signature: {
  "sigFormat": "image/png",
  "when": "2024-10-28T11:57:11.269+11:00",
  "who": {
    "reference": "urn:uuid:afead11c-3bee-4020-af4f-44040abfa961"
  },
  "dataBytes": 27934
}
New R6 Provenance.target: [{"reference":"#/"}]
New R6 Provenance.signature[0].targetFormat: application/fhir+json; canonicalization="http://hl7.org/fhir/canonicalization/json#document"`,
    },
    {
      id: "curl-ips-en-quirk",
      title: "5. Reproduce IPS IG /en/ Stripped Narrative.div Bug",
      lang: "bash",
      description:
        "Compare the IPS IG v2.0.1 /en/ example JSON against the root example JSON to reproduce the stripped Narrative.div defect (JIRA-7).",
      codeLinks: [codeLink("fixtures/ips-bundle-01.json", "Root IPS fixture")],
      code: `bun -e '
for (const url of [
  "https://hl7.org/fhir/uv/ips/en/Bundle-IPS-examples-Bundle-01.json",
  "https://hl7.org/fhir/uv/ips/Bundle-IPS-examples-Bundle-01.json",
]) {
  const b: any = await (await fetch(url)).json();
  const compText = b.entry[0].resource.text;
  console.log(url, "-> text keys:", JSON.stringify(Object.keys(compText)), "has div:", "div" in compText, "divLen:", compText.div?.length ?? 0);
}
'`,
      expectedOutput: `https://hl7.org/fhir/uv/ips/en/Bundle-IPS-examples-Bundle-01.json -> text keys: ["status"] has div: false divLen: 0
https://hl7.org/fhir/uv/ips/Bundle-IPS-examples-Bundle-01.json -> text keys: ["status","div"] has div: true divLen: 2172`,
    },
    {
      id: "repo-roundtrip",
      title: "6. Clone Repo & Run Full Offline + Live Connectathon Suite",
      lang: "bash",
      description:
        "Clone this zero-dependency repo and run all 19 offline tests (110 assertions, incl. P-384 ES384 & RFC 9964 ML-DSA-65 PQC), the local P-384 ES384+RS256 dual-signing demo, and the live HealthIntersections Bundle/15 counter-signing round-trip.",
      codeLinks: [
        codeLink("test/signing.test.ts"),
        codeLink("test/connectathon-interop.test.ts"),
        codeLink("src/demo.ts"),
        codeLink("src/connectathon-demo.ts"),
      ],
      code: `git clone https://github.com/jmandel/ips-signatures-connectathon-report.git
cd ips-signatures-connectathon-report
bun test
bun run demo
bun run connectathon`,
      expectedOutput: `bun test v1.4.4
 19 pass
 0 fail
 110 expect() calls
Ran 19 tests across 2 files.

# bun run demo -> Overall valid: true (2 signatures verified: ES384 + RS256) -> out/signed-ips-bundle.json
# bun run connectathon -> FHIRsmith Bundle valid: true -> Overall valid: true (2 signatures verified: ES256 + ES384) -> out/connectathon-dual-signed-bundle-15.json`,
    },
    {
      id: "bun-mldsa-pqc",
      title: "7. Zero-Clone Post-Quantum ML-DSA-65 (RFC 9964) vs. ES384 / ES256 Benchmark",
      lang: "bash",
      description:
        "Self-contained Bun one-liner (no repo clone needed): generates an RFC 9964 ML-DSA-65 keypair (kty: 'AKP'), signs an RFC 8785 canonical IPS Document Bundle payload, round-trips AKP JWK verification, and compares exact detached JWS & Signature.data sizes against ES384 (P-384) and ES256 (P-256) (S6, M6, CC-5).",
      codeLinks: [
        codeLink("src/sign.ts", "src/sign.ts:41–89", "#L41-L89"),
        codeLink("src/types.ts", "src/types.ts:130–158", "#L130-L158"),
        codeLink("test/connectathon-interop.test.ts", "connectathon-interop.test.ts:328–441", "#L328-L441"),
      ],
      code: `bun -e '
import crypto from "node:crypto";
const jcs = (v: any): string => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(jcs).join(",") + "]"
  : "{" + Object.keys(v).sort().filter(k => v[k] !== undefined).map(k => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";

const ipsPayload = jcs({
  resourceType: "Bundle",
  type: "document",
  timestamp: "2026-12-07T19:45:00Z",
  identifier: { system: "urn:ietf:rfc:3986", value: "urn:uuid:2b90dd2b-2dab-4c75-9bb9-a355e07401e8" },
  entry: [
    { fullUrl: "urn:uuid:30551ce1-5a28-4356-b684-1e639094ad4d", resource: { resourceType: "Composition", status: "final", title: "Patient Summary" } },
    { fullUrl: "urn:uuid:2b90dd2b-2dab-4c75-9bb9-a355e07401e9", resource: { resourceType: "Patient", active: true } }
  ]
});

const measure = (alg: string, kp: crypto.KeyPairKeyObjectResult, digest: string | null) => {
  const hdr = {
    alg,
    typ: "JOSE",
    kid: "SHA256:pqc-mldsa65-archive-key",
    sigT: "2026-12-07T19:45:00Z",
    canon: "http://hl7.org/fhir/canonicalization/json#document",
    srCms: [{ commId: { id: "urn:oid:1.2.840.10065.1.12.1.6", desc: "Validation Signature" } }]
  };
  const hdrB64 = Buffer.from(JSON.stringify(hdr)).toString("base64url");
  const input = Buffer.from(\`\${hdrB64}.\${Buffer.from(ipsPayload).toString("base64url")}\`);
  const sig = digest
    ? crypto.sign(digest, input, { key: kp.privateKey, dsaEncoding: "ieee-p1363" })
    : crypto.sign(null, input, kp.privateKey);
  const detachedJws = \`\${hdrB64}..\${sig.toString("base64url")}\`;
  const fhirDataB64 = Buffer.from(detachedJws).toString("base64");
  const jwk = kp.publicKey.export({ format: "jwk" }) as any;
  const importedPub = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const verified = digest
    ? crypto.verify(digest, input, { key: importedPub, dsaEncoding: "ieee-p1363" }, sig)
    : crypto.verify(null, input, importedPub, sig);
  return {
    alg,
    jwkKty: jwk.kty,
    rawSigBytes: sig.length,
    detachedJwsChars: detachedJws.length,
    fhirSignatureDataChars: fhirDataB64.length,
    verified
  };
};

console.log(JSON.stringify([
  measure("ES256", crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }), "sha256"),
  measure("ES384", crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" }), "sha384"),
  measure("ML-DSA-65", crypto.generateKeyPairSync("ml-dsa-65" as any), null)
], null, 2));
'`,
      expectedOutput: `[
  {
    "alg": "ES256",
    "jwkKty": "EC",
    "rawSigBytes": 64,
    "detachedJwsChars": 420,
    "fhirSignatureDataChars": 560,
    "verified": true
  },
  {
    "alg": "ES384",
    "jwkKty": "EC",
    "rawSigBytes": 96,
    "detachedJwsChars": 462,
    "fhirSignatureDataChars": 616,
    "verified": true
  },
  {
    "alg": "ML-DSA-65",
    "jwkKty": "AKP",
    "rawSigBytes": 3309,
    "detachedJwsChars": 4752,
    "fhirSignatureDataChars": 6336,
    "verified": true
  }
]`,
    },
  ],

  jiras: [
    // --- R6 CORE (5 tickets) ---
    {
      id: "JIRA-1",
      group: "r6-core",
      groupLabel: "FHIR R6 Core",
      workGroup: "Security WG",
      issueType: "Change Request",
      artifact: "signatures.html (§6.1.2.2.6, §6.1.2.2.8)",
      title: "Resolve Signature vs. Provenance duplication contradiction & dual-coded Provenance.agent.type",
      problem:
        "Refs S1, M4, G2: §6.1.2.2.6 (SHALL populate Signature.*) contradicts §6.1.2.2.8 (SHOULD NOT duplicate Provenance.*), leaving R4 dual-coded agent.type agreement and r6-strict verifier fallback undefined.",
      proposal:
        "1. Reference effective metadata in §6.1.2.2.6 (Signature.* if present, else Provenance.*). 2. Evaluate type agreement on ASTM E1762-95(2013) codings while allowing extra provenance-participant-type role codings. 3. Require verifiers to cross-check Provenance.* whenever Signature.* fields are omitted.",
      copyMarkdown: `**Specification:** FHIR Core (R6 — 6.0.0-snapshot1)
**Work Group:** Security
**Issue Type:** Change Request
**Artifact:** \`signatures.html\` (§6.1.2.2.6, §6.1.2.2.8)

### Problem (Findings S1, G2)
- §6.1.2.2.6 requires \`Signature.type\` to match \`srCms\` (and \`who\`/\`when\` SHOULD be populated), directly contradicting §6.1.2.2.8 (*"SHOULD not be used. If they are present, they SHALL agree"*).
- R4 extensible binding on \`Provenance.agent.type\` requires a \`provenance-participant-type\` coding alongside ASTM (\`[ASTM, custodian]\`), which fails exact-set comparison against ASTM-only \`Signature.type\`.
- When \`Signature.type\`/\`when\` are omitted per §6.1.2.2.8, verifiers without explicit fallback skip \`srCms\` and \`sigT\` validation.

### Proposed Resolution
1. Update §6.1.2.2.6 to reference effective metadata (\`Signature.*\` if present, otherwise \`Provenance.*\`).
2. Specify in §6.1.2.2.8 that agreement across \`Signature.type\`, \`Provenance.agent.type\`, and \`srCms\` is evaluated on ASTM E1762-95(2013) codings; \`Provenance.agent.type.coding\` MAY include extra \`provenance-participant-type\` role codings.
3. Require verifiers to validate \`srCms\`, \`sigT\`, and signer identity against \`Provenance\` whenever the corresponding \`Signature\` elements are omitted.`,
    },
    {
      id: "JIRA-2",
      group: "r6-core",
      groupLabel: "FHIR R6 Core",
      workGroup: "Security WG",
      issueType: "Technical Correction / Change Request",
      artifact: "signatures.html (§6.1.2.2.6)",
      title: "Resolve impossible requirement combining JWS Compact Serialization with JAdES-B-T / JAdES-B-LTA",
      problem:
        "Ref A4: §6.1.2.2.6 mandates JWS Compact Serialization while recommending JAdES-B-T/B-LTA, which require the etsiU unprotected header absent from Compact Serialization.",
      proposal:
        "Option A (preferred): Permit sigFormat='application/jose+json' (Flattened JWS JSON Serialization with empty payload + etsiU) for JAdES-B-T/B-LTA and scope 'application/jose' (Compact Serialization) to JAdES-B-B. Option B: Scope §6.1.2.2.6 strictly to JAdES-B-B and use counter-signing timestamp Provenance (ASTM 1.2.840.10065.1.12.1.18).",
      copyMarkdown: `**Specification:** FHIR Core (R6 — 6.0.0-snapshot1)
**Work Group:** Security
**Issue Type:** Technical Correction / Change Request
**Artifact:** \`signatures.html\` (§6.1.2.2.6)

### Problem (Finding A4)
§6.1.2.2.6 bullet 1 mandates JWS Compact Serialization, while bullets 9–10 permit JAdES-B-T and recommend JAdES-B-LTA (ETSI TS 119 182-1). Because \`sigTst\`, \`xVals\`, \`rVals\`, and \`arcTst\` reside in the \`etsiU\` unprotected header—which does not exist in Compact Serialization—any level above JAdES-B-B is structurally impossible.

### Proposed Resolution
- **Option A (preferred):** Allow \`Signature.sigFormat = "application/jose+json"\` (Flattened JWS JSON Serialization, \`"payload": ""\`) for JAdES-B-T/LT/LTA (\`etsiU\`), and scope \`application/jose\` (Compact Serialization) explicitly to **JAdES-B-B**.
- **Option B:** Scope §6.1.2.2.6 strictly to JAdES-B-B and specify long-term timestamping via a counter-signing \`Provenance\` (ASTM \`1.2.840.10065.1.12.1.18\`) or enveloping JAdES-B-LTA.`,
    },
    {
      id: "JIRA-3",
      group: "r6-core",
      groupLabel: "FHIR R6 Core",
      workGroup: "Security WG",
      issueType: "Change Request",
      artifact: "signatures.html (§6.1.2.2.6, §6.1.2.3.1)",
      title: "Specify interoperable JWS protected header & algorithm rules (ES384 + RFC 9964 ML-DSA, srCms urn:oid:, crit, b64, sigT, kid-only who)",
      problem:
        "Refs S2, S5, S6, M1–M3, M6: normative prose omits post-quantum / P-256 algorithm-deprecation guidance (Dec 2–5, 2026 NSA PP-26-4956, NIST, Chrome 164+ P-256 CA ban; RFC 9964 ML-DSA/AKP), srCms urn:oid: prefixing, RFC 7515 crit extensions, b64:false/alg:none/HS* prohibition, sigT tolerance, and kid-only non-X.509 who binding + SSRF safeguards.",
      proposal:
        "1. Encode srCms as urn:oid:<oid> (validate all entries). 2. Prohibit b64:false/none/HS*, enforce key-curve/parameter-set alg consistency, recommend ES384 (P-384) as interim classical baseline + RFC 9964 ML-DSA-65/87 (kty:'AKP') for long-lived clinical signatures (retaining legacy ES256/RS256/PS256/Ed25519 verification during migration while warning against ECDSA P-256 CA roots). 3. Enforce crit recognizing [sigT, srCms, canon]. 4. Permit ±2s UTC instant tolerance. 5. Scope X.509 who matching to cert-backed keys and add an SSRF allowlist warning.",
      copyMarkdown: `**Specification:** FHIR Core (R6 — 6.0.0-snapshot1)
**Work Group:** Security
**Issue Type:** Change Request
**Artifact:** \`signatures.html\` (§6.1.2.2.6, §6.1.2.3.1)

### Problem (Findings S2, S5, S6, M1–M3, M6)
Normative prose in §6.1.2.2.6 omits seven interoperable JWS rules: (1) algorithm-agility and post-quantum guidance following Dec 2–5, 2026 advisories (NSA/CISA PP-26-4956 omitting P-256/Ed25519 in favor of P-384/P-521 interim + CNSA 2.0 ML-DSA, NIST accelerating IR 8547 deprecation timelines, Chrome 164+/Edge banning ECDSA P-256 CA chains on 2027-03-15) and IETF RFC 9964 (\`ML-DSA-44\`/\`65\`/\`87\` + \`AKP\` JWK); (2) \`srCms[].commId.id\` \`urn:oid:\` prefixing; (3) RFC 7515 \`crit\` recognition; (4) prohibiting \`b64: false\` / \`alg: "none"\` / \`HS*\`; (5) key-type/curve vs. \`alg\` consistency; (6) \`sigT\` clock-skew tolerance; and (7) \`kid\`-only raw JWK \`who\` binding + SSRF risk.

### Proposed Resolution
Add normative bullets to §6.1.2.2.6:
1. Encode ASTM OIDs as \`urn:oid:<oid>\` in \`srCms[].commId.id\` and verify all \`srCms\` entries.
2. Prohibit \`b64: false\`, \`alg: "none"\`, and \`HS*\`; enforce key-curve/parameter-set \`alg\` consistency; recommend **\`ES384\` (ECDSA P-384)** as the preferred interim classical default and **\`ML-DSA-65\` / \`ML-DSA-87\` (RFC 9964, \`kty: "AKP"\`)** for post-quantum clinical retention (while permitting legacy \`ES256\`/\`RS256\`/\`PS256\`/\`Ed25519\` verification during migration and warning against ECDSA P-256 CA trust anchors).
3. Enforce RFC 7515 \`crit\` processing, recognizing \`sigT\`, \`srCms\`, and \`canon\`.
4. Compare \`sigT\`, \`when\`, and \`occurredDateTime\` by UTC instant within a ±2s tolerance.
5. Scope X.509 Subject DN/SAN \`who\` matching to cert-backed keys and forbid un-allowlisted URL fetches (\`x5u\`, \`jku\`, \`who.identifier.value\`) to prevent SSRF.`,
    },
    {
      id: "JIRA-4",
      group: "r6-core",
      groupLabel: "FHIR R6 Core",
      workGroup: "Security WG (with FHIR-I)",
      issueType: "Change Request",
      artifact: "signatures.html (§6.1.2.2.1, §6.1.2.2.4, §6.1.2.2.9)",
      title: "Clarify canonicalization & multi-target edge cases (Bundle.meta typo, legacy Bundle.signature, #narrative, #data, # filter, decimals)",
      problem:
        "Refs S3, A6, G1: §6.1.2.2.4/9 contains a 'Bundle.metadata' typo, omits legacy R4 Bundle.signature rules, self-contradicts on #narrative, risks CodeableConcept.text stripping in #data/#static, underspecifies '#' digital-only filtering and multi-target array shape, and omits RFC 8785 decimal normalization.",
      proposal:
        "1. Fix Bundle.metadata → Bundle.meta. 2. Specify legacy R4 Bundle.signature handling. 3. Reconcile #narrative path retention & resourceType. 4. Restrict #data/#static stripping to Narrative objects. 5. Define digital sigFormat filter for '#' and omit empty signature arrays. 6. Confirm [strippedBundle, prov1Resource] array shape. 7. Add RFC 8785 §3.2.2.3 decimal note.",
      copyMarkdown: `**Specification:** FHIR Core (R6 — 6.0.0-snapshot1)
**Work Group:** Security (with FHIR-I)
**Issue Type:** Change Request
**Artifact:** \`signatures.html\` (§6.1.2.2.1, §6.1.2.2.4, §6.1.2.2.9)

### Problem (Findings S3, A6, G1)
Seven canonicalization ambiguities across §6.1.2.2.1, §6.1.2.2.4, and §6.1.2.2.9 cause hash mismatches or security bypasses across implementations.

### Proposed Resolution
1. Fix \`Bundle.metadata\` → \`Bundle.meta\` (§6.1.2.2.4).
2. Define legacy R4 \`Bundle.signature\` handling under \`json#document\` (ref S3).
3. Reconcile \`#narrative\` table vs. prose contradiction and clarify whether \`resourceType\` is retained.
4. Warn \`#data\`/\`#static\` implementers to strip only \`Narrative\` objects (\`{ status, div }\`), never string \`"text"\` properties (\`CodeableConcept.text\`, \`Annotation.text\`).
5. Specify digital \`sigFormat\` criteria for \`#\` self-signing so accompanying \`image/png\` signatures stay protected (ref G1), and omit \`Provenance.signature\` when empty.
6. Confirm counter-sign arrays serialize \`[strippedBundle, prov1Resource]\` (not \`Bundle.entry\` wrappers) and \`#document\` strips \`id\`/\`meta\` only on the root \`Bundle\`.
7. Note RFC 8785 §3.2.2.3 IEEE-754 decimal normalization (\`70.50\` → \`70.5\`) for non-JS serializers.`,
    },
    {
      id: "JIRA-5",
      group: "r6-core",
      groupLabel: "FHIR R6 Core",
      workGroup: "Security WG",
      issueType: "Technical Correction",
      artifact: "signatures.html (§6.1.2.1.4, §6.1.2.2, §6.1.2.2.9, §6.1.2.3)",
      title: "Editorial cleanup & valid embedded-Provenance worked examples on signatures.html",
      problem:
        "Ref S4: signatures.html retains unquoted targetFormat examples, stale pre-FHIR-52810 'where id is the id of the Bundle' text, an ST=Michigan/Missouri mismatch, and invalid §6.1.2.3 worked examples using 'Bundle/signed' and removed Bundle.signature.",
      proposal:
        "1. Quote canonicalization=\"...\" per RFC 9110 (recommending verifier tolerance for unquoted). 2. Remove 'where id is the id of the Bundle' and align ST=Missouri. 3. Replace §6.1.2.3 with verified '#/'+'#' self-sign and counter-sign worked examples.",
      copyMarkdown: `**Specification:** FHIR Core (R6 — 6.0.0-snapshot1)
**Work Group:** Security
**Issue Type:** Technical Correction
**Artifact:** \`signatures.html\` (§6.1.2.1.4, §6.1.2.2, §6.1.2.2.9, §6.1.2.3)

### Problem (Finding S4)
Unquoted RFC 9110 \`targetFormat\` parameters, leftover pre-FHIR-52810 prose, \`ST=Michigan\`/\`Missouri\` mismatch, and invalid §6.1.2.3 worked examples (\`Bundle/signed\` + removed \`Bundle.signature\`) mislead implementers.

### Proposed Resolution
1. Quote \`canonicalization="..."\` in §6.1.2.2 and §6.1.2.3 examples (noting verifiers SHOULD accept unquoted).
2. Delete *"where id is the id of the Bundle"* after \`#/\` in §6.1.2.2.9 and fix \`ST=Michigan\` → \`ST=Missouri\` in §6.1.2.1.4.
3. Replace §6.1.2.3 with verified normative examples for embedded \`Provenance\` (\`["#/", "#"]\`, \`json#document\`) and counter-signing (\`["#/", "urn:uuid:<prov1>"]\`).`,
    },

    // --- IPS IG (2 tickets) ---
    {
      id: "JIRA-6",
      group: "ips-ig",
      groupLabel: "IPS IG",
      workGroup: "Patient Care WG (with Security WG)",
      issueType: "Change Request",
      artifact: "Bundle-uv-ips, Privacy-and-Security-Considerations.html",
      title: "Add Digital Signature guidance, optional signing Provenance slice & High Water Mark callout (relates to FHIR-40610)",
      problem:
        "Refs S1, S3, A6: implementers already sign R4 IPS v2.0.1 Bundles with R6 embedded Provenances without IG guidance on R4 compatibility, post-sign Composition.attester immutability, ASTM+role pairings, or json#document stripping High Water Mark labels.",
      proposal:
        "1. Add a Digital Signatures guidance section endorsing R6 embedded Provenance with an R4-compat profile and ASTM+role mappings. 2. Add an optional 0..* entry:signing-provenance slice to Bundle-uv-ips. 3. Document the json#document vs. Bundle.meta.security High Water Mark trade-off.",
      copyMarkdown: `**Specification:** HL7 IPS IG (\`hl7.fhir.uv.ips\`, v2.0.1 STU 2)
**Work Group:** Patient Care (with Security WG)
**Issue Type:** Change Request (relates to \`FHIR-40610\`)
**Artifact:** \`StructureDefinition-Bundle-uv-ips\`, \`Privacy-and-Security-Considerations.html\`

### Problem (Findings S1, S3, A6)
IPS v2.0.1 omits digital signature guidance while production systems already deploy R6 embedded \`Provenance\` signatures on R4 IPS Bundles—leaving R4 compatibility, \`Composition.attester\` immutability after signing, ASTM+role pairings, and the \`json#document\` vs. \`Bundle.meta.security\` High Water Mark trade-off undocumented.

### Proposed Resolution
1. Add Digital Signatures guidance endorsing R6 embedded \`Provenance\` (\`target: ["#/" ]\`, \`json#document\`, detached compact JWS) with an R4-compat profile (\`recorded\`, dual-coded \`agent.type\`, matching \`Signature.*\`) and ASTM+role pairs for authors (\`.1\`+\`author\`), reviewers (\`.5\`/\`.6\`/\`.13\`+\`verifier\`), and \`$summary\` servers (\`.14\`+\`custodian\`).
2. Add an optional \`entry:signing-provenance\` (\`0..*\`) slice to \`Bundle-uv-ips\` while keeping open slicing.
3. Add a security callout in \`Privacy-and-Security-Considerations.html\` warning that \`json#document\` leaves \`Bundle.meta.security\` High Water Mark labels unsigned.`,
    },
    {
      id: "JIRA-7",
      group: "ips-ig",
      groupLabel: "IPS IG",
      workGroup: "Patient Care WG (with IG Publisher)",
      issueType: "Technical Correction",
      artifact: "hl7.org/fhir/uv/ips/en/Bundle-IPS-examples-Bundle-01.json",
      title: "Published multilingual /en/ IPS example JSON artifacts strip mandatory Narrative.div",
      problem:
        "Published /en/*.json example downloads in IPS v2.0.1 omit mandatory 1..1 Narrative.div ('text': { 'status': 'generated' }), breaking FHIR validation and narrative canonicalization tests while root JSONs retain the 2,172-char XHTML div.",
      proposal:
        "Preserve Narrative.div in multilingual /en/*.json IG Publisher outputs (or route /en/ example JSON links to the canonical root JSON artifacts).",
      copyMarkdown: `**Specification:** HL7 IPS IG (\`hl7.fhir.uv.ips\`, v2.0.1 STU 2)
**Work Group:** Patient Care (with IG Publisher / FHIR-I)
**Issue Type:** Technical Correction
**Artifact:** \`https://hl7.org/fhir/uv/ips/en/Bundle-IPS-examples-Bundle-01.json\`

### Problem
Multilingual \`/en/\` example JSON bundles omit mandatory 1..1 \`Narrative.div\` (\`text\` contains only \`{"status":"generated"}\`), whereas the canonical root \`Bundle-IPS-examples-Bundle-01.json\` retains the full 2,172-character XHTML \`div\`.

### Proposed Resolution
Ensure multilingual IG Publisher builds preserve \`Narrative.div\` in \`/en/*.json\` example artifacts (or redirect example JSON downloads to the canonical root JSON files).`,
    },

    // --- CROSS-CUTTING PROPOSALS (5 multi-WG proposals) ---
    {
      id: "CC-1",
      group: "cross-cutting",
      groupLabel: "Cross-Cutting",
      workGroup: "FHIR-I + Security + Patient Care + org.hl7.fhir.core",
      issueType: "Ecosystem Proposal",
      artifact: "signatures.html Backport Guide & R4/R5 Core Validator",
      title: "Official 'R4 IG + R6 Embedded Signature' Backport Profile & Validator Support",
      problem:
        "Refs S1, S3: production IGs (IPS, US Core, AU Core, EU IPS, WHO GDHCN) remain on R4 while embedded '#/' Provenance signing is R6-only, causing R4 validators to flag '#/' as an unresolved contained reference.",
      proposal:
        "1. Publish normative Cross-Version Backport rules standardizing '#/', Provenance.recorded, dual-coded agent.type, matching Signature.*, and legacy Bundle.signature. 2. Update org.hl7.fhir.core R4/R5 validators to accept '#/' and '#' without false reference or graph errors.",
      copyMarkdown: `**Proposal:** Official "R4 IG + R6 Embedded Signature" Backport Profile & Validator Support
**Groups:** FHIR-I + Security + Patient Care (IPS) + \`org.hl7.fhir.core\`

### Problem (Findings S1, S3)
Production FHIR ecosystems remain on R4 while embedded \`Provenance\` signing (\`#/\`, retired \`Bundle.signature\`) is defined only in R6. Today R4 validators reject \`#/\` as an unresolved contained reference and lack a blessed bridge for R4 mandatory cardinalities and legacy \`Bundle.signature\`.

### Proposed Change
1. Publish normative Cross-Version Backport guidance in \`signatures.html\` (or the HL7 Cross-Version Guide) standardizing \`#/\`, \`Provenance.recorded\`, dual-coded \`agent.type\`, matching \`Signature.*\`, and legacy \`Bundle.signature\`.
2. Update \`org.hl7.fhir.core\` so R4/R5 validators recognize \`Provenance.target.reference = "#/"\` and \`"#"\` without false contained-reference or document-graph errors.`,
    },
    {
      id: "CC-2",
      group: "cross-cutting",
      groupLabel: "Cross-Cutting",
      workGroup: "Security WG (Signatures + DS4P) + FHIR-I + IPS",
      issueType: "Ecosystem Proposal",
      artifact: "FHIR Canonicalization Variants (json#document-labeled)",
      title: "Protect Bundle.meta.security (High Water Mark / DS4P) without breaking REST server mobility",
      problem:
        "Refs A6, G6: json#document leaves Bundle.meta.security unsigned, whereas full json breaks on POST /Bundle (and is rejected by FHIRsmith).",
      proposal:
        "Define http://hl7.org/fhir/canonicalization/json#document-labeled to strip only server-managed transport metadata (Bundle.id, versionId, lastUpdated, source) while signing Bundle.meta.security and Bundle.meta.profile.",
      copyMarkdown: `**Proposal:** Protecting \`Bundle.meta.security\` (High Water Mark / DS4P) Without Breaking Server Mobility
**Groups:** Security WG (Signatures + DS4P) + FHIR-I + IPS IG

### Problem (Findings A6, G6)
\`json#document\` strips all of \`Bundle.meta\` (exposing IPS High Water Mark and DS4P refrain labels to downgrade), while full \`json\` breaks on \`POST /Bundle\` and is rejected by RESTful servers like FHIRsmith.

### Proposed Change
Evaluate a canonicalization variant (\`http://hl7.org/fhir/canonicalization/json#document-labeled\`) that strips server transport metadata (\`Bundle.id\`, \`meta.versionId\`, \`meta.lastUpdated\`, \`meta.source\`) while **preserving** \`Bundle.meta.security\` and \`Bundle.meta.profile\`.`,
    },
    {
      id: "CC-3",
      group: "cross-cutting",
      groupLabel: "Cross-Cutting",
      workGroup: "Patient Care (IPS) + Security WG + SMART Health Links",
      issueType: "Ecosystem Proposal",
      artifact: "Signed IPS + Unattested Patient Annotations Packaging",
      title: "Standardized packaging for post-signing patient notes alongside a signed IPS",
      problem:
        "Ref G4: patients need to attach personal notes to a signed IPS, but mutating Composition.section post-signing (LOINC 51855-5) invalidates the signature for every external R6 verifier.",
      proposal:
        "Package mutable patient annotations outside the signed IPS Bundle—as a sibling SMART Health Link (SHL) manifest entry / ZIP file or a separate DocumentReference referencing Bundle.identifier.",
      copyMarkdown: `**Proposal:** Standardized Packaging for Unattested / Post-Signing Patient Annotations on Signed IPS Documents
**Groups:** Patient Care (IPS) + Security WG + SMART Health Links (SHL)

### Problem (Finding G4)
Injecting LOINC \`51855-5\` patient notes into \`Composition.section\` after signing breaks cryptographic verification in every standard external FHIR R6 verifier.

### Proposed Change
Standardize carrying mutable patient comments alongside—never inside—the signed IPS \`Bundle\`: as a sibling entry in a **SMART Health Link (SHL)** manifest / ZIP container, or a separate patient-authored \`DocumentReference\`/\`Composition\` referencing \`Bundle.identifier\`.`,
    },
    {
      id: "CC-4",
      group: "cross-cutting",
      groupLabel: "Cross-Cutting",
      workGroup: "hapifhir/org.hl7.fhir.core + HealthIntersections/FHIRsmith + Security WG",
      issueType: "Tooling & Conformance Suite",
      artifact: "org.hl7.fhir.core, FHIRsmith, & HL7 Conformance Test Vectors",
      title: "Reference tooling alignment & official HL7 R6 Digital Signature Conformance Test Vector Suite",
      problem:
        "Refs G1–G3, G5, G7: reference-tooling bugs in org.hl7.fhir.core (orphaned { fullUrl } stubs, missing counter-sign/PQC) and FHIRsmith ('#' delete-all, skipped r6-strict checks, missing x5c checks, P-256-first defaults) remained hidden without shared conformance vectors.",
      proposal:
        "1. Fix full Bundle.entry removal + add counter-sign, ES384, and RFC 9964 ML-DSA in org.hl7.fhir.core. 2. Fix G1–G3 and G7 in FHIRsmith. 3. Publish an official HL7 R6 Digital Signature Conformance Test Vector Suite (positive + negative JSON bundles and test keys/certs).",
      copyMarkdown: `**Proposal:** Reference Tooling Alignment (\`org.hl7.fhir.core\` + \`FHIRsmith\`) & Official HL7 Conformance Test Vector Suite
**Repos / Groups:** \`hapifhir/org.hl7.fhir.core\`, \`HealthIntersections/FHIRsmith\`, Security WG / FHIR-I

### Tooling Fixes (Findings G1–G3, G5, G7)
1. **\`org.hl7.fhir.core\`:** Remove the entire \`Bundle.entry\` object (not only \`entry.resource\`) for signing Provenances; add multi-target counter-signing, \`ES384\` defaults, \`Ed25519\`, and RFC 9964 \`ML-DSA-65\`/\`87\`.
2. **\`HealthIntersections/FHIRsmith\`:** Filter only digital signatures on \`#\` self-signing (line 239); add \`r6-strict\` fallback to \`Provenance\` (lines 518–540); validate all \`srCms\` entries; add \`x5c\` \`who\` and validity-window checks; reorder \`EC-P384\` ahead of \`EC-P256\` in \`signingKeyTypes\` (line 148) and add RFC 9964 \`ML-DSA\` in \`algsForKey()\`.

### Official Conformance Test Vector Suite
Publish normative JSON test vectors + keys/certs covering: \`#/\` (\`r4-compat\` & \`r6-strict\`), \`#\` with \`image/png\`, counter-signing, dual-coded \`agent.type\`, \`ES384\`/\`ML-DSA-65\`/\`RS256\`/\`ES256\`/\`Ed25519\`, RFC 7515 \`crit\` + \`b64: false\`/\`alg: none\`, RFC 8785 decimal normalization (\`70.50\` → \`70.5\`), and tamper-detection negative vectors.`,
    },
    {
      id: "CC-5",
      group: "cross-cutting",
      groupLabel: "Cross-Cutting",
      workGroup: "Security WG + Patient Care (IPS) + SMART Health Cards / WHO GDHCN",
      issueType: "Ecosystem Proposal",
      artifact: "FHIR R6 signatures.html, IPS IG, SMART Health Cards & WHO GDHCN VHL",
      title: "Post-Quantum & P-256 Migration Roadmap for Healthcare Signatures (FHIR R6, IPS, SMART Health Cards / VHL)",
      problem:
        "Refs S6, G7, M6: Dec 2–5, 2026 advisories (NSA/CISA PP-26-4956 omitting P-256/Ed25519 for P-384/P-521 + CNSA 2.0 ML-DSA, NIST accelerating IR 8547 deprecation timelines, Chrome 164+/Edge banning ECDSA P-256 CA chains on 2027-03-15) collide with 7–30+ year clinical retention—while SMART Health Cards and WHO GDHCN VHL currently hardcode ES256 (P-256).",
      proposal:
        "1. Move new FHIR R6 / IPS classical defaults to ES384 (P-384) immediately and prohibit new ECDSA P-256 CA trust anchors ahead of 2027-03-15. 2. Profile IETF RFC 9964 ML-DSA-65/87 (AKP JWK) in FHIR R6 and standardize multi-target counter-signing (['#/', prov1FullUrl]) for PQC archive re-signing over legacy ES256 IPS bundles (4,752-char detached JWS vs. 462-char ES384). 3. Coordinate algorithm-agility updates in SMART Health Cards and WHO GDHCN VHL to un-hardcode ES256 (adding ES384 interim and ML-DSA-65 for SMART Health Links / non-QR payloads).",
      copyMarkdown: `**Proposal:** Post-Quantum & P-256 Migration Roadmap for Healthcare Signatures (FHIR R6, IPS, SMART Health Cards / VHL)
**Groups:** HL7 Security WG + Patient Care WG (IPS) + SMART Health Cards / Links + WHO GDHCN (Verifiable Health Links)

### Problem (Findings S6, G7, M6)
- **Urgent Dec 2–5, 2026 cryptographic shift:** NSA/CISA/ONCD \`PP-26-4956\` (*Immediate Actions to Push Toward Post-Quantum*, Dec 2) accelerated CNSA 2.0 (\`ML-KEM\`, \`ML-DSA\`) and named **P-384 / P-521** as acceptable interim classical curves while **omitting P-256 and Ed25519**; NIST (Dec 3) announced a revised, faster deprecation schedule beyond Oct 27 NIST IR 8547; and Chrome 164+ / Edge (Dec 3–5) set a **March 15, 2027** cutoff to distrust TLS chains anchored by any ECDSA P-256 CA key.
- **Long-lived healthcare retention & hardcoded P-256:** Clinical IPS records carry 7–30+ year legal retention mandates, yet FHIRsmith defaults to \`EC-P256\`, FHIR R6 \`signatures.html\` omits IETF RFC 9964 (\`ML-DSA-44\`/\`65\`/\`87\` + \`AKP\` JWK), and **SMART Health Cards (SHC) & WHO GDHCN VHL hardcode \`ES256\` (P-256)**.

### Proposed Change
1. **Immediate classical floor (\`ES384\` / P-384):** Default new FHIR R6 and IPS signing keys and PKI hierarchies to P-384 (\`ES384\`, adding only +42 chars to a \`kid\`-only detached JWS: 462 vs. 420 chars) and prohibit ECDSA P-256 CA certificates before 2027-03-15.
2. **Post-quantum profiling & archive counter-signing (\`ML-DSA-65\` / RFC 9964):** Profile RFC 9964 \`ML-DSA-65\` and \`ML-DSA-87\` (\`kty: "AKP"\`) in FHIR R6 \`signatures.html\` and IPS IG, and endorse FHIR R6 multi-target counter-signing (\`target: ["#/", prov1FullUrl]\`) as a built-in, non-destructive **PQC archive notary pattern** over existing \`ES256\` bundles (verified live over FHIRsmith \`Bundle/15\`: 3,309-byte raw signature, 4,752-char detached JWS, 6,336-char \`Signature.data\`).
3. **Un-hardcode \`ES256\` in SMART Health Cards & WHO GDHCN VHL:** Open coordinated spec updates to permit \`ES384\` immediately across SHC/VHL trust frameworks and support \`ML-DSA-65\` for SMART Health Links (SHL) and non-QR payloads where the 3.3 KB signature easily fits.`,
    },
  ],
};
})();
