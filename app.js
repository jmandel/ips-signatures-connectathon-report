/**
 * FHIR R6 IPS Signatures — HL7 Connectathon Field Report
 * Zero-dependency renderer for window.REPORT_DATA (see report-data.js).
 * No build step: works on GitHub Pages and from file://.
 */
(function () {
  'use strict';

  var DEFAULT_REPO = 'https://github.com/jmandel/ips-signatures-connectathon-report';

  /* ------------------------------------------------------------------ *
   * Small helpers
   * ------------------------------------------------------------------ */

  function $(id) { return document.getElementById(id); }

  function esc(v) {
    if (v === null || v === undefined) return '';
    return String(v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function pick(obj, keys, fallback) {
    if (!obj) return fallback;
    for (var i = 0; i < keys.length; i++) {
      var v = obj[keys[i]];
      if (v !== undefined && v !== null && v !== '') return v;
    }
    return fallback;
  }

  function arr(obj, keys) {
    if (!obj) return [];
    for (var i = 0; i < keys.length; i++) {
      if (Array.isArray(obj[keys[i]])) return obj[keys[i]];
    }
    return [];
  }

  function safeUrl(u) {
    return typeof u === 'string' && /^(https?:\/\/|#|\.\.?\/)/.test(u.trim());
  }

  function slug(v) { return String(v).replace(/[^A-Za-z0-9_-]/g, '-'); }

  var EXT = ' target="_blank" rel="noopener noreferrer"';

  /* ------------------------------------------------------------------ *
   * Inline text formatting + cross-reference linking
   * ------------------------------------------------------------------ */

  // Populated at bootstrap: { "S1": "finding", "JIRA-1": "jira", ... }
  var REFS = {};
  var REF_RE = null;

  function buildRefIndex(data) {
    arr(data, ['findings']).forEach(function (f) { if (f && f.id) REFS[f.id] = 'finding'; });
    arr(data, ['jiras']).forEach(function (j) { if (j && j.id) REFS[j.id] = 'jira'; });
    var ids = Object.keys(REFS).sort(function (a, b) { return b.length - a.length; });
    REF_RE = ids.length
      ? new RegExp('(^|[^A-Za-z0-9_-])(' + ids.map(function (s) { return s.replace(/[-]/g, '\\-'); }).join('|') + ')(?![A-Za-z0-9_-])', 'g')
      : null;
  }

  function refAnchor(id) {
    var kind = REFS[id];
    var target = (kind === 'jira' ? 'jira-' : 'finding-') + slug(id);
    return '<a class="ref ref--' + kind + '" href="#' + target + '" data-ref="' + esc(id) + '">' + esc(id) + '</a>';
  }

  /* ------------------------------------------------------------------ *
   * Authoritative spec citations → external links
   * (build.fhir.org sections, IPS IG artifacts, RFCs, HL7 Jira, FHIRsmith,
   *  org.hl7.fhir.core, ETSI, NIST). Operates on already-escaped text.
   * ------------------------------------------------------------------ */

  var R6 = 'https://build.fhir.org/';
  var IPS = 'https://hl7.org/fhir/uv/ips/';
  var FHIRSMITH = 'https://github.com/HealthIntersections/FHIRsmith/blob/main/ips/';
  var CORE_REPO = 'https://github.com/hapifhir/org.hl7.fhir.core';
  var ETSI_JADES = 'https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/01.01.01_60/ts_11918201v010101p.pdf';

  // Verified against the build.fhir.org HTML (<a name="…"> anchors + section titles).
  var SIG_SECTIONS = {
    '6.1.2': ['', 'Digital Signatures'],
    '6.1.2.1': ['cautions', 'Cautions around the use of digital signatures'],
    '6.1.2.1.1': ['change', 'Ongoing change to the content'],
    '6.1.2.1.2': ['uncertainty', 'Uncertainty about what is signed'],
    '6.1.2.1.3': ['extent', 'Extent of signature verification'],
    '6.1.2.1.4': ['signer', 'Understanding who signed the content'],
    '6.1.2.2': ['canonicalization', 'Canonicalization'],
    '6.1.2.2.1': ['json', 'JSON'],
    '6.1.2.2.2': ['json-xml', 'JSON-XML (XML Safe JSON Canonicalization)'],
    '6.1.2.2.3': ['xml', 'XML'],
    '6.1.2.2.4': ['variants', 'Canonicalization Variants'],
    '6.1.2.2.5': ['methods', 'Digital Signature Methods'],
    '6.1.2.2.6': ['JWS', 'JWS/JSON Signatures'],
    '6.1.2.2.7': ['DigSig', 'XML Digital Signatures'],
    '6.1.2.2.8': ['Provenance', 'Digital Signatures in Provenance Resources'],
    '6.1.2.2.9': ['Bundles', 'Signing Bundles'],
    '6.1.2.3': ['examples', 'Worked Examples'],
    '6.1.2.3.1': ['example-jws', 'JWS example']
  };
  var DOC_SECTIONS = {
    '3.4': ['', 'FHIR Documents'],
    '3.4.1': ['content', 'Document Structure'],
    '3.4.1.1': ['other-docs', 'Documents referencing other documents'],
    '3.4.1.2': ['presentation', 'Document Presentation'],
    '3.4.2': ['profiles', 'Document Profiles'],
    '3.4.3': ['obligations', 'Document Handling Obligations'],
    '3.4.3.1': ['3.4.3.1', 'Document Handling Obligations'],
    '3.4.3.2': ['3.4.3.2', 'Document Handling Obligations'],
    '3.4.4': ['bundle', 'Document End-Points'],
    '3.4.4.1': ['3.4.4.1', 'Generating a Document']
  };
  var IPS_ARTIFACTS = {
    'Bundle-uv-ips': ['StructureDefinition-Bundle-uv-ips.html', 'IPS IG · Bundle (IPS) profile'],
    'Privacy-and-Security-Considerations': ['Privacy-and-Security-Considerations.html', 'IPS IG · Privacy and Security Considerations'],
    'Known-Issues-and-Future-Development': ['Known-Issues-and-Future-Development.html', 'IPS IG · Known Issues and Future Development']
  };

  /** Resolve "6.1.2.2.4" (or nearest listed parent) in a section table → [href, title, num]. */
  function sectionHref(num, table, page, pageLabel) {
    var n = num;
    while (n && !table[n]) n = n.replace(/\.?[^.]*$/, '');
    if (!n) return null;
    var e = table[n];
    return [R6 + page + (e[0] ? '#' + e[0] : ''), 'FHIR R6 ' + pageLabel + ' §' + n + ' — ' + e[1]];
  }

  function xa(href, label, title, kind) {
    return '<a class="xref xref--' + kind + '" href="' + href + '"' + EXT +
      (title ? ' title="' + esc(title) + '"' : '') + '>' + label + '</a>';
  }

  function rfcHref(n, sec) {
    var base = 'https://www.rfc-editor.org/rfc/rfc' + n + '.html';
    if (!sec) return base;
    var app = /^Appendix\s+([A-Z])/.exec(sec);
    if (app) return base + '#appendix-' + app[1];
    var m = /(\d+(?:\.\d+)*)/.exec(sec);
    return m ? base + '#section-' + m[1] : base;
  }

  var SEC_NUM = '\\d+(?:\\.\\d+)*';
  var CITE_RE = new RegExp([
    /* 1 bare URL      */ '(https?:\\/\\/[A-Za-z0-9-]+\\.(?:(?!&quot;|&#39;|&lt;|&gt;)[^\\s<\\u0000])+)',
    /* 2 host-less IPS */ '(hl7\\.org\\/fhir\\/uv\\/ips\\/[\\w.\\/-]+\\.(?:json|html))',
    /* 3 R6 sections   */ '§\\s?(6\\.1\\.2(?:\\.\\d+)*)((?:[\\/–-]\\d+)?)',
    /* 5 doc sections  */ '§\\s?(3\\.4(?:\\.\\d+)*)',
    /* 6 RFC (+ §/App) */ 'RFC\\s?(\\d{4})(?:(\\s+)(§\\s?' + SEC_NUM + '(?:[–-]' + SEC_NUM + ')?|Appendix\\s+[A-Z]\\b))?',
    /* 9 ETSI JAdES    */ '(ETSI\\s(?:TS\\s)?119\\s182-1)((?:,?\\s+§' + SEC_NUM + ')*)',
    /* 11 HL7 Jira     */ '(FHIR-\\d{4,6})\\b',
    /* 12 FHIRsmith    */ 'ips\\/(signatures\\.js|readme\\.md|signature-keys\\.js)(?::(\\d+)(?:[–-](\\d+))?((?:,\\s*\\d+(?:[–-]\\d+)?)*))?',
    /* 16 core repo    */ '((?:hapifhir\\/)?org\\.hl7\\.fhir\\.core)\\b',
    /* 17 IPS artifact */ '(?:StructureDefinition-)?(Bundle-uv-ips|Privacy-and-Security-Considerations|Known-Issues-and-Future-Development)(?:\\.html)?\\b',
    /* 18 IPS example  */ '(en\\/Bundle-[\\w-]+\\.json)',
    /* 19 IPS P&S prose*/ '(IPS IG Privacy &amp; Security)',
    /* 20 IPS IG       */ '(IPS IG|IPS v2\\.0(?:\\.1)?)\\b',
    /* 21 R6 pages     */ '\\b(signatures|documents)\\.html(?:#([\\w.-]+))?',
    /* 23 NIST / FIPS  */ '((?:NIST\\s+)?IR\\s?8547)|(FIPS\\s?(20[345]))',
    /* 26 R4 Bundle.sig*/ '(R4 Bundle\\.signature)',
    /* 27 SHC          */ '(SMART Health Cards)',
    /* 28 Canon. var.  */ '(FHIR Canonicalization Variants|json#document(?:-labeled)?)\\b'
  ].join('|'), 'g');

  /** Replace citations in escaped text with stashed external <a class="xref"> links. */
  function linkCitations(s, stash) {
    return s.replace(CITE_RE, function (m) {
      var g = arguments, off = g[g.length - 2], str = g[g.length - 1];
      var prev = off > 0 ? str.charAt(off - 1) : '';
      if (/[\w\/.]/.test(prev) && !/^§/.test(m)) return m; // mid-token: leave alone
      var out;
      if (g[1]) {
        var url = g[1].replace(/[.,;:!?]+$/, ''), tail = g[1].slice(url.length);
        var canon = /^https?:\/\/hl7\.org\/fhir\/canonicalization\//.test(url);
        return stash(xa(canon ? R6 + 'signatures.html#variants' : url, url,
          canon ? 'Canonicalization method URI — defined in FHIR R6 signatures.html §6.1.2.2.4 Canonicalization Variants' : url,
          canon ? 'fhir' : 'url')) + tail;
      }
      if (g[2]) return stash(xa('https://' + g[2], g[2], 'IPS IG artifact', 'ips'));
      if (g[3]) {
        var a = sectionHref(g[3], SIG_SECTIONS, 'signatures.html', 'signatures.html');
        out = stash(xa(a[0], '§' + g[3], a[1], 'fhir'));
        if (g[4]) {
          var sfx = /^([\/–-])(\d+)$/.exec(g[4]);
          var sib = g[3].replace(/\d+$/, sfx[2]);
          var b = sectionHref(sib, SIG_SECTIONS, 'signatures.html', 'signatures.html');
          out += sfx[1] + stash(xa(b[0], sfx[2], b[1], 'fhir'));
        }
        return out;
      }
      if (g[5]) {
        var d = sectionHref(g[5], DOC_SECTIONS, 'documents.html', 'documents.html');
        return stash(xa(d[0], m, d[1], 'fhir'));
      }
      if (g[6]) {
        out = stash(xa(rfcHref(g[6]), 'RFC ' + g[6], 'IETF RFC ' + g[6] + ' (rfc-editor.org)', 'rfc'));
        if (g[8]) out += g[7] + stash(xa(rfcHref(g[6], g[8]), g[8], 'RFC ' + g[6] + ' ' + g[8], 'rfc'));
        return out;
      }
      if (g[9]) {
        out = stash(xa(ETSI_JADES, g[9], 'ETSI TS 119 182-1 v1.1.1 — JAdES (PDF)', 'std'));
        if (g[10]) {
          out += g[10].replace(/§[\d.]+/g, function (sec) {
            return stash(xa(ETSI_JADES, sec, 'ETSI TS 119 182-1 ' + sec + ' (PDF)', 'std'));
          });
        }
        return out;
      }
      if (g[11]) return stash(xa('https://jira.hl7.org/browse/' + g[11], g[11], 'HL7 Jira ' + g[11], 'jira'));
      if (g[12]) {
        var file = g[12], base = FHIRSMITH + file;
        if (!g[13]) return stash(xa(base, m, 'FHIRsmith ips/' + file + ' on GitHub', 'gh'));
        var lines = function (a1, b1) { return '#L' + a1 + (b1 ? '-L' + b1 : ''); };
        out = stash(xa(base + lines(g[13], g[14]), g[15] ? m.slice(0, m.length - g[15].length) : m,
          'FHIRsmith ips/' + file + ' lines ' + g[13] + (g[14] ? '–' + g[14] : '') + ' on GitHub', 'gh'));
        if (g[15]) {
          out += g[15].replace(/(\d+)(?:([–-])(\d+))?/g, function (r, a2, dash, b2) {
            return stash(xa(base + lines(a2, b2), r, 'FHIRsmith ips/' + file + ' lines ' + a2 + (b2 ? '–' + b2 : '') + ' on GitHub', 'gh'));
          });
        }
        return out;
      }
      if (g[16]) return stash(xa(CORE_REPO, g[16], 'HAPI FHIR org.hl7.fhir.core (validator & publisher) on GitHub', 'gh'));
      if (g[17]) { var ia = IPS_ARTIFACTS[g[17]]; return stash(xa(IPS + ia[0], m, ia[1], 'ips')); }
      if (g[18]) return stash(xa(IPS + g[18], g[18], 'IPS IG example (JSON)', 'ips'));
      if (g[19]) return stash(xa(IPS + 'Privacy-and-Security-Considerations.html', g[19], IPS_ARTIFACTS['Privacy-and-Security-Considerations'][1], 'ips'));
      if (g[20]) return stash(xa(IPS, g[20], 'HL7 International Patient Summary IG', 'ips'));
      if (g[21]) {
        var frag = g[22] ? '#' + g[22] : '';
        return stash(xa(R6 + g[21] + '.html' + frag, m, 'FHIR R6 (CI build) ' + g[21] + '.html', 'fhir'));
      }
      if (g[23]) return stash(xa('https://csrc.nist.gov/pubs/ir/8547/final', g[23], 'NIST IR 8547 — Transition to Post-Quantum Cryptography Standards', 'std'));
      if (g[24]) return stash(xa('https://csrc.nist.gov/pubs/fips/' + g[25] + '/final', g[24], 'NIST FIPS ' + g[25], 'std'));
      if (g[26]) return stash(xa('https://hl7.org/fhir/R4/bundle-definitions.html#Bundle.signature', g[26], 'FHIR R4 Bundle.signature definition', 'fhir'));
      if (g[27]) return stash(xa('https://spec.smarthealth.cards/', g[27], 'SMART Health Cards Framework', 'std'));
      if (g[28]) return stash(xa(R6 + 'signatures.html#variants', g[28], 'FHIR R6 signatures.html §6.1.2.2.4 — Canonicalization Variants', 'fhir'));
      return m;
    });
  }

  /** If an entire `code` span is one citation, wrap it: <a class="xref"><code>…</code></a>. */
  function codeCitation(c) {
    var parts = [];
    var test = linkCitations(c, function (h) { parts.push(h); return '\u0001'; });
    if (test === '\u0001' && parts.length === 1) {
      var href = /href="([^"]*)"/.exec(parts[0]), title = /title="([^"]*)"/.exec(parts[0]);
      return '<a class="xref xref--code" href="' + href[1] + '"' + EXT + (title ? ' title="' + title[1] + '"' : '') + '><code>' + c + '</code></a>';
    }
    return null;
  }

  /** Escape, then render `code`, **bold**, [md](https://links), spec citations and finding/Jira IDs. */
  function inline(text, opts) {
    if (text === null || text === undefined) return '';
    var linkRefs = !(opts && opts.noRefs);
    var linkSpecs = !(opts && opts.noLinks);
    var tokens = [];
    function stash(html) { tokens.push(html); return '\u0000' + (tokens.length - 1) + '\u0000'; }

    var s = esc(text);
    s = s.replace(/`([^`]+)`/g, function (_, c) { return stash((linkSpecs && codeCitation(c)) || '<code>' + c + '</code>'); });
    s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, function (_, l, h) {
      return stash('<a href="' + h + '"' + EXT + '>' + l + '</a>');
    });
    if (linkSpecs) s = linkCitations(s, stash);
    if (linkRefs && linkSpecs && REF_RE) {
      s = s.replace(REF_RE, function (_, pre, id) { return pre + stash(refAnchor(id)); });
    }
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    return s.replace(/\u0000(\d+)\u0000/g, function (_, i) { return tokens[+i]; });
  }

  function paragraphs(value) {
    if (value === null || value === undefined) return '';
    var parts = Array.isArray(value) ? value : String(value).split(/\n{2,}/);
    return parts.filter(function (p) { return p && String(p).trim(); })
      .map(function (p) { return '<p>' + inline(String(p).trim()).replace(/\n/g, '<br>') + '</p>'; })
      .join('');
  }

  /** "1. foo 2. bar 3. baz" → <ol>; otherwise paragraphs. Display-only. */
  function richBlock(text) {
    var str = String(text || '').trim();
    if (/^1\.\s/.test(str) && /\s2\.\s/.test(str)) {
      var items = str.split(/\s+(?=\d{1,2}\.\s)/).map(function (x) { return x.replace(/^\d{1,2}\.\s*/, ''); });
      return '<ol class="steps">' + items.map(function (it) { return '<li>' + inline(it) + '</li>'; }).join('') + '</ol>';
    }
    return paragraphs(str);
  }

  /* ------------------------------------------------------------------ *
   * GitHub links
   * ------------------------------------------------------------------ */

  var REPO = DEFAULT_REPO;

  function ghUrl(path) {
    if (!path) return REPO;
    var p = String(path).trim();
    if (/^https?:\/\//i.test(p)) return p;
    p = p.replace(/^\.?\//, '');
    var isDir = /\/$/.test(p) || /^(src|test|fixtures|out)$/.test(p);
    return REPO + '/' + (isDir ? 'tree' : 'blob') + '/main/' + p.replace(/\/+$/, '');
  }

  function collectCodeLinks(item) {
    var out = [];
    var seen = {};
    function add(label, path, url) {
      var href = url && safeUrl(url) ? url : ghUrl(path);
      if (seen[href]) return;
      seen[href] = 1;
      out.push({ label: label || path, path: path || '', href: href });
    }
    (item && Array.isArray(item.codeLinks) ? item.codeLinks : []).forEach(function (c) {
      if (!c) return;
      if (typeof c === 'string') add(c, c);
      else if (c.path || c.url) add(c.label, c.path, c.url);
    });
    if (item && item.codePath) {
      (Array.isArray(item.codePath) ? item.codePath : [item.codePath]).forEach(function (p) { if (p) add(p, p); });
    }
    return out;
  }

  function chipIcon(path) {
    if (/\.test\.ts$/.test(path)) return 'test';
    if (/\.ts$/.test(path)) return 'ts';
    if (/\.json$/.test(path)) return 'json';
    if (/\.md$/.test(path)) return 'md';
    return 'file';
  }

  function codeChips(links) {
    if (!links.length) return '';
    return links.map(function (l) {
      return '<a class="chip chip--' + chipIcon(l.path || l.label) + '" href="' + esc(l.href) + '"' + EXT +
        ' title="' + esc(l.path || l.href) + ' on GitHub">' + esc(l.label) + '</a>';
    }).join('');
  }

  /* ------------------------------------------------------------------ *
   * Clipboard (async API + execCommand fallback for file://)
   * ------------------------------------------------------------------ */

  var toastTimer = null;
  function toast(msg) {
    var t = $('copy-toast');
    if (!t) return;
    t.textContent = msg;
    t.hidden = false;
    t.classList.remove('is-out');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.add('is-out'); setTimeout(function () { t.hidden = true; }, 220); }, 1900);
  }

  function legacyCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;';
    document.body.appendChild(ta);
    var prev = document.activeElement;
    ta.select();
    ta.setSelectionRange(0, text.length);
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    if (prev && prev.focus) prev.focus();
    return ok;
  }

  function selectContents(el) {
    try {
      var range = document.createRange();
      range.selectNodeContents(el);
      var sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    } catch (e) { /* ignore */ }
  }

  function copyText(text, btn, label, selectEl) {
    function done(ok) {
      if (!ok && selectEl) selectContents(selectEl);
      if (btn) {
        if (!btn.hasAttribute('data-label')) btn.setAttribute('data-label', btn.innerHTML);
        btn.classList.toggle('is-copied', ok);
        btn.classList.toggle('is-failed', !ok);
        btn.textContent = ok ? 'Copied ✓' : 'Press ⌘/Ctrl+C';
        clearTimeout(btn._t);
        btn._t = setTimeout(function () {
          btn.classList.remove('is-copied', 'is-failed');
          btn.innerHTML = btn.getAttribute('data-label');
        }, 1800);
      }
      toast(ok ? (label || 'Copied to clipboard') : (selectEl ? 'Clipboard blocked — text selected, press ⌘/Ctrl+C' : 'Clipboard blocked by the browser — copy manually'));
    }
    if (navigator.clipboard && window.isSecureContext !== false && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(legacyCopy(text)); });
    } else {
      done(legacyCopy(text));
    }
  }

  /* ------------------------------------------------------------------ *
   * Status / category vocabularies
   * ------------------------------------------------------------------ */

  function statusKey(s) {
    var u = String(s || '').toLowerCase();
    if (/^(pass|ok|green)/.test(u)) return 'pass';
    if (/^(fail|false|error)/.test(u)) return 'fail';
    if (/^(warn|partial)/.test(u)) return 'warn';
    return 'na';
  }
  var STATUS_TEXT = { pass: 'Pass', fail: 'Fail', warn: 'Warn', na: 'N/A' };

  /** Remove a redundant leading status word + wrapping parens from a label. */
  function statusNote(label, key) {
    var l = String(label || '').trim();
    var word = STATUS_TEXT[key];
    var re = new RegExp('^' + word + '\\b\\s*', 'i');
    if (key !== 'na' && re.test(l)) {
      var rest = l.replace(re, '').trim();
      if (!rest) return '';
      if (/^\(.*\)$/.test(rest)) rest = rest.slice(1, -1);
      return rest;
    }
    return l;
  }

  var FINDING_CATS = [
    { key: 'spec', label: 'Spec Ambiguity' },
    { key: 'ours', label: 'Our Fix' },
    { key: 'fhirsmith', label: 'FHIRsmith Bug' },
    { key: 'core', label: 'FHIR Core Bug' }
  ];
  function findingCat(f) {
    var c = String(pick(f, ['category', 'categoryLabel'], '')).toLowerCase();
    if (/spec|ambig/.test(c)) return 'spec';
    if (/our|local|fix/.test(c)) return 'ours';
    if (/fhirsmith|server/.test(c)) return 'fhirsmith';
    if (/core|java|validator/.test(c)) return 'core';
    return 'spec';
  }
  function catLabel(key) {
    for (var i = 0; i < FINDING_CATS.length; i++) if (FINDING_CATS[i].key === key) return FINDING_CATS[i].label;
    return key;
  }

  var JIRA_GROUPS = [
    { key: 'r6', label: 'FHIR R6 Core' },
    { key: 'ips', label: 'IPS IG' },
    { key: 'cc', label: 'Cross-Cutting' }
  ];
  function jiraGroup(j) {
    var g = String(pick(j, ['group', 'groupLabel'], '')).toLowerCase();
    if (/cross/.test(g)) return 'cc';
    if (/ips/.test(g)) return 'ips';
    return 'r6';
  }
  function groupLabel(key) {
    for (var i = 0; i < JIRA_GROUPS.length; i++) if (JIRA_GROUPS[i].key === key) return JIRA_GROUPS[i].label;
    return key;
  }

  function pillsHtml(defs, active, counts, attr) {
    var all = [{ key: 'all', label: 'All' }].concat(defs);
    return all.map(function (d) {
      var on = d.key === active;
      return '<button type="button" class="pill pill--' + d.key + (on ? ' is-active' : '') + '" aria-pressed="' + on + '" ' +
        attr + '="' + d.key + '"><span class="pill-dot" aria-hidden="true"></span>' + esc(d.label) +
        '<span class="pill-n">' + (counts[d.key] || 0) + '</span></button>';
    }).join('');
  }

  /* ------------------------------------------------------------------ *
   * Hero
   * ------------------------------------------------------------------ */

  function renderHero(data) {
    var meta = data.meta || {};
    var date = pick(meta, ['date'], '');
    if (meta.title) { $('hero-title').textContent = meta.title; document.title = meta.title + ' — Connectathon Field Report'; }
    $('hero-kicker').textContent = ['HL7 Connectathon', 'Field Report', date].filter(Boolean).join(' · ');
    $('hero-deck').innerHTML = inline(pick(meta, ['subtitle'], ''));
    var byline = pick(meta, ['author'], '');
    var endpoint = pick(meta, ['liveEndpoint'], '');
    $('hero-byline').innerHTML =
      (byline ? '<span>' + esc(byline) + '</span>' : '') +
      (endpoint && safeUrl(endpoint)
        ? '<span class="byline-sep" aria-hidden="true">·</span><a href="' + esc(endpoint) + '"' + EXT + '>' + esc(endpoint.replace(/^https?:\/\/(www\.)?/, '')) + '</a>'
        : '');
    if ($('sidebar-date') && date) $('sidebar-date').textContent = 'Field Report · ' + date;
    if ($('lab-endpoint') && endpoint) $('lab-endpoint').textContent = endpoint.replace(/^https?:\/\/(www\.)?/, '');

    ['hero-repo-btn', 'sidebar-repo-link', 'footer-repo-main-link'].forEach(function (id) { if ($(id)) $(id).href = REPO; });
    if ($('footer-repo-main-link')) $('footer-repo-main-link').textContent = REPO.replace(/^https?:\/\//, '') + ' ↗';

    var kpis = arr(meta, ['kpis']).length ? arr(meta, ['kpis']) : arr(data, ['kpis']);
    var kpiEl = $('kpi-grid');
    if (kpis.length) {
      kpiEl.innerHTML = kpis.map(function (k) {
        return '<div class="kpi"><dt class="kpi-label">' + esc(pick(k, ['label'], '')) + '</dt>' +
          '<dd class="kpi-value">' + esc(pick(k, ['value'], '—')) + '</dd>' +
          '<dd class="kpi-sub">' + inline(pick(k, ['sublabel', 'detail'], ''), { noRefs: true }) + '</dd></div>';
      }).join('');
    } else kpiEl.hidden = true;

    var specs = arr(meta, ['specs', 'specLinks']);
    var specEl = $('spec-strip');
    if (specs.length) {
      specEl.innerHTML = '<span class="specs-label">Under test</span>' + specs.map(function (s) {
        var name = esc(pick(s, ['name', 'label'], ''));
        var ver = pick(s, ['version'], '');
        var body = '<span class="spec-name">' + name + '</span>' + (ver ? '<span class="spec-ver">' + esc(ver) + '</span>' : '');
        return s.url && safeUrl(s.url)
          ? '<a class="spec" href="' + esc(s.url) + '"' + EXT + '>' + body + '</a>'
          : '<span class="spec">' + body + '</span>';
      }).join('');
    } else specEl.hidden = true;
  }

  /* ------------------------------------------------------------------ *
   * 01 Overview: summary, scorecard, timing
   * ------------------------------------------------------------------ */

  function renderOverview(data) {
    var n = data.narrative || {};
    $('executive-summary-prose').innerHTML = paragraphs(pick(n, ['executiveSummary', 'summary'], ''));

    var rows = arr(data, ['scorecard']);
    var body = $('scorecard-table-body');
    var passAfter = 0;
    body.innerHTML = rows.map(function (r) {
      var bk = statusKey(pick(r, ['beforeStatus'], pick(r, ['beforeLabel'], '')));
      var ak = statusKey(pick(r, ['afterStatus'], pick(r, ['afterLabel'], '')));
      if (ak === 'pass') passAfter++;
      function cell(key, label, when) {
        var note = statusNote(label, key);
        return '<td class="col-status" data-label="' + when + '"><span class="status status--' + key + '">' + STATUS_TEXT[key] + '</span>' +
          (note ? '<span class="status-note">' + inline(note) + '</span>' : '') + '</td>';
      }
      var dir = pick(r, ['direction'], '');
      return '<tr>' +
        '<th scope="row"><span class="cell-title">' + inline(pick(r, ['scenario'], '')) + '</span>' +
        (dir ? '<span class="cell-sub">' + esc(dir) + '</span>' : '') + '</th>' +
        cell(bk, pick(r, ['beforeLabel'], ''), 'Before') +
        cell(ak, pick(r, ['afterLabel'], ''), 'After') +
        '<td class="cell-notes" data-label="Notes">' + inline(pick(r, ['notes'], '')) + '</td>' +
        '</tr>';
    }).join('') || '<tr><td colspan="4">No scorecard entries.</td></tr>';
    if ($('scorecard-count')) $('scorecard-count').textContent = rows.length ? passAfter + ' / ' + rows.length + ' passing after' : '';

    renderTiming(data);
  }

  function parseDuration(s) {
    var m = /(\d+)\s*m/.exec(s || ''), sec = /(\d+)\s*s/.exec(s || '');
    return (m ? +m[1] * 60 : 0) + (sec ? +sec[1] : 0);
  }

  function clockSecs(t) {
    var m = /(\d{1,2}):(\d{2})(?::(\d{2}))?/.exec(t || '');
    return m ? (+m[1]) * 3600 + (+m[2]) * 60 + (+(m[3] || 0)) : null;
  }

  /** Classify rows as clean-room build → live session (after the first long pause) → write-up. */
  function phaseKinds(rows) {
    var live = false;
    return rows.map(function (r, i) {
      var parts = String(r.timeUtc || '').split(/[–-]/);
      if (i > 0 && !live) {
        var prevEnd = clockSecs(String(rows[i - 1].timeUtc || '').split(/[–-]/).pop());
        var start = clockSecs(parts[0]);
        if (prevEnd !== null && start !== null && start - prevEnd > 300) live = true;
        if (/live|connectathon/i.test(r.phase || '')) live = true;
      }
      if (i === rows.length - 1 && /report|jira|write/i.test(r.phase || '')) return 'report';
      return live ? 'live' : 'build';
    });
  }

  function renderTiming(data) {
    var tl = data.timeline || data.timing || {};
    var rows = Array.isArray(tl) ? tl : arr(tl, ['rows', 'entries']);
    var total = pick(tl, ['totalActiveMinutes', 'totalActiveTime'], '');
    if (!rows.length) { $('timing-panel').hidden = true; return; }

    var secs = rows.map(function (r) { return Math.max(parseDuration(r.duration), 1); });
    var sum = secs.reduce(function (a, b) { return a + b; }, 0);

    $('timing-total').textContent = total ? String(total).replace(/\s*work$/i, '') : Math.round(sum / 60) + ' min active';
    var first = String(rows[0].timeUtc || '').split(/[–-]/)[0];
    var last = String(rows[rows.length - 1].timeUtc || '').split(/[–-]/).pop();
    $('timing-steps').textContent = rows.length + ' steps' + (first && last ? ' · ' + first.replace(/:\d\dZ?$/, '') + '–' + last.replace(/:\d\dZ?$/, '').replace(/Z$/, '') + ' UTC' : '');

    var kinds = phaseKinds(rows);
    var KIND_LABEL = { build: 'Clean-room build', live: 'Live connectathon', report: 'Write-up' };
    var byKind = {};
    kinds.forEach(function (k, i) { byKind[k] = (byKind[k] || 0) + secs[i]; });
    function fmt(s) { var m = Math.floor(s / 60), r = s % 60; return m + 'm ' + (r < 10 ? '0' : '') + r + 's'; }
    var legend = ['build', 'live', 'report'].filter(function (k) { return byKind[k]; }).map(function (k) {
      return '<span class="legend-item"><span class="seg-key seg--' + k + '"></span>' + KIND_LABEL[k] + ' <span class="mono">' + fmt(byKind[k]) + '</span></span>';
    }).join('');
    $('timing-bar').setAttribute('title', ['build', 'live', 'report'].filter(function (k) { return byKind[k]; }).map(function (k) { return KIND_LABEL[k] + ' ' + fmt(byKind[k]); }).join(' · '));

    $('timing-bar').innerHTML = rows.map(function (r, i) {
      return '<span class="seg seg--' + kinds[i] + '" style="flex-grow:' + secs[i] + '" title="' +
        esc((i + 1) + '. ' + r.phase + ' — ' + r.duration) + '"></span>';
    }).join('');
    var legendEl = $('timing-legend');
    if (legendEl) legendEl.innerHTML = legend;

    $('timing-table-body').innerHTML = rows.map(function (r, i) {
      return '<tr>' +
        '<td class="t-n"><span class="seg-key seg--' + kinds[i] + '"></span>' + String(i + 1).padStart(2, '0') + '</td>' +
        '<td class="t-time"><span class="mono">' + esc(r.timeUtc || '') + '</span>' +
        (r.timeCst ? '<span class="cell-sub mono">' + esc(r.timeCst) + '</span>' : '') +
        (r.duration ? '<span class="dur">' + esc(r.duration) + '</span>' : '') + '</td>' +
        '<td class="t-act"><span class="cell-title">' + esc(r.phase || '') + '</span><span class="cell-text">' + inline(r.activity || '') + '</span></td>' +
        '<td class="t-out"><span class="cell-text">' + inline(r.outcome || '') + '</span></td>' +
        '</tr>';
    }).join('');
  }

  /* ------------------------------------------------------------------ *
   * 02 Clean-room build
   * ------------------------------------------------------------------ */

  function renderPart1(data) {
    var n = data.narrative || {};
    if (n.part1Title) $('h-clean-room').textContent = n.part1Title;
    $('part-1-prose').innerHTML = paragraphs(pick(n, ['part1Intro'], ''));

    var specs = arr(n, ['part1SpecsRead']).length ? arr(n, ['part1SpecsRead']) : arr(data, ['specsRead']);
    if (!specs.length) $('specs-read-block').hidden = true;
    else {
      $('specs-list').innerHTML = specs.map(function (s) {
        var name = esc(pick(s, ['spec', 'name', 'title'], ''));
        var url = pick(s, ['url'], '');
        return '<div class="spec-row"><dt>' +
          (url && safeUrl(url) ? '<a href="' + esc(url) + '"' + EXT + '>' + name + ' ↗</a>' : name) +
          '</dt><dd>' + inline(pick(s, ['keyTakeaway', 'summary', 'notes'], '')) + '</dd></div>';
      }).join('');
    }

    var mods = arr(n, ['part1Built']).length ? arr(n, ['part1Built']) : arr(data, ['part1Built', 'modules']);
    if (!mods.length) { $('modules-block').hidden = true; return; }
    var countEl = $('modules-count');
    if (countEl) { countEl.textContent = mods.length + ' components · browse src/ ↗'; countEl.href = ghUrl('src/'); }
    $('module-grid').innerHTML = mods.map(function (m) {
      var file = pick(m, ['file', 'path', 'name'], '');
      var links = collectCodeLinks(m);
      var isSinglePath = file && !/[\s&,]/.test(file);
      // One target → whole card is a link. Several files → static card with a chip per file.
      var href = links.length === 1 ? links[0].href : (links.length === 0 && isSinglePath ? ghUrl(file) : null);
      var inner =
        '<span class="module-role">' + esc(pick(m, ['role'], '')) + '</span>' +
        '<span class="module-detail">' + inline(pick(m, ['detail', 'description'], ''), { noRefs: true, noLinks: !!href }) + '</span>';
      if (href) {
        return '<a class="module" href="' + esc(href) + '"' + EXT + '>' +
          '<span class="module-file">' + esc(file) + '<span class="module-go" aria-hidden="true">↗</span></span>' +
          inner + '</a>';
      }
      return '<div class="module module--multi">' +
        '<span class="module-file">' + esc(file) + '</span>' + inner +
        (links.length ? '<span class="module-chips">' + codeChips(links) + '</span>' : '') +
        '</div>';
    }).join('');
  }

  /* ------------------------------------------------------------------ *
   * 03 Live connectathon
   * ------------------------------------------------------------------ */

  function momentTone(badge) {
    var b = String(badge || '').toLowerCase();
    if (/win|dual|pass|verified/.test(b)) return 'teal';
    if (/edge|audit|bug|break/.test(b)) return 'crimson';
    return 'ink';
  }

  function renderPart2(data) {
    var n = data.narrative || {};
    if (n.part2Title) $('h-connectathon').textContent = n.part2Title;
    $('part-2-prose').innerHTML = paragraphs(pick(n, ['part2Intro'], ''));
    var moments = arr(n, ['part2Moments']).length ? arr(n, ['part2Moments']) : arr(data, ['part2Moments']);
    var el = $('moments-timeline');
    if (!moments.length) { el.hidden = true; return; }
    el.innerHTML = moments.map(function (m, i) {
      var sid = pick(m, ['snippetId'], '');
      return '<li class="moment moment--' + momentTone(m.badge) + '">' +
        '<span class="moment-n" aria-hidden="true">' + String(i + 1).padStart(2, '0') + '</span>' +
        '<div class="moment-body">' +
        (m.badge ? '<p class="moment-badge">' + esc(m.badge) + '</p>' : '') +
        '<h3 class="moment-title">' + inline(pick(m, ['title'], '')) + '</h3>' +
        '<div class="moment-story">' + paragraphs(pick(m, ['story', 'body'], '')) + '</div>' +
        (sid ? '<a class="run-link" href="#snippet-' + esc(slug(sid)) + '" data-snippet="' + esc(sid) + '"><span class="run-icon" aria-hidden="true">▶</span>Reproduce: <code>' + esc(sid) + '</code></a>' : '') +
        '</div></li>';
    }).join('');
  }

  /* ------------------------------------------------------------------ *
   * 04 Findings
   * ------------------------------------------------------------------ */

  var findingsState = { cat: 'all', q: '' };
  var findingsApi = null;

  function initFindings(data) {
    var items = arr(data, ['findings']).map(function (f) {
      var cat = findingCat(f);
      var hay = [f.id, f.title, f.summary, f.resolution, f.specRef, f.severity, catLabel(cat), f.snippetId]
        .concat(collectCodeLinks(f).map(function (l) { return l.path + ' ' + l.label; }))
        .join(' ').toLowerCase();
      return { f: f, cat: cat, hay: hay };
    });
    var pillsEl = $('findings-filter-pills');
    var tbody = $('findings-table-body');
    var search = $('findings-search');

    tbody.innerHTML = items.map(function (it) {
      var f = it.f;
      var sev = String(f.severity || '').toLowerCase();
      var sid = f.snippetId;
      var chips = codeChips(collectCodeLinks(f));
      return '<tr class="finding finding--' + it.cat + '" id="finding-' + esc(slug(f.id)) + '" data-cat="' + it.cat + '">' +
        '<td class="col-id"><a class="fid" href="#finding-' + esc(slug(f.id)) + '">' + esc(f.id) + '</a>' +
        '<span class="cat cat--' + it.cat + '">' + esc(pick(f, ['categoryLabel'], catLabel(it.cat))) + '</span>' +
        (sev ? '<span class="sev sev--' + esc(sev) + '" title="Severity">' + esc(sev) + '</span>' : '') + '</td>' +
        '<td class="col-finding"><p class="f-title">' + inline(f.title) + '</p>' +
        '<p class="f-summary">' + inline(f.summary) + '</p>' +
        (f.specRef ? '<p class="f-ref"><span class="f-ref-k">Ref</span>' + inline(f.specRef, { noRefs: true }) + '</p>' : '') + '</td>' +
        '<td class="col-res"><p class="f-res">' + inline(f.resolution) + '</p>' +
        (chips || sid ? '<div class="evidence">' + chips +
          (sid ? '<a class="chip chip--run" href="#snippet-' + esc(slug(sid)) + '" data-snippet="' + esc(sid) + '">▶ ' + esc(sid) + '</a>' : '') +
          '</div>' : '') + '</td>' +
        '</tr>';
    }).join('');

    var rowsById = {};
    items.forEach(function (it) { rowsById[it.f.id] = $('finding-' + slug(it.f.id)); });

    function apply() {
      var q = findingsState.q.trim().toLowerCase();
      var counts = { all: 0 };
      var shown = 0;
      items.forEach(function (it) {
        var mq = !q || it.hay.indexOf(q) !== -1;
        if (mq) { counts.all++; counts[it.cat] = (counts[it.cat] || 0) + 1; }
        var vis = mq && (findingsState.cat === 'all' || findingsState.cat === it.cat);
        rowsById[it.f.id].hidden = !vis;
        if (vis) shown++;
      });
      pillsEl.innerHTML = pillsHtml(FINDING_CATS, findingsState.cat, counts, 'data-cat');
      $('findings-count-meta').textContent = shown === items.length
        ? items.length + ' findings'
        : 'Showing ' + shown + ' of ' + items.length + (findingsState.cat !== 'all' ? ' · ' + catLabel(findingsState.cat) : '') + (q ? ' · “' + findingsState.q.trim() + '”' : '');
      $('findings-empty').hidden = shown > 0;
      $('findings-table').hidden = shown === 0;
    }

    pillsEl.addEventListener('click', function (e) {
      var b = e.target.closest('[data-cat]');
      if (!b) return;
      findingsState.cat = b.getAttribute('data-cat');
      apply();
    });
    search.addEventListener('input', function () { findingsState.q = search.value; apply(); });
    $('findings-reset-btn').addEventListener('click', function () { reset(); });
    function reset() { findingsState.cat = 'all'; findingsState.q = ''; search.value = ''; apply(); }

    apply();
    findingsApi = {
      reveal: function (id) { var r = rowsById[id]; if (r && r.hidden) reset(); return r; }
    };
  }

  /* ------------------------------------------------------------------ *
   * 05 Terminal lab
   * ------------------------------------------------------------------ */

  /** Tiny stateful shell highlighter (comments, strings, flags, commands, $VARS). */
  function highlightShell(code) {
    var out = '';
    var i = 0, n = code.length;
    var atCmd = true;
    function span(cls, s) { return '<span class="tk-' + cls + '">' + esc(s) + '</span>'; }
    while (i < n) {
      var ch = code[i];
      if (ch === '\n') { out += '\n'; i++; if (!/\\\s*$/.test(code.slice(0, i - 1).split('\n').pop())) atCmd = true; continue; }
      if (ch === ' ' || ch === '\t') { out += ch; i++; continue; }
      if (ch === '#' && (i === 0 || /\s/.test(code[i - 1]))) {
        var e = code.indexOf('\n', i); if (e < 0) e = n;
        out += span('com', code.slice(i, e)); i = e; continue;
      }
      if (ch === "'" || ch === '"') {
        var j = i + 1;
        while (j < n && code[j] !== ch) { if (ch === '"' && code[j] === '\\') j++; j++; }
        var str = code.slice(i, Math.min(j + 1, n));
        out += str.indexOf('\n') !== -1
          ? span('q', ch) + '<span class="tk-embed">' + esc(str.slice(1, -1)) + '</span>' + span('q', ch)
          : span('str', str);
        i = j + 1; atCmd = false; continue;
      }
      if (ch === '|' || ch === ';' || ch === '&' || ch === '>' || ch === '<') {
        var op = ch; if ((ch === '|' || ch === '&') && code[i + 1] === ch) op += ch;
        out += span('op', op); i += op.length; if (op !== '>' && op !== '<') atCmd = true; continue;
      }
      if (ch === '\\' && code[i + 1] === '\n') { out += span('op', '\\'); i++; continue; }
      var k = i;
      while (k < n && !/[\s|;&<>'"]/.test(code[k])) k++;
      var word = code.slice(i, k);
      if (atCmd && /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) out += span('var', word);
      else if (atCmd) { out += span('cmd', word); atCmd = false; }
      else if (/^--?[A-Za-z]/.test(word)) out += span('flag', word);
      else if (/^\$/.test(word)) out += span('var', word);
      else if (/^https?:\/\//.test(word)) out += span('url', word);
      else out += esc(word);
      i = k;
    }
    return out;
  }

  function renderSnippets(data) {
    var snips = arr(data, ['snippets']);
    var el = $('snippets-stack');
    if (!snips.length) { el.innerHTML = '<p class="empty">No terminal snippets.</p>'; return; }
    var codeById = {};
    el.innerHTML = snips.map(function (s, i) {
      var id = pick(s, ['id'], String(i + 1));
      var dom = 'snippet-' + slug(id);
      var code = String(pick(s, ['code', 'command'], ''));
      var outp = String(pick(s, ['expectedOutput', 'output'], ''));
      var title = String(pick(s, ['title'], 'Snippet ' + (i + 1))).replace(/^\s*\d+\.\s*/, '');
      var lang = pick(s, ['lang'], 'bash');
      codeById[dom] = { code: code, title: title };
      var lines = outp ? outp.replace(/\n+$/, '').split('\n').length : 0;
      var chips = codeChips(collectCodeLinks(s));
      return '<article class="snip" id="' + esc(dom) + '">' +
        '<header class="snip-head">' +
        '<span class="snip-n">' + String(i + 1).padStart(2, '0') + '</span>' +
        '<div class="snip-meta"><h3 class="snip-title">' + inline(title, { noRefs: true }) + '</h3>' +
        (s.description ? '<p class="snip-desc">' + inline(s.description) + '</p>' : '') +
        (chips ? '<div class="snip-chips">' + chips + '</div>' : '') + '</div>' +
        '</header>' +
        '<div class="term">' +
        '<div class="term-bar"><span class="term-dots" aria-hidden="true"><i></i><i></i><i></i></span>' +
        '<span class="term-label">' + esc(lang) + ' · <span class="term-id">#' + esc(id) + '</span></span>' +
        '<button type="button" class="copy-btn" data-copy="' + esc(dom) + '" aria-label="Copy command: ' + esc(title) + '">' +
        '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><rect x="5" y="5" width="9" height="9" rx="1.5"/><path d="M11 5V3.5A1.5 1.5 0 0 0 9.5 2h-6A1.5 1.5 0 0 0 2 3.5v6A1.5 1.5 0 0 0 3.5 11H5"/></svg>Copy</button>' +
        '</div>' +
        '<pre class="term-code" tabindex="0"><code>' + (lang === 'bash' || lang === 'sh' || lang === 'shell' ? highlightShell(code) : esc(code)) + '</code></pre>' +
        (outp ? '<details class="term-out"><summary><span class="fold-chev" aria-hidden="true"></span>Expected output<span class="term-out-n">' + lines + ' line' + (lines === 1 ? '' : 's') + '</span></summary>' +
          '<pre tabindex="0"><code>' + esc(outp.replace(/\n+$/, '')) + '</code></pre></details>' : '') +
        '</div></article>';
    }).join('');

    el.addEventListener('click', function (e) {
      var b = e.target.closest('[data-copy]');
      if (!b) return;
      var p = codeById[b.getAttribute('data-copy')];
      if (p) copyText(p.code, b, 'Copied: ' + p.title, b.closest('.term').querySelector('.term-code code'));
    });
  }

  /* ------------------------------------------------------------------ *
   * 06 Draft Jiras
   * ------------------------------------------------------------------ */

  function jiraMarkdown(j) {
    if (j.copyMarkdown) return String(j.copyMarkdown);
    return [
      '### [' + (j.id || 'DRAFT') + '] ' + (j.title || ''), '',
      '- **Group:** ' + groupLabel(jiraGroup(j)),
      '- **Work Group:** ' + (j.workGroup || ''),
      '- **Issue Type:** ' + (j.issueType || ''),
      j.artifact ? '- **Artifact:** ' + j.artifact : null, '',
      '#### Problem', j.problem || '', '',
      '#### Proposed Resolution', j.proposal || j.proposedResolution || ''
    ].filter(function (x) { return x !== null; }).join('\n');
  }

  var jiraApi = null;

  function initJiras(data) {
    var items = arr(data, ['jiras']).map(function (j) { return { j: j, g: jiraGroup(j), md: jiraMarkdown(j) }; });
    var list = $('jira-list');
    var pillsEl = $('jiras-filter-pills');
    var toggle = $('jiras-toggle-all');
    var active = 'all';

    list.innerHTML = items.map(function (it, i) {
      var j = it.j;
      var dom = 'jira-' + slug(j.id || i);
      return '<details class="jira jira--' + it.g + '" id="' + esc(dom) + '" data-group="' + it.g + '">' +
        '<summary class="jira-row">' +
        '<span class="fold-chev" aria-hidden="true"></span>' +
        '<span class="jira-id">' + esc(j.id || 'DRAFT') + '</span>' +
        '<span class="grp grp--' + it.g + '">' + esc(groupLabel(it.g)) + '</span>' +
        '<span class="jira-main"><span class="jira-title">' + inline(j.title || '', { noRefs: true }) + '</span>' +
        '<span class="jira-wg">' + esc(j.workGroup || '') + (j.issueType ? ' · ' + esc(j.issueType) : '') + '</span></span>' +
        '<button type="button" class="copy-btn copy-btn--light" data-copy-jira="' + i + '" aria-label="Copy Jira Markdown for ' + esc(j.id || '') + '">' +
        '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><rect x="5" y="5" width="9" height="9" rx="1.5"/><path d="M11 5V3.5A1.5 1.5 0 0 0 9.5 2h-6A1.5 1.5 0 0 0 2 3.5v6A1.5 1.5 0 0 0 3.5 11H5"/></svg>' +
        '<span class="copy-long">Copy Jira Markdown</span><span class="copy-short">Copy</span></button>' +
        '</summary>' +
        '<div class="jira-body">' +
        (j.artifact ? '<p class="jira-artifact"><span class="f-ref-k">Artifact</span>' + inline(j.artifact, { noRefs: true }) + '</p>' : '') +
        '<div class="jira-cols">' +
        '<div><h4 class="jira-h">Problem</h4>' + richBlock(j.problem) + '</div>' +
        '<div><h4 class="jira-h jira-h--fix">Proposed resolution</h4>' + richBlock(pick(j, ['proposal', 'proposedResolution', 'resolution'], '')) + '</div>' +
        '</div></div></details>';
    }).join('');

    var els = Array.prototype.slice.call(list.querySelectorAll('details.jira'));

    function apply() {
      var counts = { all: items.length };
      items.forEach(function (it) { counts[it.g] = (counts[it.g] || 0) + 1; });
      els.forEach(function (d, i) { d.hidden = !(active === 'all' || items[i].g === active); });
      pillsEl.innerHTML = pillsHtml(JIRA_GROUPS, active, counts, 'data-group');
      syncToggle();
    }
    function visible() { return els.filter(function (d) { return !d.hidden; }); }
    function syncToggle() {
      var v = visible();
      var allOpen = v.length > 0 && v.every(function (d) { return d.open; });
      toggle.textContent = allOpen ? 'Collapse all' : 'Expand all';
      toggle.setAttribute('aria-pressed', String(allOpen));
    }

    pillsEl.addEventListener('click', function (e) {
      var b = e.target.closest('[data-group]');
      if (!b) return;
      active = b.getAttribute('data-group');
      apply();
    });
    toggle.addEventListener('click', function () {
      var v = visible();
      var open = !v.every(function (d) { return d.open; });
      v.forEach(function (d) { d.open = open; });
      syncToggle();
    });
    list.addEventListener('toggle', syncToggle, true);
    list.addEventListener('click', function (e) {
      var b = e.target.closest('[data-copy-jira]');
      if (!b) return;
      e.preventDefault();
      e.stopPropagation();
      var it = items[+b.getAttribute('data-copy-jira')];
      if (it) copyText(it.md, b, 'Copied Jira Markdown: ' + (it.j.id || ''));
    });
    // Keep Space/Enter on the copy button from toggling the <details>.
    list.addEventListener('keydown', function (e) {
      if ((e.key === ' ' || e.key === 'Enter') && e.target.closest('[data-copy-jira]')) {
        e.preventDefault();
        e.target.closest('[data-copy-jira]').click();
      }
    });

    apply();
    jiraApi = {
      reveal: function (id) {
        var d = $('jira-' + slug(id));
        if (!d) return null;
        if (d.hidden) { active = 'all'; apply(); }
        d.open = true;
        syncToggle();
        return d;
      }
    };
  }

  /* ------------------------------------------------------------------ *
   * Footer
   * ------------------------------------------------------------------ */

  function renderFooter(data) {
    var groups = [
      { h: 'Implementation', items: [
        ['src/sign.ts', 'Embedded-Provenance signer'],
        ['src/verify.ts', 'Strict sync + async verifier'],
        ['src/canonicalize.ts', 'R6 transforms & targets'],
        ['src/jcs.ts', 'RFC 8785 canonicalizer'],
        ['src/x509.ts', 'Zero-dep X.509 & identity'],
        ['src/', 'Browse all source']
      ] },
      { h: 'Evidence', items: [
        ['test/connectathon-interop.test.ts', 'Live interop regression tests'],
        ['test/signing.test.ts', 'Vector, tamper & round-trip tests'],
        ['fixtures/connectathon/', 'Captured FHIRsmith bundles & JWK'],
        ['out/connectathon-dual-signed-bundle-15.json', 'Cross-impl dual-signed Bundle/15']
      ] },
      { h: 'Write-ups', items: [
        ['CONNECTATHON_REPORT.md', 'Full Markdown report'],
        ['IMPLEMENTATION_NOTES.md', 'Clean-room spec notes'],
        ['README.md', 'Quick start']
      ] }
    ];
    $('repo-links-grid').innerHTML = groups.map(function (g) {
      return '<div class="repo-col"><p class="repo-h">' + esc(g.h) + '</p><ul>' + g.items.map(function (it) {
        return '<li><a href="' + esc(ghUrl(it[0])) + '"' + EXT + '><span class="repo-path">' + esc(it[0]) + '</span><span class="repo-desc">' + esc(it[1]) + '</span></a></li>';
      }).join('') + '</ul></div>';
    }).join('');
    var meta = data.meta || {};
    if (meta.pagesUrl && safeUrl(meta.pagesUrl)) {
      $('footer-note').innerHTML += ' Published at <a href="' + esc(meta.pagesUrl) + '"' + EXT + '>' + esc(meta.pagesUrl.replace(/^https?:\/\//, '').replace(/\/$/, '')) + '</a>.';
    }
  }

  /* ------------------------------------------------------------------ *
   * Navigation: cross-ref jumps, scroll spy, progress
   * ------------------------------------------------------------------ */

  function flash(el) {
    if (!el) return;
    el.classList.remove('is-flash');
    void el.offsetWidth;
    el.classList.add('is-flash');
    setTimeout(function () { el.classList.remove('is-flash'); }, 1800);
  }

  function goTo(el, hash) {
    if (!el) return;
    el.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'center' });
    if (hash && history.replaceState) history.replaceState(null, '', hash);
    flash(el);
  }

  function initJumps() {
    document.addEventListener('click', function (e) {
      var ref = e.target.closest('[data-ref]');
      if (ref) {
        var id = ref.getAttribute('data-ref');
        var el = REFS[id] === 'jira' ? jiraApi && jiraApi.reveal(id) : findingsApi && findingsApi.reveal(id);
        if (el) { e.preventDefault(); goTo(el, '#' + el.id); }
        return;
      }
      var sn = e.target.closest('[data-snippet]');
      if (sn) {
        var t = $('snippet-' + slug(sn.getAttribute('data-snippet')));
        if (t) { e.preventDefault(); goTo(t, '#' + t.id); }
      }
    });

    // Deep links on load (#finding-S1, #jira-JIRA-1, #snippet-curl-jwk)
    var h = decodeURIComponent((location.hash || '').slice(1));
    if (h) {
      var m;
      var el = null;
      if ((m = /^finding-(.+)$/.exec(h)) && findingsApi) el = findingsApi.reveal(m[1]);
      else if ((m = /^jira-(.+)$/.exec(h)) && jiraApi) el = jiraApi.reveal(m[1]);
      if (el) setTimeout(function () { goTo(el); }, 60);
    }
  }

  function initScrollSpy() {
    var sections = Array.prototype.slice.call(document.querySelectorAll('main section.section[id]'));
    var links = Array.prototype.slice.call(document.querySelectorAll('[data-toc]'));
    var mnav = $('mnav-links');
    var bar = $('progress-bar');
    var current = null;

    function setActive(id) {
      if (id === current) return;
      current = id;
      links.forEach(function (a) {
        var on = a.getAttribute('data-toc') === id;
        a.classList.toggle('is-active', on);
        if (on) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
        if (on && mnav && mnav.contains(a)) {
          mnav.scrollTo({ left: a.offsetLeft - (mnav.clientWidth - a.offsetWidth) / 2, behavior: 'smooth' });
        }
      });
    }

    var ticking = false;
    function update() {
      ticking = false;
      var y = window.scrollY || window.pageYOffset;
      var docH = document.documentElement.scrollHeight - window.innerHeight;
      if (bar) bar.style.transform = 'scaleX(' + (docH > 0 ? Math.min(1, y / docH) : 0) + ')';
      var line = window.innerHeight * 0.28;
      var id = null;
      for (var i = 0; i < sections.length; i++) {
        if (sections[i].getBoundingClientRect().top <= line) id = sections[i].id;
      }
      if (docH > 0 && y >= docH - 4) id = sections[sections.length - 1].id;
      setActive(id);
    }
    window.addEventListener('scroll', function () {
      if (!ticking) { ticking = true; requestAnimationFrame(update); }
    }, { passive: true });
    window.addEventListener('resize', update);
    update();
  }

  /* ------------------------------------------------------------------ *
   * Bootstrap
   * ------------------------------------------------------------------ */

  function bootstrap() {
    var data = window.REPORT_DATA;
    if (!data || typeof data !== 'object') { $('data-error-banner').hidden = false; return; }
    var meta = data.meta || {};
    REPO = String(pick(meta, ['repoUrl', 'githubUrl'], DEFAULT_REPO)).replace(/\/+$/, '');
    buildRefIndex(data);

    var steps = [
      ['hero', renderHero], ['overview', renderOverview], ['part1', renderPart1], ['part2', renderPart2],
      ['findings', initFindings], ['snippets', renderSnippets], ['jiras', initJiras], ['footer', renderFooter]
    ];
    steps.forEach(function (s) {
      try { s[1](data); } catch (err) { if (window.console) console.error('[report] ' + s[0] + ' failed:', err); }
    });
    initJumps();
    initScrollSpy();
    document.documentElement.classList.add('is-ready');
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bootstrap);
  else bootstrap();
})();
