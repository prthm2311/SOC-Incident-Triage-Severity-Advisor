/**
 * Report Analyzer Logic
 * Pure logic: reads report text and suggests triage values. No DOM access.
 */

const INCIDENT_RULES = {
  phishing:           [/\bphishing\b/, /\bspear[- ]phishing\b/, /\bcredential harvesting\b/, /\bfake (login|sign-in) page\b/],
  malware_ransomware: [/\bransomware\b/, /\bmalware\b/, /\btrojan\b/, /\bransom note\b/, /\bencrypted by\b/],
  account_compromise: [/\baccount (compromise|takeover)\b/, /\bcompromised (account|credentials)\b/, /\bunauthori[sz]ed (access|login|sign-in)s?\b/, /\bcredential stuffing\b/, /\bbrute[- ]force\b/],
  data_breach:        [/\bdata breach\b/, /\bdata leak\b/, /\bdatabase (was )?(exposed|leaked)\b/, /\bbreach of (personal|customer) data\b/],
  outage_dos:         [/\bdenial[- ]of[- ]service\b/, /\bddos\b/, /\bdos attack\b/, /\bservice (outage|disruption)\b/, /\bflood(ed|ing)? (of )?(traffic|requests)\b/],
  insider:            [/\binsider\b/, /\brogue employee\b/, /\bemployee misuse\b/],
  lost_device:        [/\b(lost|stolen|missing) (laptop|device|phone|usb)\b/]
};

const DATA_RULES = {
  payment:       [/\bcredit card\b/, /\bdebit card\b/, /\bcard numbers?\b/, /\bpayment card\b/, /\bbank account\b/, /\bcvv\b/, /\biban\b/],
  credentials:   [/\bpasswords?\b/, /\bcredentials\b/, /\bapi keys?\b/, /\baccess tokens?\b/, /\bprivate keys?\b/, /\bsecret keys?\b/],
  health:        [/\bpatients?\b/, /\bmedical records?\b/, /\bhealth records?\b/, /\bdiagnos(is|es)\b/],
  customer_pii:  [/\bcustomers?\b/, /\bemail addresses?\b/, /\bphone numbers?\b/, /\bhome addresses?\b/, /\bdates? of birth\b/, /\bpersonal data\b/, /\bpersonally identifiable\b/, /\bpii\b/],
  employee_pii:  [/\bemployees?\b/, /\bpayroll\b/, /\bsalar(y|ies)\b/, /\bhr records?\b/, /\bstaff data\b/],
  ip:            [/\bsource code\b/, /\btrade secrets?\b/, /\bintellectual property\b/, /\bdesign documents?\b/, /\bproprietary\b/],
  confidential:  [/\bcontracts?\b/, /\bpricing\b/, /\broadmaps?\b/, /\bboard minutes\b/, /\bconfidential\b/],
  system:        [/\bconfiguration files?\b/, /\bnetwork diagrams?\b/, /\bfirewall rules\b/, /\bserver logs?\b/, /\bsystem logs?\b/]
};

const STATUS_RULES = {
  exfiltrated: [/\bexfiltrat(ed|ion)\b/, /\bcopied\b/, /\bdownloaded\b/, /\bsent (externally|outside)\b/, /\bleaked\b/, /\bpublished online\b/],
  modified:    [/\bmodified\b/, /\baltered\b/, /\btampered\b/, /\bcorrupted\b/],
  deleted:     [/\bdeleted\b/, /\bencrypted\b/, /\bwiped\b/],
  viewed:      [/\baccessed\b/, /\bviewed\b/, /\bread access\b/]
};

// Likelihood and CIA marker phrases, exactly as in the design spec.
const LIKELIHOOD_MARKERS = {
  4: ["actively spreading", "worm-like behavior", "rapidly escalating"],
  3: ["ongoing attack", "persistent threat", "active compromise"],
  2: ["single user affected", "intermittent"],
  1: ["contained", "isolated", "resolved"]
};
const CIA_MARKERS = {
  confidentiality: ["classified", "private keys", "strictly confidential"],
  integrity:       ["modified records", "unauthorized changes", "data manipulation"],
  availability:    ["system down", "dos", "ddos", "encrypted files"]
};
// Suggested CIA value from the number of non-negated marker hits. Change here only.
const CIA_RULE = { oneMatch: 3, twoOrMore: 4 };

const COUNT_RULE = /\b(\d{1,3}(?:,\d{3})+|\d+)\s+(customer|user|patient|employee|card|record|account|password|file)s?\b/g;

// Negation cues. A match is negated if a cue appears in the 6 words before it,
// or in the first 4 words after it within the same clause.
const NEGATION_CUE = /\b(no|not|nor|without|neither|none|unaffected|ruled out|did not|was not|were not|has not|have not|not been|no evidence|no sign)\b/;
const CLAUSE_BREAK = /[,;:]|\band\b|\bbut\b|\bor\b/;

function escapeRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function phraseRegex(phrase) {
    return new RegExp('\\b' + escapeRegex(phrase) + '\\b');
}

function isNegated(text, idx, len) {
    const before = text.slice(0, idx).trim().split(/\s+/).slice(-6).join(' ');
    const afterClause = text.slice(idx + len).split(CLAUSE_BREAK)[0];
    const after = afterClause.trim().split(/\s+/).filter(Boolean).slice(0, 4).join(' ');
    return NEGATION_CUE.test(before) || NEGATION_CUE.test(after);
}

// Returns one hit per non-negated occurrence of any pattern in any sentence.
function hitsIn(patterns, sentences) {
    const hits = [];
    sentences.forEach(s => {
        patterns.forEach(p => {
            const re = new RegExp(p.source, 'g');
            let m;
            while ((m = re.exec(s.normalized)) !== null) {
                if (!isNegated(s.normalized, m.index, m[0].length)) {
                    hits.push({ page: s.page, sentence: s.original.substring(0, 160), matched: m[0] });
                }
            }
        });
    });
    return hits;
}

function buildRiskSuggestions(sentences) {
    // Likelihood: highest level with at least one non-negated hit wins.
    const levelHits = {};
    [4, 3, 2, 1].forEach(level => {
        levelHits[level] = hitsIn(LIKELIHOOD_MARKERS[level].map(phraseRegex), sentences);
    });
    let likelihood = { value: null, confidence: "None", matched: [], conflicting: false };
    for (const level of [4, 3, 2, 1]) {
        if (levelHits[level].length > 0) {
            const lowerPresent = [1, 2, 3, 4].some(l => l < level && levelHits[l].length > 0);
            likelihood = {
                value: level,
                confidence: levelHits[level].length >= 2 ? "High" : "Medium",
                matched: levelHits[level].slice(0, 3),
                conflicting: lowerPresent
            };
            break;
        }
    }

    // CIA: count non-negated hits per property, then map to a suggested value.
    const cia = {};
    Object.entries(CIA_MARKERS).forEach(([prop, phrases]) => {
        const hits = hitsIn(phrases.map(phraseRegex), sentences);
        if (hits.length === 0) {
            cia[prop] = { value: null, confidence: "None", matched: [] };
        } else if (hits.length === 1) {
            cia[prop] = { value: CIA_RULE.oneMatch, confidence: "Medium", matched: hits };
        } else {
            cia[prop] = { value: CIA_RULE.twoOrMore, confidence: "High", matched: hits.slice(0, 3) };
        }
    });

    return { likelihood, confidentiality: cia.confidentiality, integrity: cia.integrity, availability: cia.availability };
}

const reportAnalyzer = {
    analyze(text) {
        const pages = [text];
        return this._internalAnalyze(pages);
    },

    _internalAnalyze(pages) {
        const pageCount = pages.length;
        let charCount = 0;
        pages.forEach(p => charCount += p.length);

        if (charCount === 0) {
            return {
                pageCount, charCount,
                incidentType: { key: "other", label: "Other", confidence: "None", evidence: [] },
                dataTypes: [],
                status: { key: "unknown", label: "Unknown", confidence: "None", evidence: [] },
                riskSuggestions: buildRiskSuggestions([]),
                counts: [],
                warnings: ["No selectable text found. This may be a scanned PDF. OCR is not supported."]
            };
        }

        const sentences = [];
        pages.forEach((page, pIdx) => {
            page.split(/[.!?;\n]+/).forEach(s => {
                const trimmed = s.trim();
                if (trimmed) {
                    sentences.push({
                        original: trimmed,
                        normalized: trimmed.toLowerCase()
                            .replace(/[\u2018\u2019]/g, "'")
                            .replace(/[\u201C\u201D]/g, '"')
                            .replace(/[\u2013\u2014]/g, '-')
                            .replace(/\s+/g, ' '),
                        page: pIdx + 1
                    });
                }
            });
        });

        // Incident type: most non-negated hits wins; ties go to key order.
        let bestType = "other", maxHits = 0, typeHits = [];
        Object.entries(INCIDENT_RULES).forEach(([type, rules]) => {
            const hits = hitsIn(rules, sentences);
            if (hits.length > maxHits) { maxHits = hits.length; bestType = type; typeHits = hits; }
        });
        let confidence = "None";
        if (maxHits >= 3) confidence = "High";
        else if (maxHits === 2) confidence = "Medium";
        else if (maxHits === 1) confidence = "Low";

        // Data types
        const dataTypes = [];
        Object.entries(DATA_RULES).forEach(([type, rules]) => {
            const hits = hitsIn(rules, sentences);
            if (hits.length > 0) dataTypes.push({ key: type, hits: hits.length, evidence: hits.slice(0, 3) });
        });
        dataTypes.sort((a, b) => b.hits - a.hits);

        // Status: most non-negated hits wins; ties go to order below.
        let bestStatus = "unknown", maxStatusHits = 0, statusHits = [];
        ["exfiltrated", "modified", "deleted", "viewed"].forEach(status => {
            const hits = hitsIn(STATUS_RULES[status], sentences);
            if (hits.length > maxStatusHits) { maxStatusHits = hits.length; bestStatus = status; statusHits = hits; }
        });

        // Counts: evidence only, never sets a field.
        const counts = [];
        sentences.forEach(s => {
            const re = new RegExp(COUNT_RULE.source, 'g');
            let m;
            while ((m = re.exec(s.normalized)) !== null && counts.length < 5) {
                if (!isNegated(s.normalized, m.index, m[0].length)) {
                    counts.push({ page: s.page, text: m[0] });
                }
            }
        });

        const warnings = [];
        if (bestType === "other") {
            warnings.push("Incident type could not be determined from the report.");
        }

        return {
            pageCount, charCount,
            incidentType: {
                key: bestType,
                label: bestType.replace(/_/g, ' ').toUpperCase(),
                confidence: confidence,
                evidence: typeHits.slice(0, 3)
            },
            dataTypes: dataTypes.map(d => ({
                key: d.key,
                label: d.key.replace(/_/g, ' ').toUpperCase(),
                evidence: d.evidence
            })),
            status: {
                key: bestStatus,
                label: bestStatus.replace(/_/g, ' ').toUpperCase(),
                confidence: maxStatusHits >= 2 ? "High" : (maxStatusHits === 1 ? "Medium" : "Low"),
                evidence: statusHits.slice(0, 3)
            },
            riskSuggestions: buildRiskSuggestions(sentences),
            counts,
            warnings
        };
    }
};

if (typeof module !== 'undefined' && module.exports) {
    module.exports = { reportAnalyzer, INCIDENT_RULES, DATA_RULES, STATUS_RULES, LIKELIHOOD_MARKERS, CIA_MARKERS, CIA_RULE, COUNT_RULE };
}