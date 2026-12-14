# SOC-Incident-Triage-Severity-Advisor
# SOC Incident Triage & Severity Advisor

A browser-based decision-support tool that helps first responders and SOC analysts triage a security incident. It turns the facts of an incident into a severity level, a risk decision, a recommended risk treatment, and staged do / do-not guidance, then exports the assessment as a PDF.

The tool runs entirely in the browser. Uploaded reports are read locally and are never sent anywhere.

> **Disclaimer:** This tool provides preliminary, first-response triage only. It does not replace your organisation's incident response plan or a qualified SOC professional.

## Why it's useful

- **Consistent triage.** Severity comes from a fixed Likelihood × Impact matrix, so two analysts with the same facts get the same band.
- **Faster first response.** Non-experts get clear, ordered actions (what to do first, what not to do) without needing to know the framework.
- **Transparent reasoning.** Every band, decision and treatment is traceable to the inputs, and the PDF records them.
- **Works offline after loading**, with no accounts, no server and no data leaving the browser.
- **Saves time on report review.** An uploaded incident report can pre-fill suggested values, which the analyst checks before applying.

## Features

### Severity assessment
- **Likelihood (1–4)**: Unlikely / Contained, Possible, Likely, Almost Certain.
- **CIA impact (0–4 each)**: Confidentiality, Integrity and Availability, each rated separately.
- **Derived impact**: the highest of the three CIA ratings.
- **Manual impact override**: the analyst can set impact directly. The override is recorded in the report.
- **4×4 risk matrix**: Likelihood × Impact, with the current cell highlighted live.
- **Severity bands**: Low, Medium, High, Critical, shown on a live gauge and as text.

### Risk decision and treatment
- **Risk decision**: Acceptable, Tolerable or Unacceptable, based on the band.
- **Response target**: the default time to report or escalate for each band (for example, 15 minutes for Critical).
- **Recommended risk treatment**: primary and secondary options from Modify, Avoid, Share or Retain.
- **Treatment tags** on individual actions, showing which treatment option each action implements.

### Guidance
- **Staged Do list**: Contain, Preserve & Document, Report & Escalate, numbered in order.
- **Do-not list** with a reason for each item.
- **Incident-type guidance**: phishing, malware/ransomware, account compromise, data breach, outage/DoS, insider activity, lost or stolen device, and other.
- **Flag-specific guidance**: extra items when malicious intent, data exfiltration, business disruption or external visibility is flagged.
- **Legal reporting note**: reminds the user that external reporting deadlines (for example, CERT-In's 6 hours in India) may already be running.

### Data context (guidance only; does not change the score)
- **Data types involved**: public, internal, system data, confidential business data, employee or customer personal data, payment data, credentials, health records, intellectual property, other, or not sure. Multiple selections are allowed.
- **Data status**: viewed, copied or exfiltrated, modified, deleted or encrypted, unknown.
- **Suggested Confidentiality** from the selected data types, shown as a hint.

### Incident report import (optional)
- Upload a PDF. The text is read in the browser with pdf.js.
- The analyzer suggests incident type, data types, data status, record counts, and likelihood and CIA values, with the matched sentence and page for each suggestion.
- Negated phrases such as "no evidence of data exfiltration" are ignored.
- Nothing is applied until the analyst clicks Apply (or Apply All).
- Scanned PDFs without selectable text are detected and flagged; OCR is not supported.

### Reporting
- **Downloadable PDF** with the incident summary, timestamp, CIA breakdown, derived and overridden impact, risk decision, treatment, and the full staged guidance with reasons.
- **About modal** with the methodology and sources.

## Standards and sources

The tool is **aligned with** these standards. It is not certified against them.

| Area | Source |
|---|---|
| Likelihood × Impact risk matrix, risk criteria, treatment options | ISO/IEC 27005 concepts |
| Incident phases and classification (simplified) | ISO/IEC 27035 concepts |
| Response guidance content | NIST SP 800-61 Rev. 3, CISA ransomware guidance |
| Legal reporting note | CERT-In directions (India) |

The scales, band boundaries, response targets, and default acceptance criteria are the tool's own defaults. ISO/IEC 27005 expects an organisation to define its own risk criteria, and the tool says so in its About text.

## Limitations

- **Not a replacement for professional response.** It supports triage; the analyst and the organisation's plan make the final decisions.
- **Defaults, not organisational policy.** Band boundaries, response targets and risk criteria should be replaced with the organisation's own.
- **Report reading is keyword-based.** It can miss unusual wording and can produce false positives, for example when a negation comes after a keyword. Always check suggestions before applying them.
- **No OCR.** Scanned PDFs are not read.
- **Guidance is general.** Ransomware and legal-reporting advice in particular should be checked against current official guidance and local law.

## Getting started

1. Clone or download the repository.
2. Keep these files together in one folder: `index.html`, `style.css`, `script.js`, `report-analyzer.js`.
3. Open `index.html` in a modern browser. The PDF export and the report reader load pdf.js and jsPDF from a CDN, so an internet connection is needed for those two features.

No build step or server is required.

### Running the tests

The analyzer has a Node test suite with sample reports.

```bash
node test-analyzer.js
```

Run it from the folder that contains `report-analyzer.js`, `test-analyzer.js` and the `fixtures/` folder. The suite prints PASS or FAIL for each case and a summary line. Known failing cases are documented in the test file and should be read as open issues, not as regressions.

## Project structure

```
index.html            Page layout and About modal
style.css             Dark "SOC" theme, gauge, matrix and review styles
script.js             UI logic: form state, risk calculation, guidance, PDF export, review panel
report-analyzer.js    Report text analysis: incident type, data types, status, counts, likelihood and CIA suggestions
test-analyzer.js      Node test suite for the analyzer
fixtures/             Text extracted from demo reports for testing
```

## Roadmap

- Residual risk after treatment
- Risk record and register export
- Asset, threat and vulnerability fields
- Improved negation handling and a larger test set of real reports
- Mapping of guidance stage names to ISO/IEC 27035 phases after verification against the standard

## Author

Pratham Solanki
