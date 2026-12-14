/**
 * Test suite for report-analyzer.js. Run: node test-analyzer.js
 */
const fs = require('fs');
const path = require('path');
const { reportAnalyzer } = require('./report-analyzer.js');

const A = (t) => reportAnalyzer.analyze(t);
const has = (arr, k) => arr.some(d => d.key === k);
const fixture = (name) => fs.readFileSync(path.join(__dirname, 'fixtures', name), 'utf8').replace(/\s+/g, ' ');

const cases = [
  // ---- base incident / data / status cases ----
  ["1. ransomware encrypted workstations", () => {
    const r = A("A ransomware attack encrypted 340 workstations.");
    return r.incidentType.key === 'malware_ransomware' && r.status.key === 'deleted' && r.dataTypes.length === 0;
  }],
  ["2. exfiltration with customer records (no incident keyword)", () => {
    const r = A("Attackers exfiltrated 12,000 customer records including email addresses.");
    return r.incidentType.key === 'other' && r.incidentType.evidence.length === 0 &&
           r.status.key === 'exfiltrated' && has(r.dataTypes, 'customer_pii');
  }],
  ["3. 'no evidence of exfiltration' is not exfiltrated", () => {
    const r = A("There is no evidence of data exfiltration.");
    return r.status.key === 'unknown' && r.dataTypes.length === 0;
  }],
  ["4. 'No customer passwords were accessed'", () => {
    const r = A("No customer passwords were accessed.");
    return !has(r.dataTypes, 'credentials') && r.status.key !== 'viewed';
  }],
  ["5. unauthorized login with passwords accessed", () => {
    const r = A("Customer passwords were accessed by an unauthorized login.");
    return r.incidentType.key === 'account_compromise' && has(r.dataTypes, 'credentials') && r.status.key === 'viewed';
  }],
  ["6. DDoS outage", () => {
    const r = A("The DDoS attack caused a service outage for 3 hours.");
    return r.incidentType.key === 'outage_dos' && r.status.key === 'unknown';
  }],
  ["7. phishing with credentials and employees", () => {
    const r = A("A phishing email was clicked by 4 employees, who entered their credentials on a fake login page.");
    return r.incidentType.key === 'phishing' && has(r.dataTypes, 'credentials') && has(r.dataTypes, 'employee_pii');
  }],
  ["8. credit card numbers copied", () => {
    const r = A("Credit card numbers were copied from the payment database.");
    return has(r.dataTypes, 'payment') && r.status.key === 'exfiltrated';
  }],
  ["9. insider modified medical records", () => {
    const r = A("Patient medical records were modified by an insider.");
    return r.incidentType.key === 'insider' && has(r.dataTypes, 'health') && r.status.key === 'modified';
  }],
  ["10. 'not encrypted' is negated", () => {
    const r = A("The lost laptop contained source code and was not encrypted.");
    return r.incidentType.key === 'lost_device' && has(r.dataTypes, 'ip') && r.status.key === 'unknown';
  }],
  ["11. encrypted laptop is deleted status", () => {
    const r = A("The laptop was encrypted, so the data was protected.");
    return r.status.key === 'deleted';
  }],
  ["12. stolen device unaffected", () => {
    const r = A("The stolen device was unaffected by the breach.");
    return r.incidentType.key === 'lost_device' && r.status.key === 'unknown';
  }],
  ["13. sign-ins count 2,500 (plural sign-ins)", () => {
    const r = A("Logs show 2,500 unauthorized sign-ins to the account.");
    return r.incidentType.key === 'account_compromise' && r.counts.some(c => c.text.includes('2,500'));
  }],
  ["14. board minutes and contracts downloaded", () => {
    const r = A("Board minutes and contracts were downloaded from the file share.");
    return has(r.dataTypes, 'confidential') && r.status.key === 'exfiltrated';
  }],
  ["15. payroll viewed", () => {
    const r = A("Employee payroll data was viewed by an external party.");
    return has(r.dataTypes, 'employee_pii') && r.status.key === 'viewed';
  }],
  ["16. empty string gives scanned warning", () => {
    const r = A("");
    return r.warnings.some(w => w.includes('scanned')) && r.incidentType.key === 'other';
  }],
  ["17. newsletter gives nothing", () => {
    const r = A("The team reviewed the quarterly newsletter.");
    return r.incidentType.key === 'other' && r.dataTypes.length === 0 && r.status.key === 'unknown';
  }],

  // ---- likelihood ----
  ["L1. 'not contained' gives no likelihood", () => A("The incident is not contained.").riskSuggestions.likelihood.value === null],
  ["L2. 'not actively spreading' is not level 4", () => A("The attack is not actively spreading.").riskSuggestions.likelihood.value !== 4],
  ["L3. two level-4 phrases give 4 (High)", () => {
    const l = A("The malware is actively spreading and rapidly escalating.").riskSuggestions.likelihood;
    return l.value === 4 && l.confidence === 'High';
  }],
  ["L4. single user affected gives 2", () => A("Only a single user affected by the phishing lure reported the problem.").riskSuggestions.likelihood.value === 2],
  ["L5. ongoing attack gives 3", () => A("This is an ongoing attack against the portal.").riskSuggestions.likelihood.value === 3],

  // ---- CIA ----
  ["C1. one confidentiality marker gives 3", () => A("Private keys were exposed.").riskSuggestions.confidentiality.value === 3],
  ["C2. two confidentiality markers give 4", () => A("Private keys were exposed and classified files were leaked.").riskSuggestions.confidentiality.value === 4],
  ["C3. negated integrity marker gives null", () => A("No evidence of data manipulation was found.").riskSuggestions.integrity.value === null],
  ["C4. two availability markers give 4", () => A("The system down status continued and the encrypted files were restored.").riskSuggestions.availability.value === 4],
  ["C5. 'Private keys were not exposed' gives null", () => A("Private keys were not exposed.").riskSuggestions.confidentiality.value === null],

  // ---- full reports ----
  ["D3. demo report 3 gives L4 C4 I4 A4", () => {
    const r = A(fixture('demo3.txt')).riskSuggestions;
    return r.likelihood.value === 4 && r.confidentiality.value === 4 && r.integrity.value === 4 && r.availability.value === 4;
  }],
  ["D4. demo report 4 gives L3 C4 I4 A4", () => {
    const r = A(fixture('demo4.txt')).riskSuggestions;
    return r.likelihood.value === 3 && r.confidentiality.value === 4 && r.integrity.value === 4 && r.availability.value === 4;
  }],
  ["D1. demo report 1 availability is not set by 'ransomware' alone", () => {
    const r = A(fixture('demo1.txt')).riskSuggestions;
    return r.availability.value === null;
  }],

  // ---- empty ----
  ["E1. empty text gives no risk suggestions", () => {
    const r = A("").riskSuggestions;
    return r.likelihood.value === null && r.confidentiality.value === null && r.integrity.value === null && r.availability.value === null;
  }],
];

let passed = 0;
cases.forEach(([name, fn]) => {
  let ok = false, err = null;
  try { ok = fn(); } catch (e) { err = e.message; }
  if (ok) passed++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${err ? '  (error: ' + err + ')' : ''}`);
});
console.log(`\n${passed}/${cases.length} passed`);