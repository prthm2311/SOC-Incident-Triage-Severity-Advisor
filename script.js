/**
 * SOC Incident Triage & Severity Advisor
 * Logic Layer: Scoring Engine & Real-time Binding
 */

const CONFIG = {
    bands: [
        { label: 'LOW', class: 'text-low', rotation: -67.5, color: 'bg-low' },
        { label: 'MEDIUM', class: 'text-medium', rotation: -22.5, color: 'bg-medium' },
        { label: 'HIGH', class: 'text-high', rotation: 22.5, color: 'bg-high' },
        { label: 'CRITICAL', class: 'text-critical', rotation: 67.5, color: 'bg-critical' }
    ]
};

const DATA_CATEGORIES = [
  { key: "public",          label: "Public information",                                   conf: 1 },
  { key: "internal",        label: "Internal business information",                        conf: 2 },
  { key: "system",          label: "System data (configs, network diagrams, logs)",        conf: 2 },
  { key: "confidential",    label: "Confidential business info (contracts, pricing, plans)", conf: 3 },
  { key: "employee_pii",    label: "Employee personal data (HR, payroll)",                 conf: 3 },
  { key: "customer_pii",    label: "Customer personal data (names, emails, addresses)",    conf: 3 },
  { key: "payment",         label: "Payment or bank data",                                 conf: 3 },
  { key: "credentials",     label: "Login credentials or keys",                            conf: 4 },
  { key: "health",          label: "Health records",                                       conf: 4 },
  { key: "ip",              label: "Trade secrets, source code or intellectual property",   conf: 4 },
  { key: "other",           label: "Other (describe below)",                               conf: 3 },
  { key: "unsure",          label: "Not sure yet",                                         conf: 3 }
];

const DATA_STATUS = [
  { key: "viewed",     label: "Viewed or accessed",          hint: "Confidentiality is the main concern." },
  { key: "exfiltrated",label: "Copied or exfiltrated",       hint: "Consider Confidentiality 3 or higher." },
  { key: "modified",   label: "Modified or corrupted",       hint: "Consider Integrity 3 or higher." },
  { key: "deleted",    label: "Deleted or encrypted",        hint: "Consider Availability 3 or higher." },
  { key: "unknown",    label: "Unknown",                     hint: "Until confirmed, assume the worse case for the data you suspect." }
];

const RESPONSE_TARGETS = {
    LOW:      "Report within 24 hours (next business day).",
    MEDIUM:   "Report within 4 hours (same working day).",
    HIGH:     "Escalate to the security team within 1 hour.",
    CRITICAL: "Escalate immediately (target: within 15 minutes) and treat as an active emergency."
};

const RISK_MATRIX = [
    ["LOW", "LOW", "MEDIUM", "MEDIUM"],        // Likelihood 1
    ["LOW", "MEDIUM", "HIGH", "HIGH"],        // Likelihood 2
    ["MEDIUM", "HIGH", "HIGH", "CRITICAL"],   // Likelihood 3
    ["MEDIUM", "HIGH", "CRITICAL", "CRITICAL"] // Likelihood 4
];

const classifySeverity = (l, i) => RISK_MATRIX[l - 1][i - 1];

const RISK_DECISIONS = {
    'LOW': 'ACCEPTABLE',
    'MEDIUM': 'TOLERABLE',
    'HIGH': 'UNACCEPTABLE',
    'CRITICAL': 'UNACCEPTABLE'
};

const TREATMENT_DEFINITIONS = {
  MODIFY: "Apply or strengthen controls to reduce the likelihood or impact.",
  AVOID:  "Stop the risky activity or remove the asset from exposure.",
  SHARE:  "Transfer part of the risk or responsibility to a third party.",
  RETAIN: "Accept the risk knowingly and monitor it."
};

// Recommended treatment per severity band, per ISO/IEC 27005 treatment options.
const RECOMMENDED_TREATMENT = {
  LOW:      { primary: "RETAIN", secondary: [] },
  MEDIUM:   { primary: "MODIFY", secondary: ["RETAIN"] },
  HIGH:     { primary: "MODIFY", secondary: ["SHARE"] },
  CRITICAL: { primary: "AVOID",  secondary: ["MODIFY", "SHARE"] }
};

// --- REPORT ANALYZER INTEGRATION ---

async function extractPdfPages(file) {
    if (file.size > 10 * 1024 * 1024) {
        alert('PDF is too large (max 10MB)');
        return null;
    }
    try {
        const arrayBuffer = await file.arrayBuffer();
        const pdf = await pdfjsLib.getDocument({ data: arrayBuffer }).promise;
        let fullText = '';
        for (let i = 1; i <= pdf.numPages; i++) {
            const page = await pdf.getPage(i);
            const textContent = await page.getTextContent();
            fullText += textContent.items.map(item => item.str).join(' ') + ' ';
        }
        return fullText;
    } catch (err) {
        console.error('PDF Extraction Error:', err);
        alert('Failed to read PDF. Please ensure it is a valid document.');
        return null;
    }
}

async function handleReportFile(file) {
    const text = await extractPdfPages(file);
    if (!text) return;

    // Use the reportAnalyzer global from report-analyzer.js
    if (typeof reportAnalyzer === 'undefined') {
        alert('Report Analyzer engine not loaded.');
        return;
    }

    const analysis = reportAnalyzer.analyze(text);
    renderReview(analysis);
}

function renderReview(analysis) {
    const rs = analysis.riskSuggestions || {};
    const LIKELIHOOD_LABELS = {
        1: '1 - Unlikely / Contained', 2: '2 - Possible', 3: '3 - Likely', 4: '4 - Almost Certain'
    };
    const likelihood = (rs.likelihood && rs.likelihood.value > 1) ? {
        value: rs.likelihood.value,
        label: LIKELIHOOD_LABELS[rs.likelihood.value],
        confidence: rs.likelihood.confidence,
        note: '',
        ignored: []
    } : null;
    const cia = {
        confidentiality: { value: rs.confidentiality && rs.confidentiality.value > 0 ? rs.confidentiality.value : null, ignored: [] },
        integrity:       { value: rs.integrity && rs.integrity.value > 0 ? rs.integrity.value : null, ignored: [] },
        availability:    { value: rs.availability && rs.availability.value > 0 ? rs.availability.value : null, ignored: [] }
    };
    const reviewPanel = document.getElementById('report-review-panel');
    if (!reviewPanel) return;

    reviewPanel.innerHTML = `
        <div class="review-container">
            <h3 class="review-title">Suggested Triage Values</h3>
            <p class="review-note">The tool found evidence for the following. Click "Apply" to use them.</p>
            
            <div class="review-section">
                <div class="review-item">
                    <span class="review-label">Incident Type:</span>
                    <span class="review-value ${analysis.incidentType.confidence === 'High' ? 'conf-high' : 'conf-med'}">
                        ${analysis.incidentType.label} (${analysis.incidentType.confidence})
                    </span>
                    <button class="apply-btn" data-type="incidentType" data-value="${analysis.incidentType.key}">Apply</button>
                </div>
                ${analysis.dataTypes.length > 0 ? `
                <div class="review-item">
                    <span class="review-label">Data Types:</span>
                    <span class="review-value">${analysis.dataTypes.map(d => d.label).join(', ')}</span>
                    <button class="apply-btn" data-type="dataTypes" data-value="${analysis.dataTypes.map(d => d.key).join(',')}">Apply</button>
                </div>` : ''}
                ${analysis.status.confidence !== 'Low' ? `
                <div class="review-item">
                    <span class="review-label">Data Status:</span>
                    <span class="review-value">${analysis.status.label} (${analysis.status.confidence})</span>
                    <button class="apply-btn" data-type="status" data-value="${analysis.status.key}">Apply</button>
                </div>` : ''}
                ${likelihood ? `
                <div class="review-item">
                    <span class="review-label">Likelihood:</span>
                    <span class="review-value">${likelihood.label} (${likelihood.confidence}) ${likelihood.note}</span>
                    <button class="apply-btn" data-type="likelihood" data-value="${likelihood.value}">Apply</button>
                </div>` : ''}
                ${cia.confidentiality.value !== null ? `
                <div class="review-item">
                    <span class="review-label">Confidentiality:</span>
                    <span class="review-value">Impact ${cia.confidentiality.value}</span>
                    <button class="apply-btn" data-type="confidentiality" data-value="${cia.confidentiality.value}">Apply</button>
                </div>` : ''}
                ${cia.integrity.value !== null ? `
                <div class="review-item">
                    <span class="review-label">Integrity:</span>
                    <span class="review-value">Impact ${cia.integrity.value}</span>
                    <button class="apply-btn" data-type="integrity" data-value="${cia.integrity.value}">Apply</button>
                </div>` : ''}
                ${cia.availability.value !== null ? `
                <div class="review-item">
                    <span class="review-label">Availability:</span>
                    <span class="review-value">Impact ${cia.availability.value}</span>
                    <button class="apply-btn" data-type="availability" data-value="${cia.availability.value}">Apply</button>
                </div>` : ''}
            </div>
            ${false ? `
            <div class="review-ignored">
                <span class="ignored-label">Ignored (negated):</span>
                ${[... (likelihood?.ignored || []), ... (cia.ignored || [])].slice(0, 3).map(i => 
                    `<span>'${i.phrase}' (pg ${i.page})</span>`
                ).join(', ')}
            </div>` : ''}
            <div class="review-actions">
                <button id="apply-all-suggestions" class="btn-primary">Apply All Valid Suggestions</button>
                <button id="close-review" class="btn-secondary">Dismiss</button>
            </div>
        </div>
    `;

    reviewPanel.style.display = 'block';

    reviewPanel.querySelectorAll('.apply-btn').forEach(btn => {
        btn.onclick = () => applySuggestion(btn.dataset.type, btn.dataset.value);
    });

    document.getElementById('apply-all-suggestions').onclick = () => {
        if (analysis.incidentType.key !== 'other') applySuggestion('incidentType', analysis.incidentType.key);
        if (analysis.dataTypes.length > 0) applySuggestion('dataTypes', analysis.dataTypes.map(d => d.key).join(','));
        if (analysis.status.key !== 'unknown' && analysis.status.confidence !== 'Low') applySuggestion('status', analysis.status.key);
        if (likelihood) applySuggestion('likelihood', likelihood.value);
        if (cia.confidentiality.value !== null) applySuggestion('confidentiality', cia.confidentiality.value);
        if (cia.integrity.value !== null) applySuggestion('integrity', cia.integrity.value);
        if (cia.availability.value !== null) applySuggestion('availability', cia.availability.value);
        
        updateDataHints();
        updateUI();
    };

    document.getElementById('close-review').onclick = () => {
        reviewPanel.style.display = 'none';
    };
}

function applySuggestion(type, value) {
    switch(type) {
        case 'incidentType':
            document.getElementById('incident-type').value = value;
            break;
        case 'dataTypes':
            const keys = value.split(',');
            document.querySelectorAll('.data-category-check').forEach(cb => {
                cb.checked = keys.includes(cb.value);
            });
            break;
        case 'status':
            document.getElementById('data-status').value = value;
            break;
        case 'discoveryTime':
            document.getElementById('discovery-time').value = value;
            break;
        case 'likelihood':
            document.getElementById('likelihood').value = value;
            break;
        case 'confidentiality':
            document.getElementById('confidentiality').value = value;
            break;
        case 'integrity':
            document.getElementById('integrity').value = value;
            break;
        case 'availability':
            document.getElementById('availability').value = value;
            break;
    }
    updateDataHints();
    updateUI();
}


function populateDataControls() {
    const group = document.getElementById('data-category-group');
    if (group) {
        group.innerHTML = '';
        DATA_CATEGORIES.forEach(cat => {
            const label = document.createElement('label');
            label.className = 'checkbox-container';
            const input = document.createElement('input');
            input.type = 'checkbox';
            input.className = 'data-category-check';
            input.value = cat.key;
            const span = document.createElement('span');
            span.className = 'checkmark';
            label.append(input, span, document.createTextNode(' ' + cat.label));
            group.appendChild(label);
        });
    }

    const statusSelect = document.getElementById('data-status');
    if (statusSelect) {
        statusSelect.innerHTML = '<option value="">Select status...</option>';
        DATA_STATUS.forEach(stat => {
            const opt = document.createElement('option');
            opt.value = stat.key;
            opt.textContent = stat.label;
            statusSelect.appendChild(opt);
        });
    }
}

function getDataInputs() {
    const checked = Array.from(document.querySelectorAll('.data-category-check:checked'))
        .map(cb => cb.value);
    const otherText = document.getElementById('other-data-text')?.value.trim() || '';
    const status = document.getElementById('data-status')?.value || '';
    return { categories: checked, otherText, status };
}

function updateDataHints() {
    const { categories, status } = getDataInputs();
    const hintEl = document.getElementById('category-hint');
    if (hintEl) {
        if (categories.length === 0) {
            hintEl.textContent = "Select the data types involved to see a suggested Confidentiality level.";
        } else {
            const suggested = Math.max(...categories.map(k => DATA_CATEGORIES.find(c => c.key === k).conf));
            hintEl.textContent = `Suggested Confidentiality: ${suggested} (guidance only, based on the highest data type selected).`;
        }
    }

    const otherWrapper = document.getElementById('other-data-wrapper');
    if (otherWrapper) {
        const isOtherChecked = categories.includes('other');
        otherWrapper.style.display = isOtherChecked ? 'block' : 'none';
        if (!isOtherChecked) document.getElementById('other-data-text').value = '';
    }

    const statusHintEl = document.getElementById('status-hint');
    if (statusHintEl) {
        const statusData = DATA_STATUS.find(s => s.key === status);
        statusHintEl.textContent = statusData ? statusData.hint : "";
    }
}

const STAGES = ["CONTAIN", "PRESERVE & DOCUMENT", "REPORT & ESCALATE"];

const GUIDANCE = {
  general: {
    do: [
      { stage: "CONTAIN", text: "Stop using the affected device or account for normal work until IT or security says it is safe.", why: "Continued use can spread the problem or overwrite evidence.", treatment: "AVOID", bands: ["MEDIUM","HIGH","CRITICAL"] },
      { stage: "PRESERVE & DOCUMENT", text: "Write down what you saw, when you saw it, and what you did, with timestamps.", why: "An accurate timeline is the most useful thing you can give responders." },
      { stage: "PRESERVE & DOCUMENT", text: "Take screenshots or phone photos of any alerts, messages or error screens.", why: "Screen content can disappear and is evidence." },
      { stage: "REPORT & ESCALATE", text: "Tell your IT or security contact through a trusted channel (phone or in person) and follow your organization's incident response plan if one exists.", why: "Trained responders should take over as early as possible." }
    ],
    dont: [
      { text: "Do not delete files, emails or logs.", why: "They are evidence and responders need them." },
      { text: "Do not try to fix, clean or reinstall the system yourself.", why: "You can destroy evidence or make things worse." },
      { text: "Do not assume it is over because the symptoms stopped.", why: "Attackers often stay hidden or return." },
      { text: "Do not discuss the incident on social media or public channels. Share details only with people who need to know.", why: "Premature or inaccurate disclosure can cause harm and legal problems." }
    ]
  },
  byType: {
    phishing: {
      do: [
        { stage: "CONTAIN", text: "If you clicked a link or opened an attachment, disconnect the device from the network now and tell IT.", why: "A single click can silently install malware.", treatment: "AVOID" },
        { stage: "CONTAIN", text: "If you entered a password on the linked page, change it right away from a different, trusted device and tell IT so sessions can be revoked.", why: "The attacker may already have the password.", treatment: "MODIFY" },
        { stage: "PRESERVE & DOCUMENT", text: "Keep the original email and use your mail client's Report Phishing option if it has one.", why: "IT needs the full headers and links to block the campaign and find who else received it." },
        { stage: "REPORT & ESCALATE", text: "Report the message to IT or security instead of forwarding it to colleagues.", why: "Forwarding spreads the risk." }
      ],
      dont: [
        { text: "Do not click links or open attachments in the message again.", why: "They may be malicious." },
        { text: "Do not reply to the sender or call numbers given in the message.", why: "It confirms your address is active and invites further social engineering." }
      ]
    },
    malware_ransomware: {
      do: [
        { stage: "CONTAIN", text: "Disconnect the device from the network immediately (unplug the cable, turn Wi-Fi off). Keep it powered on if you can.", why: "Stops spread to other devices and shared drives. Powering off can erase evidence held in memory.", treatment: "AVOID" },
        { stage: "CONTAIN", text: "If you cannot disconnect it and files are still being encrypted or the problem is spreading, power the device off.", why: "Stopping the spread matters more than preserving memory evidence.", treatment: "AVOID" },
        { stage: "CONTAIN", text: "Isolate backup drives and do not connect them to affected systems.", why: "Backups are your recovery path and ransomware targets them.", treatment: "MODIFY" },
        { stage: "PRESERVE & DOCUMENT", text: "Photograph or screenshot any ransom note and record the filenames, file extensions and messages shown.", why: "Responders use these to identify the malware family." },
        { stage: "REPORT & ESCALATE", text: "Tell IT or security immediately and list other devices or shared folders that may be affected.", why: "Responders need the scope to contain it." }
      ],
      dont: [
        { text: "Do not pay or negotiate with the attackers yourself.", why: "Payment does not guarantee recovery. The decision belongs to senior management with legal and law-enforcement advice." },
        { text: "Do not connect other devices, USB drives or backups to the affected system.", why: "They can become infected or encrypted." }
      ]
    },
    account_compromise: {
      do: [
        { stage: "CONTAIN", text: "Change the account password from a different, trusted device, using a strong unique password.", why: "A password typed on a compromised device can be captured.", treatment: "MODIFY" },
        { stage: "CONTAIN", text: "Turn on or check multi-factor authentication and sign out of all other sessions if the service allows.", why: "Blocks the attacker even if they still hold the old password.", treatment: "MODIFY" },
        { stage: "CONTAIN", text: "Change the password on any other account that used the same or a similar password.", why: "Attackers try stolen passwords on other services.", treatment: "MODIFY" },
        { stage: "PRESERVE & DOCUMENT", text: "Note and screenshot any unfamiliar sign-ins, new devices, mail forwarding rules or changed recovery details.", why: "They show what the attacker did and when." },
        { stage: "REPORT & ESCALATE", text: "Report it to IT or security so the account can be locked and its activity reviewed.", why: "Only responders can check for further damage." }
      ],
      dont: [
        { text: "Do not keep using the compromised account until IT confirms it is secure.", why: "The attacker may still have access." },
        { text: "Do not use the compromised account or its email to discuss the incident.", why: "The attacker may be reading it." }
      ]
    },
    data_breach: {
      do: [
        { stage: "CONTAIN", text: "If you can do it safely, cut off the exposure (for example revoke a public sharing link or disconnect the affected system) without deleting anything.", why: "Stops more data leaving while keeping evidence.", treatment: "AVOID" },
        { stage: "PRESERVE & DOCUMENT", text: "Note what data may be involved (type, amount, whose data) and how and when the exposure was discovered.", why: "The scope decides legal duties and who must be notified." },
        { stage: "REPORT & ESCALATE", text: "Report immediately to IT or security and to management, and involve the legal or data-protection contact early.", why: "Laws and contracts can set strict reporting deadlines (for example, in India CERT-In expects specified incidents to be reported within 6 hours of noticing). Only legal and management can decide what to report." }
      ],
      dont: [
        { text: "Do not notify customers, regulators or the media yourself.", why: "Notifications must be accurate, approved and coordinated." },
        { text: "Do not assume a small amount of data means a small problem.", why: "Even a few records of sensitive data can trigger legal duties." }
      ]
    },
    outage_dos: {
      do: [
        { stage: "CONTAIN", text: "Contact your internet, hosting or cloud provider and ask whether they can see and filter the traffic.", why: "Providers can often block floods upstream.", treatment: "SHARE" },
        { stage: "PRESERVE & DOCUMENT", text: "Record when the outage started, what users see, and which services are affected.", why: "This helps tell an attack from a fault." },
        { stage: "REPORT & ESCALATE", text: "Tell IT or security and the owners of affected services, and treat it as a possible attack until confirmed otherwise.", why: "Outages can distract from, or be part of, a larger intrusion." }
      ],
      dont: [
        { text: "Do not repeatedly restart servers or services before the cause is known.", why: "Restarts can erase evidence and worsen instability." },
        { text: "Do not dismiss it as a routine fault if several users or services are affected.", why: "Widespread impact suggests more than a local problem." }
      ]
    },
    insider: {
      do: [
        { stage: "CONTAIN", text: "Ask IT or security (not the person) to review and, if needed, restrict that person's access.", why: "Access changes should be quiet, controlled and approved.", treatment: "MODIFY" },
        { stage: "PRESERVE & DOCUMENT", text: "Write down what you observed, with dates. Leave collecting evidence to IT or security.", why: "Evidence gathered by untrained staff can be challenged or damaged." },
        { stage: "REPORT & ESCALATE", text: "Report to IT or security and involve HR or legal early.", why: "Insider cases involve employment and legal processes as well as technical ones." }
      ],
      dont: [
        { text: "Do not confront the person or warn them.", why: "It can lead to evidence destruction and compromise a formal investigation." },
        { text: "Do not discuss suspicions with coworkers.", why: "It protects the investigation and avoids wrongly accusing someone." }
      ]
    },
    lost_device: {
      do: [
        { stage: "CONTAIN", text: "Report the loss immediately so the device can be locked or remotely wiped and its accounts secured.", why: "The data stays at risk until the device is locked.", treatment: "MODIFY" },
        { stage: "CONTAIN", text: "Change the passwords of accounts that were signed in on the device.", why: "Prevents access through saved sessions.", treatment: "MODIFY" },
        { stage: "PRESERVE & DOCUMENT", text: "Note when and where you last had it, what data it held, and whether it was encrypted.", why: "This decides how serious the exposure is." },
        { stage: "REPORT & ESCALATE", text: "If it may have been stolen, tell IT or security and follow your policy on reporting to the police.", why: "A police report may be needed for insurance or legal purposes.", treatment: "SHARE" }
      ],
      dont: [
        { text: "Do not wait to see if it turns up before reporting it.", why: "Delay gives anyone who has it more time." },
        { text: "Do not rely on the screen lock alone to protect the data.", why: "A screen lock is not the same as disk encryption." }
      ]
    },
    other: {
      do: [
        { stage: "PRESERVE & DOCUMENT", text: "Write down exactly what seems wrong and why it worries you.", why: "Specific details help responders decide quickly." },
        { stage: "REPORT & ESCALATE", text: "Report it even if you are unsure it is a security incident and let IT or security decide.", why: "Early reports cost less than late discoveries." }
      ],
      dont: [
        { text: "Do not wait for more proof before raising it.", why: "Delay lets a real incident grow." }
      ]
    }
  },
  byFlag: {
    malicious_intent: {
      label: "Malicious intent",
      do: [
        { stage: "REPORT & ESCALATE", text: "Report by phone or in person, not by email or chat from the affected system.", why: "The attacker may be monitoring those channels." }
      ],
      dont: [
        { text: "Do not alert, confront or reply to the suspected attacker.", why: "It may cause them to destroy evidence, escalate or change tactics." }
      ]
    },
    data_exfiltration: {
      label: "Suspected data exfiltration",
      do: [
        { stage: "CONTAIN", text: "If it is safe, disconnect the affected system from the network to stop further transfer.", why: "Limits how much more data can leave.", treatment: "AVOID" },
        { stage: "REPORT & ESCALATE", text: "Tell management and legal early.", why: "Laws and contracts may require notifying regulators or affected people within strict deadlines." }
      ],
      dont: []
    },
    business_disruption: {
      label: "Business process disruption",
      do: [
        { stage: "REPORT & ESCALATE", text: "Tell your manager so the business can switch to manual or backup procedures.", why: "Reduces operational harm while responders work.", treatment: "MODIFY" }
      ],
      dont: []
    },
    external_visibility: {
      label: "External visibility / reputation risk",
      do: [
        { stage: "REPORT & ESCALATE", text: "Send all questions from customers, media or social media to the person designated for communications.", why: "One accurate, approved message avoids confusion and legal risk." }
      ],
      dont: [
        { text: "Do not comment publicly or confirm details to outsiders.", why: "Unapproved statements can be inaccurate and create legal exposure." }
      ]
    }
  }
};


function buildGuidance(assessment) {
    const { bandLabel, incidentType, flags } = assessment;
    const result = { do: [], dont: [] };

    const rawDos = [];
    if (GUIDANCE.byType[incidentType]) {
        rawDos.push(...(GUIDANCE.byType[incidentType].do || []).map(item => ({...item, source: 'type'})));
    }
    flags.forEach(flagKey => {
        if (GUIDANCE.byFlag[flagKey]) {
            const label = GUIDANCE.byFlag[flagKey].label;
            rawDos.push(...(GUIDANCE.byFlag[flagKey].do || []).map(item => ({...item, source: 'flag', flagLabel: label})));
        }
    });
    rawDos.push(...(GUIDANCE.general.do || []).map(item => ({...item, source: 'general'})));

    const seenTexts = new Set();
    const filteredDos = rawDos.filter(item => {
        if (item.bands && !item.bands.includes(bandLabel)) return false;
        if (seenTexts.has(item.text)) return false;
        seenTexts.add(item.text);
        return true;
    });

    result.do = STAGES.map(stage => {
        const items = filteredDos.filter(item => item.stage === stage);
        return { stage, items };
    }).filter(group => group.items.length > 0);

    const rawDonts = [];
    if (GUIDANCE.byType[incidentType]) {
        rawDonts.push(...(GUIDANCE.byType[incidentType].dont || []).map(item => ({...item, source: 'type'})));
    }
    flags.forEach(flagKey => {
        if (GUIDANCE.byFlag[flagKey]) {
            const label = GUIDANCE.byFlag[flagKey].label;
            rawDonts.push(...(GUIDANCE.byFlag[flagKey].dont || []).map(item => ({...item, source: 'flag', flagLabel: label})));
        }
    });
    rawDonts.push(...(GUIDANCE.general.dont || []).map(item => ({...item, source: 'general'})));

    const seenDontTexts = new Set();
    result.dont = rawDonts.filter(item => {
        if (seenDontTexts.has(item.text)) return false;
        seenDontTexts.add(item.text);
        return true;
    });

    return result;
}

function updateUI() {
    const likelihood = Number(document.getElementById('likelihood').value);
    
    const conf = Number(document.getElementById('confidentiality').value);
    const integ = Number(document.getElementById('integrity').value);
    const avail = Number(document.getElementById('availability').value);
    const isOverride = document.getElementById('impact-override').checked;
    const incidentType = document.getElementById('incident-type').value;
    
    let impact = Math.max(conf, integ, avail);
    if (impact < 1) impact = 1;
    document.getElementById('impact-level').disabled = !isOverride;
    if (isOverride) {
        impact = Number(document.getElementById('impact-level').value);
    }

    const bandLabel = classifySeverity(likelihood, impact);
    const band = CONFIG.bands.find(item => item.label === bandLabel);
    const flags = Array.from(document.querySelectorAll('.impact-flag:checked')).map(f => {
        const map = {
            'malicious': 'malicious_intent',
            'exfiltration': 'data_exfiltration',
            'disruption': 'business_disruption',
            'visibility': 'external_visibility'
        };
        return map[f.dataset.flag];
    });

    const assessment = { likelihood, impact, bandLabel, incidentType, flags };

    const bandEl = document.getElementById('severity-band');
    bandEl.textContent = bandLabel;
    bandEl.className = `severity-text ${band.class}`;

    document.getElementById('severity-classification').textContent = `Likelihood ${likelihood} x Impact ${impact}`;

    const needle = document.getElementById('severity-gauge');
    if (needle) {
        // Ensure we use the absolute rotation value from CONFIG
        needle.style.transform = `rotate(${band.rotation}deg)`;
    }

    const decisionEl = document.getElementById('risk-decision');
    const evalTextEl = document.getElementById('risk-eval-text');
    const targetEl = document.getElementById('response-target');
    const regNoteEl = document.getElementById('regulatory-note');

    if (decisionEl) {
        const decision = RISK_DECISIONS[bandLabel];
        decisionEl.textContent = decision;
        decisionEl.className = `badge badge-${decision.toLowerCase()}`;
    }
    if (evalTextEl) {
        evalTextEl.textContent = `Risk is classified as ${bandLabel} and is ${RISK_DECISIONS[bandLabel]}.`;
    }
    if (targetEl) {
        targetEl.textContent = `Response Target: ${RESPONSE_TARGETS[bandLabel]}`;
    }

    const treatmentEl = document.getElementById('recommended-treatment');
    if (treatmentEl) {
        renderTreatment(bandLabel);
    }

    const guidance = buildGuidance(assessment);
    const doList = document.getElementById('do-list');
    const dontList = document.getElementById('dont-list');

    doList.innerHTML = '';
    let globalDoCount = 1;

    guidance.do.forEach(group => {
        const stageHeader = document.createElement('span');
        stageHeader.className = 'guidance-stage';
        stageHeader.textContent = group.stage;
        doList.appendChild(stageHeader);

        group.items.forEach(item => {
            const itemDiv = document.createElement('div');
            itemDiv.className = 'guidance-item';
            
            const textSpan = document.createElement('span');
            textSpan.className = 'guidance-text';
            textSpan.textContent = `${globalDoCount++}. ${item.text}`;
            
            const whySpan = document.createElement('span');
            whySpan.className = 'guidance-why';
            whySpan.textContent = item.why;

            const badgeRow = document.createElement('div');
            badgeRow.className = 'guidance-badge-row';
            if (item.treatment) {
                const badge = document.createElement('span');
                badge.className = 'treatment-badge';
                badge.textContent = item.treatment;
                badgeRow.appendChild(badge);
            }
            if (item.source === 'flag') {
                const label = document.createElement('span');
                label.className = 'flag-label';
                label.textContent = `Because: ${item.flagLabel}`;
                badgeRow.appendChild(label);
            }

            itemDiv.appendChild(textSpan);
            itemDiv.appendChild(whySpan);
            if (badgeRow.children.length > 0) itemDiv.appendChild(badgeRow);
            doList.appendChild(itemDiv);
        });
    });

    dontList.innerHTML = '';
    guidance.dont.forEach(item => {
        const itemDiv = document.createElement('div');
        itemDiv.className = 'guidance-item';
        
        const textSpan = document.createElement('span');
        textSpan.className = 'guidance-text';
        textSpan.textContent = item.text;
        
        const whySpan = document.createElement('span');
        whySpan.className = 'guidance-why';
        whySpan.textContent = item.why;

        itemDiv.appendChild(textSpan);
        itemDiv.appendChild(whySpan);
        dontList.appendChild(itemDiv);
    });

    renderRiskMatrix(likelihood, impact);

    const exportBtn = document.getElementById('export-pdf');
    if (exportBtn) exportBtn.disabled = false;
}

function renderRiskMatrix(activeLikelihood, activeImpact) {
    const matrix = document.getElementById('risk-matrix');
    if (!matrix) return;

    matrix.replaceChildren();
    const corner = document.createElement('div');
    corner.className = 'matrix-header matrix-corner';
    corner.textContent = 'Likelihood / Impact';
    matrix.appendChild(corner);

    for (let impact = 1; impact <= 4; impact++) {
        const header = document.createElement('div');
        header.className = 'matrix-header';
        header.textContent = `Impact ${impact}`;
        matrix.appendChild(header);
    }

    for (let likelihood = 1; likelihood <= 4; likelihood++) {
        const rowHeader = document.createElement('div');
        rowHeader.className = 'matrix-header matrix-row-header';
        rowHeader.textContent = `Likelihood ${likelihood}`;
        matrix.appendChild(rowHeader);

        for (let impact = 1; impact <= 4; impact++) {
            const band = classifySeverity(likelihood, impact);
            const cell = document.createElement('div');
            cell.className = `matrix-cell bg-${band.toLowerCase()}`;
            cell.textContent = band;
            if (likelihood === activeLikelihood && impact === activeImpact) {
                cell.classList.add('active');
            }
            matrix.appendChild(cell);
        }
    }
}

function renderTreatment(bandLabel) {
  const container = document.getElementById('recommended-treatment');
  if (!container) return;
  const rec = RECOMMENDED_TREATMENT[bandLabel];
  container.replaceChildren();

  const primaryRow = document.createElement('div');
  primaryRow.className = 'treatment-primary';
  const primaryBadge = document.createElement('span');
  primaryBadge.className = 'treatment-badge treatment-badge-primary';
  primaryBadge.textContent = rec.primary;
  const primaryText = document.createElement('span');
  primaryText.className = 'treatment-definition';
  primaryText.textContent = TREATMENT_DEFINITIONS[rec.primary];
  primaryRow.append(primaryBadge, primaryText);
  container.appendChild(primaryRow);

  if (rec.secondary.length > 0) {
    const secRow = document.createElement('div');
    secRow.className = 'treatment-secondary';
    const label = document.createElement('span');
    label.className = 'treatment-definition';
    label.textContent = 'Also consider: ';
    secRow.appendChild(label);
    rec.secondary.forEach(key => {
      const b = document.createElement('span');
      b.className = 'treatment-badge';
      b.textContent = key;
      secRow.appendChild(b);
    });
    container.appendChild(secRow);
  }
}

async function generatePDF() {

    // Verify that jsPDF was loaded correctly
    if (
        typeof window.jspdf === 'undefined' ||
        typeof window.jspdf.jsPDF === 'undefined'
    ) {
        console.error(
            'jsPDF is not loaded correctly.',
            window.jspdf
        );

        alert(
            'PDF library failed to load. Please refresh the page and try again.'
        );

        return;
    }

    const { jsPDF } = window.jspdf;

    try {
        // Create A4 portrait PDF
        const doc = new jsPDF({
            orientation: 'portrait',
            unit: 'mm',
            format: 'a4'
        });

        const pageWidth = doc.internal.pageSize.getWidth();
        const pageHeight = doc.internal.pageSize.getHeight();
        const margin = 15;
        const contentWidth = pageWidth - (margin * 2);
        const lineH = 5;
        let y = 20;

        const FONT_MAIN = 'courier';

        // --- HELPERS (Internal to generatePDF) ---
        function ensureSpace(neededMm) {
            if (y + neededMm > pageHeight - 25) {
                doc.addPage();
                y = 20;
            }
        }

        function addField(label, value) {
            const text = String(value || 'Not provided');
            ensureSpace(lineH);
            doc.setFont(FONT_MAIN, 'bold');
            doc.setFontSize(10);
            doc.setTextColor(0, 0, 0);
            const labelText = `${label}: `;
            doc.text(labelText, margin, y);
            doc.setFont(FONT_MAIN, 'normal');
            const labelWidth = doc.getTextWidth(labelText);
            const lines = doc.splitTextToSize(text, contentWidth - labelWidth);
            doc.text(lines, margin + labelWidth, y);
            y += (lines.length * lineH);
        }

        // --- DATA GATHERING ---
        const likelihood = Number(document.getElementById('likelihood').value);
        const conf = Number(document.getElementById('confidentiality').value);
        const integ = Number(document.getElementById('integrity').value);
        const avail = Number(document.getElementById('availability').value);
        const overrideOn = document.getElementById('impact-override').checked;
        const overrideVal = Number(document.getElementById('impact-level').value);
        
        const derivedImpact = Math.max(1, conf, integ, avail);
        const drivers = [];
        if (conf === derivedImpact) drivers.push('Confidentiality');
        if (integ === derivedImpact) drivers.push('Integrity');
        if (avail === derivedImpact) drivers.push('Availability');
        
        const impact = overrideOn ? overrideVal : derivedImpact;
        const bandLabel = classifySeverity(likelihood, impact);
        const decision = RISK_DECISIONS[bandLabel];
        const treatment = RECOMMENDED_TREATMENT[bandLabel];
        
        const incidentTypeEl = document.getElementById('incident-type');
        const incidentTypeText = incidentTypeEl.options[incidentTypeEl.selectedIndex].text;
        const incidentType = incidentTypeEl.value;
        
        const discoveryRaw = document.getElementById('discovery-time').value;
        const discoveryText = discoveryRaw ? new Date(discoveryRaw).toLocaleString() : 'Not provided';
        const description = document.getElementById('description').value.trim();
        
        const flags = Array.from(document.querySelectorAll('.impact-flag:checked')).map(f => {
            const map = { malicious:'malicious_intent', exfiltration:'data_exfiltration',
                          disruption:'business_disruption', visibility:'external_visibility' };
            return map[f.dataset.flag];
        });
        const guidance = buildGuidance({ bandLabel, incidentType, flags });

        // --- CONTENT RENDERING ---
        
        // Header
        doc.setFont(FONT_MAIN, 'bold');
        doc.setFontSize(16);
        doc.text('SOC Incident Triage & Severity Report', margin, y);
        y += 8;
        doc.setFont(FONT_MAIN, 'normal');
        doc.setFontSize(10);
        doc.text(`Generated on: ${new Date().toLocaleString()}`, margin, y);
        y += 5;
        doc.setFont(FONT_MAIN, 'bold');
        doc.setTextColor(100, 100, 100);
        doc.text('Partially based on ISO/IEC 27005 (Risk Assessment), ISO/IEC 27035 (Incident Management) and NIST SP 800-61 (Response advice)', margin, y);
        y += 7;
        doc.setTextColor(0, 0, 0);
        doc.setFont(FONT_MAIN, 'normal');
        y += 5;

        // Section 1: Assessment Summary
        doc.setFont(FONT_MAIN, 'bold');
        doc.setFontSize(12);
        doc.text('1. Assessment Summary', margin, y);
        y += 7;
        doc.setFontSize(10);
        addField('Incident Type', incidentTypeText);
        const dataIn = getDataInputs();
        const dataLabels = dataIn.categories.map(k => DATA_CATEGORIES.find(c => c.key === k).label).join('; ');
        const dataTypesText = dataLabels ? (dataLabels + (dataIn.categories.includes('other') && dataIn.otherText ? ' - ' + dataIn.otherText : '')) : 'Not provided';
        addField('Data Types', dataTypesText);
        const statusLabel = DATA_STATUS.find(s => s.key === dataIn.status)?.label || 'Not provided';
        addField('Data Status', statusLabel);
        addField('Discovery Time', discoveryText);
        addField('Severity Level', bandLabel);
        addField('Risk Decision', decision);
        addField('Likelihood', likelihood);
        addField('Impact', impact);
        addField('Response Target', RESPONSE_TARGETS[bandLabel]);
        y += 5;

        // Section 2: Impact Analysis
        doc.setFont(FONT_MAIN, 'bold');
        doc.setFontSize(12);
        doc.text('2. Impact Analysis (CIA Triad)', margin, y);
        y += 7;
        doc.setFontSize(10);
        doc.setFont(FONT_MAIN, 'normal');
        
        const ciaText = `Confidentiality: ${conf}   Integrity: ${integ}   Availability: ${avail}`;
        ensureSpace(lineH);
        doc.text(ciaText, margin, y);
        y += lineH;
        
        const derivedText = `Derived Impact (highest of C, I, A): ${derivedImpact}, driven by ${drivers.join(', ')}`;
        ensureSpace(lineH);
        doc.text(derivedText, margin, y);
        y += lineH;
        
        const overrideText = `Manual override: ${overrideOn ? 'Yes, Impact set to ' + overrideVal : 'No'}`;
        ensureSpace(lineH);
        doc.text(overrideText, margin, y);
        y += lineH;
        
        if (description) {
            doc.setFont(FONT_MAIN, 'bold');
            doc.text('Description: ', margin, y);
            doc.setFont(FONT_MAIN, 'normal');
            const descLines = doc.splitTextToSize(description, contentWidth - margin);
            doc.text(descLines, margin, y + lineH);
            y += (descLines.length * lineH) + lineH;
        }
        y += 5;

        // Section 3: Risk Evaluation and Treatment
        doc.setFont(FONT_MAIN, 'bold');
        doc.setFontSize(12);
        doc.text('3. Risk Evaluation and Treatment', margin, y);
        y += 7;
        doc.setFontSize(10);
        doc.setFont(FONT_MAIN, 'normal');
        
        ensureSpace(lineH);
        doc.text(`${decision}: ${decision}`, margin, y);
        y += lineH;
        
        ensureSpace(lineH);
        doc.text(`Recommended primary treatment: ${treatment.primary} - ${TREATMENT_DEFINITIONS[treatment.primary]}`, margin, y);
        y += lineH;
        
        if (treatment.secondary.length > 0) {
            ensureSpace(lineH);
            doc.text(`Also consider: ${treatment.secondary.join(', ')}`, margin, y);
            y += lineH;
        }
        y += 5;

        // Section 4: Recommended Actions
        doc.setFont(FONT_MAIN, 'bold');
        doc.setFontSize(12);
        doc.text('4. Recommended Actions', margin, y);
        y += 7;
        
        doc.setFontSize(10);
        doc.setTextColor(0, 100, 0);
        doc.text('ACTIONS TO TAKE:', margin, y);
        y += 6;
        doc.setTextColor(0, 0, 0);
        doc.setFont(FONT_MAIN, 'normal');

        let globalDoCount = 1;
        guidance.do.forEach(group => {
            // Block calculation: Stage header + first item (text + why + flag)
            const firstItem = group.items[0];
            const firstTextLines = doc.splitTextToSize(`${globalDoCount}. ${firstItem.text}`, contentWidth - margin);
            const firstWhyLines = doc.splitTextToSize(`Why: ${firstItem.why}`, contentWidth - margin - 5);
            const firstFlagLines = firstItem.source === 'flag' ? doc.splitTextToSize(`Because: ${firstItem.flagLabel}`, contentWidth - margin - 5) : [];
            const blockH = 5 + (firstTextLines.length * lineH) + (firstWhyLines.length * lineH) + (firstFlagLines.length * lineH) + 2;
            
            ensureSpace(blockH);
            
            doc.setFont(FONT_MAIN, 'bold');
            doc.text(`[${group.stage}]`, margin, y);
            y += 5;
            doc.setFont(FONT_MAIN, 'normal');

            group.items.forEach(item => {
                const textStr = `${globalDoCount++}. ${item.text}${item.treatment ? ' (Treatment: ' + item.treatment + ')' : ''}`;
                const textLines = doc.splitTextToSize(textStr, contentWidth - margin);
                ensureSpace(textLines.length * lineH + 10);
                doc.text(textLines, margin + 5, y);
                y += textLines.length * lineH;

                doc.setFont(FONT_MAIN, 'italic');
                doc.setTextColor(100, 100, 100);
                const whyLines = doc.splitTextToSize(`Why: ${item.why}`, contentWidth - margin - 5);
                doc.text(whyLines, margin + 5, y);
                y += whyLines.length * lineH;
                
                if (item.source === 'flag') {
                    const flagLines = doc.splitTextToSize(`Because: ${item.flagLabel}`, contentWidth - margin - 5);
                    doc.text(flagLines, margin + 5, y);
                    y += flagLines.length * lineH;
                }
                doc.setTextColor(0, 0, 0);
                doc.setFont(FONT_MAIN, 'normal');
                y += 2;
            });
            y += 3;
        });

        y += 5;
        doc.setTextColor(150, 0, 0);
        doc.setFont(FONT_MAIN, 'bold');
        doc.text('ACTIONS TO AVOID:', margin, y);
        y += 6;
        doc.setTextColor(0, 0, 0);
        doc.setFont(FONT_MAIN, 'normal');

        guidance.dont.forEach((item, idx) => {
            const textStr = `${idx + 1}. ${item.text}`;
            const textLines = doc.splitTextToSize(textStr, contentWidth - margin);
            const whyLines = doc.splitTextToSize(`Why: ${item.why}`, contentWidth - margin - 5);
            ensureSpace((textLines.length + whyLines.length) * lineH + 5);
            
            doc.text(textLines, margin + 5, y);
            y += textLines.length * lineH;
            doc.setFont(FONT_MAIN, 'italic');
            doc.setTextColor(100, 100, 100);
            doc.text(whyLines, margin + 5, y);
            y += whyLines.length * lineH;
            doc.setTextColor(0, 0, 0);
            doc.setFont(FONT_MAIN, 'normal');
            y += 2;
        });

        // Section 5: Notes
        y += 5;
        doc.setFont(FONT_MAIN, 'bold');
        doc.setFontSize(12);
        doc.text('5. Notes', margin, y);
        y += 7;
        doc.setFontSize(10);
        doc.setFont(FONT_MAIN, 'normal');
        const disclaimer = "This report is preliminary, first-response triage guidance. It does not replace your organization's incident response plan or a qualified SOC professional.";
        const discLines = doc.splitTextToSize(disclaimer, contentWidth);
        ensureSpace(discLines.length * lineH);
        doc.text(discLines, margin, y);

        // Footer Loop
        const totalPages = doc.internal.getNumberOfPages();
        for (let p = 1; p <= totalPages; p++) {
            doc.setPage(p);
            doc.setDrawColor(180, 180, 180);
            doc.line(margin, pageHeight - 18, pageWidth - margin, pageHeight - 18);
            doc.setFontSize(8);
            doc.setTextColor(120, 120, 120);
            doc.text('Generated by SOC Incident Triage & Severity Advisor. Aligned with ISO/IEC 27035 & 27005.', margin, pageHeight - 12);
            doc.text(`Page ${p} of ${totalPages}`, pageWidth - margin, pageHeight - 12, { align: 'right' });
        }
        doc.setTextColor(0, 0, 0);

        doc.save(`SOC_Triage_Report_${new Date().toISOString().split('T')[0]}.pdf`);

    } catch (err) {
        console.error('PDF Generation Error:', err);
        alert('An error occurred while generating the PDF. See console for details.');
    }
}

function init() {
    const inputs = [
        'likelihood', 'confidentiality', 'integrity', 'availability', 
        'impact-override', 'impact-level', 'incident-type'
    ];
    
    inputs.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.addEventListener('change', updateUI);
    });

    document.querySelectorAll('.impact-flag').forEach(flag => {
        flag.addEventListener('change', updateUI);
    });

    // Data Category listeners
    document.addEventListener('change', (e) => {
        if (e.target.classList.contains('data-category-check')) {
            updateDataHints();
            updateUI();
        }
    });
    const dataStatus = document.getElementById('data-status');
    if (dataStatus) dataStatus.addEventListener('change', updateDataHints);

    // About modal logic
    const aboutBtn = document.getElementById('about-btn');
    const aboutModal = document.getElementById('about-modal');
    const closeBtn = document.querySelector('.close-modal');

    if (aboutBtn && aboutModal) {
        aboutBtn.onclick = () => aboutModal.style.display = 'flex';
    }
    if (closeBtn) {
        closeBtn.onclick = () => aboutModal.style.display = 'none';
    }
    window.onclick = (event) => {
        if (event.target == aboutModal) aboutModal.style.display = 'none';
    };

    // PDF Upload listener
    const reportInput = document.getElementById('report-upload');
    if (reportInput) {
        reportInput.addEventListener('change', (e) => {
            const file = e.target.files[0];
            if (file) handleReportFile(file);
        });
    }

    populateDataControls();
    updateDataHints();
    updateUI();
}

document.addEventListener('DOMContentLoaded', init);