const form = document.getElementById("analyze-form");
const textInput = document.getElementById("text-input");
const imageInput = document.getElementById("image-input");
const analyzeBtn = document.getElementById("analyze-btn");
const riskScoreEl = document.getElementById("risk-score");
const riskLabelEl = document.getElementById("risk-label");
const alertsListEl = document.getElementById("alerts-list");
const extractedDataEl = document.getElementById("extracted-data");
const timelineEl = document.getElementById("timeline");
const attackerViewEl = document.getElementById("attacker-view");
const safeVersionEl = document.getElementById("safe-version");
const imageNoticeEl = document.getElementById("image-notice");
const highlightedOutputEl = document.getElementById("highlighted-output");
const tipsListEl = document.getElementById("tips-list");
const downloadReportBtn = document.getElementById("download-report-btn");
const whatIfScoreEl = document.getElementById("what-if-score");
const whatIfTextEl = document.getElementById("what-if-text");

let riskChart;
let latestReportData = null;

function initChart() {
    const ctx = document.getElementById("riskChart");
    riskChart = new Chart(ctx, {
        type: "radar",
        data: {
            labels: ["Identity", "Contact", "DOB", "Location", "Context"],
            datasets: [{
                label: "Exposure Breakdown",
                data: [5, 4, 3, 4, 6],
                borderColor: "#45ffae",
                backgroundColor: "rgba(69, 255, 174, 0.18)",
                pointBackgroundColor: "#ff355e",
                pointBorderColor: "#45ffae",
                borderWidth: 2
            }]
        },
        options: {
            maintainAspectRatio: false,
            scales: {
                r: {
                    suggestedMin: 0,
                    suggestedMax: 35,
                    angleLines: { color: "rgba(255,255,255,0.08)" },
                    grid: { color: "rgba(255,255,255,0.08)" },
                    pointLabels: { color: "#d3e5d8", font: { size: 12 } },
                    ticks: {
                        color: "#92a49a",
                        backdropColor: "transparent"
                    }
                }
            },
            plugins: {
                legend: {
                    labels: {
                        color: "#edf6ef"
                    }
                }
            }
        }
    });
}

function getRiskLabel(score) {
    if (score >= 75) {
        return { text: "High Exposure Risk", className: "high-risk" };
    }
    if (score >= 45) {
        return { text: "Moderate Exposure Risk", className: "medium-risk" };
    }
    return { text: "Low Exposure Risk", className: "low-risk" };
}

function updateWhatIf() {
    const text = textInput.value;
    let score = 10;

    if (/\b(?:my name is|i am|i'm|name:)\b/i.test(text)) score += 18;
    if (/\+?\d[\d\s\-()]{8,}/.test(text)) score += 25;
    if (/\b(?:dob|date of birth|born on|birthday)\b/i.test(text)) score += 20;
    if (/\b(?:live in|from|based in|located in|street|road|avenue)\b/i.test(text)) score += 18;
    score += Math.min(Math.floor(text.length / 30), 12);

    if (imageInput.files.length) score += 7;

    score = Math.min(score, 100);
    const label = getRiskLabel(score);

    whatIfScoreEl.textContent = score;
    whatIfScoreEl.className = label.className;
    whatIfTextEl.textContent = `${label.text}. This preview updates before running the full analysis.`;
}

function renderAlerts(alerts) {
    alertsListEl.innerHTML = alerts.map((alert) => `<li>${alert}</li>`).join("");
}

function renderExtractedData(extracted) {
    const cards = [
        { label: "Name", value: extracted.names.join(", ") || "None detected" },
        { label: "Phone", value: extracted.phones.join(", ") || "None detected" },
        { label: "Email", value: extracted.emails.join(", ") || "None detected" },
        { label: "Date of Birth", value: extracted.dates_of_birth.join(", ") || "None detected" },
        { label: "Location", value: extracted.locations.join(", ") || "None detected" }
    ];

    extractedDataEl.innerHTML = cards.map((card) => `
        <div class="data-card">
            <span>${card.label}</span>
            <strong>${card.value}</strong>
        </div>
    `).join("");
}

function renderTimeline(simulation) {
    timelineEl.innerHTML = simulation.map((step, index) => `
        <div class="timeline-item" style="animation-delay:${index * 120}ms">
            <span class="timeline-phase">${step.phase}</span>
            <p>${step.details}</p>
        </div>
    `).join("");
}

function renderAttackerView(attackerView) {
    const profile = attackerView.profile;
    const profileHtml = `
        <div class="attacker-profile">
            <p>Threat level: <strong class="${attackerView.threat_level === "High" ? "high-risk" : attackerView.threat_level === "Moderate" ? "medium-risk" : "low-risk"}">${attackerView.threat_level}</strong></p>
            <p>Identity anchor: <strong>${profile.identity_anchor}</strong></p>
            <p>Contact vector: <strong>${profile.contact_vector}</strong></p>
            <p>Email vector: <strong>${profile.email_vector}</strong></p>
            <p>Location signal: <strong>${profile.location_signal}</strong></p>
            <p>Age signal: <strong>${profile.age_signal}</strong></p>
        </div>
    `;

    const strategiesHtml = `
        <ul class="strategy-list">
            ${attackerView.strategies.map((item) => `<li>${item}</li>`).join("")}
        </ul>
    `;

    attackerViewEl.innerHTML = profileHtml + strategiesHtml;
}

function updateChart(breakdown) {
    riskChart.data.datasets[0].data = [
        breakdown.Identity,
        breakdown.Contact,
        breakdown.DOB,
        breakdown.Location,
        breakdown.Context
    ];
    riskChart.update();
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}

function renderHighlightedText(text, detectedData) {
    if (!text.trim()) {
        highlightedOutputEl.innerHTML = "Highlighted content will appear here after analysis.";
        return;
    }

    const tokens = [];
    const entityGroups = [
        { key: "names", className: "highlight-name" },
        { key: "phones", className: "highlight-phone" },
        { key: "dates_of_birth", className: "highlight-dob" },
        { key: "locations", className: "highlight-location" }
    ];

    entityGroups.forEach((group) => {
        const items = detectedData[group.key] || [];
        items.forEach((item) => {
            if (item.value) {
                tokens.push({ value: item.value, className: group.className });
            }
        });
    });

    tokens.sort((a, b) => b.value.length - a.value.length);

    let highlighted = escapeHtml(text);
    tokens.forEach((token) => {
        const escapedValue = token.value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const pattern = new RegExp(escapedValue, "gi");
        highlighted = highlighted.replace(pattern, (match) => {
            return `<span class="data-highlight ${token.className}">${match}</span>`;
        });
    });

    highlightedOutputEl.innerHTML = highlighted;
}

function renderTips(tips) {
    tipsListEl.innerHTML = tips.map((tip) => `<li>${tip}</li>`).join("");
}

function downloadReport() {
    if (!latestReportData) {
        return;
    }

    const reportLines = [
        "Future Trace AI Report",
        "======================",
        "",
        "User Input:",
        latestReportData.userInput,
        "",
        `Risk Score: ${latestReportData.riskScore}`,
        "",
        "Alerts:",
        ...latestReportData.alerts.map((alert) => `- ${alert}`),
        "",
        "Security Tips:",
        ...latestReportData.tips.map((tip) => `- ${tip}`),
        "",
        "Attack Simulation:",
        ...latestReportData.attackSimulation.map((step) => `- ${step.phase}: ${step.details}`),
        "",
        "Safe Version:",
        latestReportData.safeVersion
    ];

    const blob = new Blob([reportLines.join("\n")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "future-trace-ai-report.txt";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
}

async function analyzeContent(event) {
    event.preventDefault();

    const formData = new FormData();
    formData.append("text", textInput.value);
    if (imageInput.files[0]) {
        formData.append("image", imageInput.files[0]);
    }

    analyzeBtn.disabled = true;
    analyzeBtn.textContent = "Analyzing...";

    try {
        const response = await fetch("/analyze", {
            method: "POST",
            body: formData
        });

        if (!response.ok) {
            throw new Error("Analysis failed");
        }

        const data = await response.json();
        const label = getRiskLabel(data.risk_score);

        riskScoreEl.textContent = data.risk_score;
        riskLabelEl.textContent = label.text;
        riskLabelEl.className = label.className;
        imageNoticeEl.textContent = data.image_notice || "";
        safeVersionEl.textContent = data.safe_version;
        latestReportData = {
            userInput: textInput.value,
            riskScore: data.risk_score,
            alerts: data.alerts,
            tips: data.tips || [],
            attackSimulation: data.attack_simulation,
            safeVersion: data.safe_version
        };

        renderAlerts(data.alerts);
        renderExtractedData(data.extracted_data);
        renderTimeline(data.attack_simulation);
        renderAttackerView(data.attacker_view);
        renderHighlightedText(textInput.value, data.detected_data || {});
        renderTips(data.tips || []);
        updateChart(data.breakdown);
        downloadReportBtn.disabled = false;
    } catch (error) {
        alertsListEl.innerHTML = "<li>Something went wrong. Please try again.</li>";
        tipsListEl.innerHTML = "<li>Tips are unavailable until analysis succeeds.</li>";
        highlightedOutputEl.innerHTML = "Highlighted content could not be generated.";
    } finally {
        analyzeBtn.disabled = false;
        analyzeBtn.textContent = "Analyze Threat Surface";
    }
}

textInput.addEventListener("input", updateWhatIf);
imageInput.addEventListener("change", updateWhatIf);
form.addEventListener("submit", analyzeContent);
downloadReportBtn.addEventListener("click", downloadReport);

initChart();
updateWhatIf();
