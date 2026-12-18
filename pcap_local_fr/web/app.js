const form = document.querySelector("#upload-form");
const fileInput = document.querySelector("#capture");
const status = document.querySelector("#status");
const reportSection = document.querySelector("#report");
const summary = document.querySelector("#summary");
const findings = document.querySelector("#findings");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = fileInput.files[0];
  if (!file) {
    status.textContent = "Sélectionne une capture.";
    return;
  }

  status.textContent = "Analyse en cours...";
  reportSection.hidden = true;
  findings.replaceChildren();

  try {
    const response = await fetch(`/api/analyze?filename=${encodeURIComponent(file.name)}`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: file,
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.error || "Analyse impossible.");
    }
    renderReport(data);
    status.textContent = "Analyse terminée.";
  } catch (error) {
    status.textContent = error.message;
  }
});

function renderReport(report) {
  summary.textContent = `${report.packet_count} paquets analysés — ${report.findings.length} événement(s) détecté(s).`;
  reportSection.hidden = false;

  if (report.findings.length === 0) {
    const empty = document.createElement("p");
    empty.textContent = "Aucun événement ne correspond aux règles du MVP.";
    findings.append(empty);
    return;
  }

  for (const finding of report.findings) {
    const article = document.createElement("article");
    const title = document.createElement("h3");
    title.textContent = `[${finding.severity}] ${finding.title}`;
    const description = document.createElement("p");
    description.textContent = finding.description;
    const evidence = document.createElement("p");
    evidence.textContent = `Paquets sources : ${finding.evidence_frames.join(", ")}`;
    article.append(title, description, evidence);
    findings.append(article);
  }
}
