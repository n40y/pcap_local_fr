from .model import Finding, Packet


def build_report(
    capture_name: str, packets: list[Packet], findings: list[Finding]
) -> dict:
    return {
        "project": "PcapLocal FR",
        "version": "0.1.0",
        "capture": capture_name,
        "analysis": "locale",
        "packet_count": len(packets),
        "findings": [
            {
                "id": finding.id,
                "rule": finding.rule,
                "severity": finding.severity,
                "title": finding.title,
                "description": finding.description,
                "evidence_frames": list(finding.evidence_frames),
                "metadata": finding.metadata,
            }
            for finding in findings
        ],
    }


def render_text(report: dict) -> str:
    lines = [
        "Rapport PcapLocal FR",
        f"Capture : {report['capture']}",
        f"Paquets analysés : {report['packet_count']}",
        "Analyse : locale",
    ]
    findings = report["findings"]
    if not findings:
        lines.extend(["", "Aucun événement ne correspond aux règles du MVP."])
    else:
        lines.extend(["", f"{len(findings)} événement(s) détecté(s) :"])
        for finding in findings:
            frames = ", ".join(str(frame) for frame in finding["evidence_frames"])
            lines.extend(
                [
                    "",
                    f"[{finding['severity'].upper()}] {finding['title']}",
                    f"Règle : {finding['rule']}",
                    f"Description : {finding['description']}",
                    f"Paquets sources : {frames}",
                ]
            )
    lines.extend(
        [
            "",
            "Ces résultats sont des heuristiques et doivent être vérifiés manuellement.",
        ]
    )
    return "\n".join(lines)
