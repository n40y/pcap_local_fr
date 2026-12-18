import re
from collections import defaultdict

from .model import Finding, Packet

PORT_SCAN_THRESHOLD = 5
RETRANSMISSION_THRESHOLD = 5


def run_rules(packets: list[Packet]) -> list[Finding]:
    return [
        *_detect_port_scans(packets),
        *_detect_http_basic_auth(packets),
        *_detect_ftp_auth(packets),
        *_detect_telnet(packets),
        *_detect_ftp_data(packets),
        *_detect_retransmissions(packets),
    ]


def _detect_port_scans(packets: list[Packet]) -> list[Finding]:
    groups: dict[tuple[str, str], dict[int, int]] = defaultdict(dict)
    for packet in packets:
        if not packet.syn or packet.ack:
            continue
        if not packet.src or not packet.dst or packet.dst_port is None:
            continue
        groups[(packet.src, packet.dst)].setdefault(packet.dst_port, packet.number)

    findings = []
    for (src, dst), ports in sorted(groups.items()):
        if len(ports) < PORT_SCAN_THRESHOLD:
            continue
        findings.append(
            Finding(
                id=f"SCAN-{len(findings) + 1:03d}",
                rule="scan_de_ports",
                severity="élevée",
                title="Balayage de ports potentiel",
                description=(
                    f"La source {src} a envoyé des paquets SYN sans ACK vers "
                    f"{len(ports)} ports distincts de {dst}. Ce comportement est "
                    "compatible avec un balayage de ports."
                ),
                evidence_frames=tuple(sorted(ports.values())),
                metadata={
                    "source": src,
                    "destination": dst,
                    "destination_ports": sorted(ports),
                },
            )
        )
    return findings


def _detect_http_basic_auth(packets: list[Packet]) -> list[Finding]:
    frames = tuple(packet.number for packet in packets if packet.http_basic_auth)
    if not frames:
        return []

    return [
        Finding(
            id="AUTH-001",
            rule="authentification_http_en_clair",
            severity="critique",
            title="Authentification HTTP en clair détectée",
            description=(
                f"{len(frames)} en-tête(s) Authorization HTTP de type Basic ont été "
                "détectés. Les identifiants peuvent être lus sans chiffrement ; leur "
                "contenu n'a pas été enregistré."
            ),
            evidence_frames=frames,
            metadata={"packet_count": len(frames)},
        )
    ]


def _detect_ftp_auth(packets: list[Packet]) -> list[Finding]:
    frames = tuple(
        packet.number
        for packet in packets
        if packet.ftp_request_command in {"USER", "PASS"}
    )
    if not frames:
        return []

    commands = sorted(
        {
            packet.ftp_request_command
            for packet in packets
            if packet.ftp_request_command in {"USER", "PASS"}
        }
    )
    return [
        Finding(
            id="FTP-AUTH-001",
            rule="identifiants_ftp_en_clair",
            severity="critique",
            title="Authentification FTP en clair détectée",
            description=(
                f"{len(frames)} commande(s) FTP USER/PASS ont été détectées en clair. "
                "Les identifiants peuvent être lus sans chiffrement ; leurs valeurs "
                "n'ont pas été enregistrées."
            ),
            evidence_frames=frames,
            metadata={"packet_count": len(frames), "commands": commands},
        )
    ]


def _detect_telnet(packets: list[Packet]) -> list[Finding]:
    frames = tuple(packet.number for packet in packets if packet.telnet)
    if not frames:
        return []

    return [
        Finding(
            id="TELNET-001",
            rule="session_telnet_en_clair",
            severity="élevée",
            title="Session Telnet non chiffrée détectée",
            description=(
                f"{len(frames)} paquet(s) Telnet ont été détectés. Telnet transmet "
                "les données en clair, y compris les identifiants."
            ),
            evidence_frames=frames,
            metadata={"packet_count": len(frames)},
        )
    ]


def _detect_ftp_data(packets: list[Packet]) -> list[Finding]:
    commands = {
        packet.number: packet
        for packet in packets
        if packet.ftp_request_command
    }
    findings = []
    generic_frames = []

    for packet in packets:
        if not packet.ftp_data:
            continue

        command_packet = commands.get(packet.ftp_data_command_frame)
        command = command_packet.ftp_request_command if command_packet else None
        argument = command_packet.ftp_request_argument if command_packet else None

        if command is None and packet.ftp_data_command:
            match = re.match(r"(RETR|STOR)\s+(.+)", packet.ftp_data_command)
            if match:
                command = match.group(1)
                argument = match.group(2)

        if command in {"RETR", "STOR"} and argument:
            frames = {packet.number}
            if packet.ftp_data_command_frame is not None:
                frames.add(packet.ftp_data_command_frame)
            size = (
                f"{packet.ftp_data_bytes} octets"
                if packet.ftp_data_bytes is not None
                else "taille inconnue"
            )
            findings.append(
                Finding(
                    id=f"FTP-TRANSFER-{len(findings) + 1:03d}",
                    rule="transfert_ftp_fichier",
                    severity="info",
                    title="Transfert de fichier FTP détecté",
                    description=(
                        f"Transfert {command} du fichier {argument} entre "
                        f"{packet.src} et {packet.dst} ({size})."
                    ),
                    evidence_frames=tuple(sorted(frames)),
                    metadata={
                        "command": command,
                        "filename": argument,
                        "command_frame": packet.ftp_data_command_frame,
                        "data_frame": packet.number,
                        "data_bytes": packet.ftp_data_bytes,
                        "source": packet.src,
                        "destination": packet.dst,
                    },
                )
            )
        else:
            generic_frames.append(packet.number)

    if generic_frames:
        findings.append(
            Finding(
                id=f"FTP-DATA-{len(findings) + 1:03d}",
                rule="transfert_ftp_data",
                severity="info",
                title="Transfert de données FTP détecté",
                description=(
                    f"{len(generic_frames)} paquet(s) FTP-data ont été détectés. "
                    "Un fichier ou du texte a peut-être été transféré via FTP."
                ),
                evidence_frames=tuple(generic_frames),
                metadata={"packet_count": len(generic_frames)},
            )
        )
    return findings


def _detect_retransmissions(packets: list[Packet]) -> list[Finding]:
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    for packet in packets:
        if packet.retransmitted and packet.src and packet.dst:
            groups[(packet.src, packet.dst)].append(packet.number)

    findings = []
    for (src, dst), frames in sorted(groups.items()):
        if len(frames) < RETRANSMISSION_THRESHOLD:
            continue
        findings.append(
            Finding(
                id=f"RETRANS-{len(findings) + 1:03d}",
                rule="retransmissions_tcp_frequentes",
                severity="moyenne",
                title="Retransmissions TCP fréquentes",
                description=(
                    f"{len(frames)} retransmission(s) TCP ont été détectées entre "
                    f"{src} et {dst}. Cela peut indiquer des pertes réseau ou un "
                    "problème de connexion."
                ),
                evidence_frames=tuple(frames),
                metadata={
                    "source": src,
                    "destination": dst,
                    "retransmission_count": len(frames),
                },
            )
        )
    return findings
