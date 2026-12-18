import json
import re
import subprocess
from pathlib import Path
from typing import Any

from .model import Packet


class CaptureError(RuntimeError):
    pass


def _first(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _as_int(value: Any) -> int | None:
    value = _first(value)
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_float(value: Any) -> float | None:
    value = _first(value)
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _is_set(value: Any) -> bool:
    return _first(value) in (1, "1", True)


def _layer(layers: dict[str, Any], name: str) -> dict[str, Any]:
    layer = layers.get(name, {})
    return layer if isinstance(layer, dict) else {}


def _find_field(value: Any, field: str) -> Any:
    if isinstance(value, dict):
        if field in value:
            result = _first(value[field])
            if result is not None:
                return result
        for nested in value.values():
            result = _find_field(nested, field)
            if result is not None:
                return result
    elif isinstance(value, list):
        for nested in value:
            result = _find_field(nested, field)
            if result is not None:
                return result
    return None


def packet_from_tshark(item: dict[str, Any]) -> Packet:
    source = item.get("_source", {})
    if not isinstance(source, dict):
        source = {}
    layers = source.get("layers", {})
    if not isinstance(layers, dict):
        layers = {}

    frame = _layer(layers, "frame")
    ip = _layer(layers, "ip")
    ipv6 = _layer(layers, "ipv6")
    tcp = _layer(layers, "tcp")
    udp = _layer(layers, "udp")
    http = _layer(layers, "http")
    ftp = _layer(layers, "ftp")

    src = _first(ip.get("ip.src")) or _first(ipv6.get("ipv6.src")) or ""
    dst = _first(ip.get("ip.dst")) or _first(ipv6.get("ipv6.dst")) or ""
    protocol = _first(layers.get("_ws.col.Protocol")) or ""
    if not protocol:
        if "ftp-data" in layers:
            protocol = "FTP-DATA"
        elif ftp:
            protocol = "FTP"
        elif "telnet" in layers:
            protocol = "Telnet"
        elif tcp:
            protocol = "TCP"
        elif udp:
            protocol = "UDP"
        elif ip or ipv6:
            protocol = "IP"
        else:
            protocol = "INCONNU"

    src_port = _as_int(tcp.get("tcp.srcport"))
    if src_port is None:
        src_port = _as_int(udp.get("udp.srcport"))
    dst_port = _as_int(tcp.get("tcp.dstport"))
    if dst_port is None:
        dst_port = _as_int(udp.get("udp.dstport"))

    authorization = _find_field(http, "http.authorization")
    ftp_command = _find_field(ftp, "ftp.request.command")
    if isinstance(ftp_command, str):
        ftp_command = ftp_command.strip().upper()
    else:
        ftp_command = None
    info = _first(layers.get("_ws.col.Info")) or ""
    if ftp_command is None and str(protocol).upper() == "FTP":
        match = re.match(r"Request:\s+(\S+)", str(info))
        if match:
            ftp_command = match.group(1).upper()

    ftp_argument = None
    if ftp_command in {"RETR", "STOR"}:
        ftp_argument = _find_field(ftp, "ftp.request.arg")
        if isinstance(ftp_argument, str):
            ftp_argument = ftp_argument.strip()
        else:
            ftp_argument = None

    ftp_data_layer = _layer(layers, "ftp-data")
    ftp_data_command = _find_field(ftp_data_layer, "ftp-data.command")
    if not isinstance(ftp_data_command, str):
        ftp_data_command = None
    ftp_data_command_frame = _as_int(
        _find_field(ftp_data_layer, "ftp-data.command_frame")
    )
    ftp_data_bytes = _as_int(tcp.get("tcp.len")) if "ftp-data" in layers else None

    return Packet(
        number=_as_int(frame.get("frame.number")) or 0,
        timestamp=_as_float(frame.get("frame.time_epoch")),
        src=str(src),
        dst=str(dst),
        protocol=str(protocol),
        src_port=src_port,
        dst_port=dst_port,
        syn=_is_set(tcp.get("tcp.flags.syn")),
        ack=_is_set(tcp.get("tcp.flags.ack")),
        retransmitted="tcp.analysis.retransmission" in tcp,
        http_basic_auth=(
            isinstance(authorization, str)
            and authorization.lower().startswith("basic ")
        ),
        ftp_request_command=ftp_command,
        ftp_request_argument=ftp_argument,
        ftp_data="ftp-data" in layers,
        ftp_data_command=ftp_data_command,
        ftp_data_command_frame=ftp_data_command_frame,
        ftp_data_bytes=ftp_data_bytes,
        telnet="telnet" in layers or str(protocol).upper() == "TELNET",
    )


def packets_from_tshark(data: Any) -> list[Packet]:
    if not isinstance(data, list):
        raise CaptureError("La sortie de tshark n'est pas une liste de paquets JSON.")

    packets = []
    for item in data:
        if not isinstance(item, dict):
            raise CaptureError("Un élément de la sortie tshark est invalide.")
        packets.append(packet_from_tshark(item))
    return packets


def read_packets(path: Path, tshark: str = "tshark") -> list[Packet]:
    path = Path(path)
    if not path.is_file():
        raise CaptureError(f"Le fichier {path} est introuvable.")

    try:
        result = subprocess.run(
            [tshark, "-r", str(path), "-T", "json"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError:
        raise CaptureError(
            "tshark est introuvable. Installez Wireshark/tshark et vérifiez le PATH."
        ) from None
    except OSError as exc:
        raise CaptureError(f"Impossible de lancer tshark : {exc}") from exc

    if result.returncode != 0:
        detail = result.stderr.strip() or "erreur inconnue"
        raise CaptureError(f"tshark a échoué : {detail}")

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise CaptureError(f"Sortie JSON de tshark illisible : {exc}") from exc

    return packets_from_tshark(data)
