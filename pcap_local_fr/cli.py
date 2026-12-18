import argparse
import json
import sys
from pathlib import Path

from .capture import CaptureError, read_packets
from .report import build_report, render_text
from .rules import run_rules


def _analyze(args: argparse.Namespace) -> int:
    try:
        packets = read_packets(args.capture, args.tshark)
    except CaptureError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2

    report = build_report(args.capture.name, packets, run_rules(packets))
    if args.json:
        content = json.dumps(report, ensure_ascii=False, indent=2)
    else:
        content = render_text(report)

    try:
        if args.output:
            args.output.write_text(content + "\n", encoding="utf-8")
        else:
            print(content)
    except OSError as exc:
        print(f"Erreur : impossible d'écrire le rapport : {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pcap-local-fr",
        description="Analyse locale de captures pcap avec des règles en français.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze = subparsers.add_parser("analyze", help="Analyser une capture pcap")
    analyze.add_argument("capture", type=Path, help="Chemin du fichier .pcap")
    analyze.add_argument("--json", action="store_true", help="Produire un rapport JSON")
    analyze.add_argument("--output", type=Path, help="Écrire le rapport dans un fichier")
    analyze.add_argument(
        "--tshark", default="tshark", help="Chemin ou nom de l'exécutable tshark"
    )
    web = subparsers.add_parser("web", help="Lancer l'interface web locale")
    web.add_argument("--port", type=int, default=8765, help="Port du serveur local")
    args = parser.parse_args(argv)

    if args.command == "analyze":
        return _analyze(args)
    if args.command == "web":
        from .server import serve

        serve(args.port)
        return 0
    return 2
