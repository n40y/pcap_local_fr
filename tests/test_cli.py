import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from pcap_local_fr.capture import CaptureError
from pcap_local_fr.cli import main
from pcap_local_fr.model import Packet


def make_packet() -> Packet:
    return Packet(
        number=1,
        timestamp=None,
        src="10.0.0.1",
        dst="10.0.0.2",
        protocol="HTTP",
        src_port=12345,
        dst_port=80,
        http_basic_auth=True,
    )


class CliTests(unittest.TestCase):
    def test_analyze_json(self):
        with patch("pcap_local_fr.cli.read_packets", return_value=[make_packet()]):
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main(["analyze", "capture.pcap", "--json"])

        self.assertEqual(code, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["capture"], "capture.pcap")
        self.assertEqual(
            report["findings"][0]["rule"], "authentification_http_en_clair"
        )

    def test_capture_error(self):
        with patch(
            "pcap_local_fr.cli.read_packets",
            side_effect=CaptureError("tshark introuvable"),
        ):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = main(["analyze", "capture.pcap"])

        self.assertEqual(code, 2)
        self.assertIn("tshark introuvable", stderr.getvalue())

    def test_web_command(self):
        with patch("pcap_local_fr.server.serve") as serve:
            code = main(["web", "--port", "9000"])

        self.assertEqual(code, 0)
        serve.assert_called_once_with(9000)
