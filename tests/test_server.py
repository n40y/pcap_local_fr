import http.client
import json
import threading
import unittest
from unittest.mock import patch

from pcap_local_fr.capture import CaptureError
from pcap_local_fr.model import Packet
from pcap_local_fr.server import create_server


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


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.server = create_server(0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        payload = response.read()
        status = response.status
        connection.close()
        return status, payload

    def test_index(self):
        status, payload = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"PcapLocal FR", payload)

    def test_health(self):
        status, payload = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload), {"status": "ok"})

    def test_analyze(self):
        with patch("pcap_local_fr.server.read_packets", return_value=[make_packet()]):
            status, payload = self.request(
                "POST",
                "/api/analyze?filename=capture.pcap",
                body=b"fake capture",
                headers={"Content-Type": "application/octet-stream"},
            )

        self.assertEqual(status, 200)
        report = json.loads(payload)
        self.assertEqual(report["capture"], "capture.pcap")
        self.assertEqual(
            report["findings"][0]["rule"], "authentification_http_en_clair"
        )

    def test_analyze_error(self):
        with patch(
            "pcap_local_fr.server.read_packets",
            side_effect=CaptureError("tshark introuvable"),
        ):
            status, payload = self.request(
                "POST",
                "/api/analyze?filename=capture.pcap",
                body=b"fake capture",
                headers={"Content-Type": "application/octet-stream"},
            )

        self.assertEqual(status, 422)
        self.assertIn("tshark introuvable", json.loads(payload)["error"])
