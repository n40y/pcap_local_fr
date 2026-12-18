import json
import unittest
from pathlib import Path

from pcap_local_fr.capture import (
    CaptureError,
    packet_from_tshark,
    packets_from_tshark,
    read_packets,
)

FIXTURE = Path(__file__).parent / "fixtures" / "tshark.json"
FTP_FIXTURE = Path(__file__).parent / "fixtures" / "tshark_ftp.json"
FTP_TRANSFER_FIXTURE = Path(__file__).parent / "fixtures" / "tshark_ftp_transfer.json"


class CaptureTests(unittest.TestCase):
    def test_parse_fixture(self):
        data = json.loads(FIXTURE.read_text(encoding="utf-8"))
        packets = packets_from_tshark(data)

        self.assertEqual(len(packets), 3)
        syn, auth, retransmission = packets
        self.assertEqual(syn.number, 1)
        self.assertEqual(syn.src, "192.168.1.10")
        self.assertEqual(syn.dst_port, 80)
        self.assertTrue(syn.syn)
        self.assertFalse(syn.ack)
        self.assertTrue(auth.http_basic_auth)
        self.assertFalse(hasattr(auth, "authorization"))
        self.assertTrue(retransmission.retransmitted)

    def test_parse_ftp_fixture(self):
        data = json.loads(FTP_FIXTURE.read_text(encoding="utf-8"))
        packets = packets_from_tshark(data)

        self.assertEqual(len(packets), 4)
        user, password, ftp_data, telnet = packets
        self.assertEqual(user.ftp_request_command, "USER")
        self.assertEqual(password.ftp_request_command, "PASS")
        self.assertEqual(user.protocol, "FTP")
        self.assertEqual(password.protocol, "FTP")
        self.assertIsNone(user.ftp_request_argument)
        self.assertIsNone(password.ftp_request_argument)
        self.assertTrue(ftp_data.ftp_data)
        self.assertTrue(telnet.telnet)

    def test_parse_ftp_transfer_fixture(self):
        data = json.loads(FTP_TRANSFER_FIXTURE.read_text(encoding="utf-8"))
        retr, ftp_data = packets_from_tshark(data)

        self.assertEqual(retr.ftp_request_command, "RETR")
        self.assertEqual(retr.ftp_request_argument, "qgpl/apkeyf.apkeyf")
        self.assertEqual(retr.protocol, "FTP")
        self.assertEqual(ftp_data.protocol, "FTP-DATA")
        self.assertEqual(ftp_data.ftp_data_command_frame, 34)
        self.assertEqual(ftp_data.ftp_data_bytes, 439)
        self.assertEqual(
            ftp_data.ftp_data_command, "RETR qgpl/apkeyf.apkeyf"
        )

    def test_ftp_command_from_info(self):
        item = {
            "_source": {
                "layers": {
                    "frame": {"frame.number": "8"},
                    "ftp": {"ftp.request.arg": "test"},
                    "_ws.col.Protocol": "FTP",
                    "_ws.col.Info": "Request: USER test",
                }
            }
        }
        packet = packet_from_tshark(item)

        self.assertEqual(packet.ftp_request_command, "USER")
        self.assertIsNone(packet.ftp_request_argument)

    def test_invalid_structure(self):
        with self.assertRaises(CaptureError):
            packets_from_tshark({})

    def test_missing_capture(self):
        with self.assertRaises(CaptureError):
            read_packets(Path("capture-inexistante.pcap"))
