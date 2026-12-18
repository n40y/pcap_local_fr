import json
import unittest

from pcap_local_fr.model import Packet
from pcap_local_fr.report import build_report, render_text
from pcap_local_fr.rules import run_rules


def make_packet(number: int, **changes) -> Packet:
    values = {
        "number": number,
        "timestamp": None,
        "src": "10.0.0.1",
        "dst": "10.0.0.2",
        "protocol": "TCP",
        "src_port": 12345,
        "dst_port": 80,
    }
    values.update(changes)
    return Packet(**values)


class RuleTests(unittest.TestCase):
    def test_port_scan(self):
        packets = [
            make_packet(index + 1, syn=True, dst_port=port)
            for index, port in enumerate([80, 443, 22, 25, 53])
        ]
        findings = run_rules(packets)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.rule, "scan_de_ports")
        self.assertEqual(
            finding.metadata["destination_ports"], [22, 25, 53, 80, 443]
        )
        self.assertEqual(finding.evidence_frames, (1, 2, 3, 4, 5))

    def test_port_scan_below_threshold(self):
        packets = [
            make_packet(index + 1, syn=True, dst_port=port)
            for index, port in enumerate([80, 443, 22, 25])
        ]
        self.assertEqual(run_rules(packets), [])

    def test_http_basic_auth(self):
        packets = [
            make_packet(1, protocol="HTTP", http_basic_auth=True),
            make_packet(2, protocol="HTTP", http_basic_auth=True),
        ]
        findings = run_rules(packets)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "authentification_http_en_clair")
        self.assertEqual(findings[0].evidence_frames, (1, 2))
        self.assertEqual(findings[0].metadata["packet_count"], 2)

    def test_tcp_retransmissions(self):
        packets = [make_packet(index + 1, retransmitted=True) for index in range(5)]
        findings = run_rules(packets)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "retransmissions_tcp_frequentes")
        self.assertEqual(findings[0].metadata["retransmission_count"], 5)

    def test_ftp_auth(self):
        packets = [
            make_packet(1, protocol="FTP", ftp_request_command="USER"),
            make_packet(2, protocol="FTP", ftp_request_command="PASS"),
        ]
        findings = run_rules(packets)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.rule, "identifiants_ftp_en_clair")
        self.assertEqual(finding.evidence_frames, (1, 2))
        self.assertEqual(finding.metadata["commands"], ["PASS", "USER"])
        self.assertEqual(finding.metadata["packet_count"], 2)

    def test_telnet(self):
        packets = [make_packet(1, protocol="Telnet", telnet=True)]
        findings = run_rules(packets)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "session_telnet_en_clair")
        self.assertEqual(findings[0].evidence_frames, (1,))

    def test_ftp_data(self):
        packets = [make_packet(1, protocol="FTP-DATA", ftp_data=True)]
        findings = run_rules(packets)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "transfert_ftp_data")
        self.assertEqual(findings[0].severity, "info")
        self.assertEqual(findings[0].evidence_frames, (1,))

    def test_ftp_file_transfer(self):
        packets = [
            make_packet(
                34,
                protocol="FTP",
                ftp_request_command="RETR",
                ftp_request_argument="qgpl/apkeyf.apkeyf",
            ),
            make_packet(
                38,
                protocol="FTP-DATA",
                src="10.20.144.151",
                dst="10.20.144.150",
                ftp_data=True,
                ftp_data_command_frame=34,
                ftp_data_bytes=439,
            ),
        ]
        findings = run_rules(packets)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.rule, "transfert_ftp_fichier")
        self.assertEqual(finding.evidence_frames, (34, 38))
        self.assertEqual(finding.metadata["filename"], "qgpl/apkeyf.apkeyf")
        self.assertEqual(finding.metadata["command_frame"], 34)
        self.assertEqual(finding.metadata["data_bytes"], 439)

    def test_ftp_file_transfer_from_data_command(self):
        packets = [
            make_packet(
                38,
                protocol="FTP-DATA",
                ftp_data=True,
                ftp_data_command="RETR qgpl/apkeyf.apkeyf",
                ftp_data_bytes=439,
            )
        ]
        findings = run_rules(packets)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "transfert_ftp_fichier")
        self.assertEqual(
            findings[0].metadata["filename"], "qgpl/apkeyf.apkeyf"
        )

    def test_normal_traffic(self):
        packets = [make_packet(1), make_packet(2, syn=True, ack=True, dst_port=443)]
        self.assertEqual(run_rules(packets), [])

    def test_report(self):
        packets = [make_packet(1, protocol="HTTP", http_basic_auth=True)]
        findings = run_rules(packets)
        report = build_report("capture.pcap", packets, findings)

        self.assertEqual(report["packet_count"], 1)
        self.assertEqual(report["findings"][0]["evidence_frames"], [1])
        self.assertIn("Rapport PcapLocal FR", render_text(report))
        json.dumps(report, ensure_ascii=False)
