"""
Offline unit tests: feed hand-crafted packets to the IDS engine and check
which rules fire. No network, no root needed:   python3 -m unittest -v
"""
import json
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from scapy.all import IP, TCP, Raw  # noqa: E402
from modbus_common import build_adu  # noqa: E402
from modbus_ids import ModbusIDS  # noqa: E402

HMI, ATTACKER, PLC = "172.28.0.20", "172.28.0.66", "172.28.0.10"


def pkt(src, payload, t, sport=40000):
    p = IP(src=src, dst=PLC) / TCP(sport=sport, dport=502, seq=int(t * 1000)) / Raw(payload)
    p.time = t
    return p


class IDSTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "..", "config", "ids_policy.json")) as f:
            self.ids = ModbusIDS(json.load(f), log_path=None, quiet=True)
        self.t = 1000.0

    def send(self, src, frame):
        self.t += 0.5
        self.ids.handle(pkt(src, frame, self.t))
        return set(self.ids.alert_counts)

    def test_hmi_normal_traffic_is_silent(self):
        for _ in range(20):
            self.send(HMI, build_adu(3, struct.pack(">HH", 0, 4)))
        self.send(HMI, build_adu(6, struct.pack(">HH", 1, 550)))
        self.assertEqual(sum(self.ids.alert_counts.values()), 0)

    def test_unauthorized_source(self):
        self.assertIn("UNAUTHORIZED_SOURCE", self.send(ATTACKER, build_adu(3, struct.pack(">HH", 0, 4))))

    def test_hmi_using_non_whitelisted_fc(self):
        self.assertIn("UNAUTHORIZED_FC", self.send(HMI, build_adu(5, struct.pack(">HH", 0, 0xFF00))))

    def test_insider_write_outside_allowed_range(self):
        # FC06 is allowed for the HMI, but only on HR1
        self.assertIn("WRITE_OUTSIDE_ALLOWED", self.send(HMI, build_adu(6, struct.pack(">HH", 5, 1))))

    def test_protected_register_write(self):
        self.assertIn("PROTECTED_WRITE", self.send(HMI, build_adu(6, struct.pack(">HH", 12, 0))))

    def test_unknown_fc(self):
        self.assertIn("UNKNOWN_FUNCTION_CODE", self.send(ATTACKER, build_adu(0x30)))

    def test_force_listen_only(self):
        self.assertIn("DANGEROUS_DIAGNOSTIC", self.send(ATTACKER, build_adu(8, struct.pack(">HH", 4, 0))))

    def test_malformed_protocol_id(self):
        self.assertIn("MALFORMED_MBAP", self.send(HMI, build_adu(3, struct.pack(">HH", 0, 1), pid=7)))

    def test_malformed_length(self):
        self.assertIn("MALFORMED_MBAP", self.send(HMI, build_adu(3, struct.pack(">HH", 0, 1), length=99)))

    def test_unexpected_unit_id(self):
        self.assertIn("UNEXPECTED_UNIT_ID", self.send(HMI, build_adu(3, struct.pack(">HH", 0, 1), uid=42)))

    def test_flood(self):
        for i in range(40):
            self.t += 0.01
            self.ids.handle(pkt(HMI, build_adu(3, struct.pack(">HH", 0, 4), tid=i), self.t))
        self.assertIn("REQUEST_FLOOD", set(self.ids.alert_counts))

    def test_two_adus_in_one_segment(self):
        two = build_adu(3, struct.pack(">HH", 0, 4)) + build_adu(0x5A, b"\x00\x41")
        self.assertIn("UNAUTHORIZED_FC", self.send(HMI, two))


if __name__ == "__main__":
    unittest.main()
