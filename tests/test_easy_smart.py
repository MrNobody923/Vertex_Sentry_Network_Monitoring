"""Tests for the TP-Link Easy Smart switch protocol codec (pulse_monitor.easy_smart)."""

from __future__ import annotations

import socket
import struct
import unittest

from pulse_monitor import easy_smart as es

HOST_MAC = bytes.fromhex("fc702e2e89df")
SWITCH_MAC = bytes.fromhex("ac84c693b365")


class EasySmartCodecTests(unittest.TestCase):
    def test_key_is_a_byte_permutation(self) -> None:
        self.assertEqual(len(es.KEY), 256)
        self.assertEqual(sorted(es.KEY), list(range(256)))

    def test_crypt_is_its_own_inverse_and_changes_the_bytes(self) -> None:
        plain = bytes(range(256)) * 3
        cipher = es.crypt(plain)
        self.assertNotEqual(cipher, plain)
        self.assertEqual(es.crypt(cipher), plain)
        self.assertEqual(es.crypt(b""), b"")

    def test_packet_round_trip(self) -> None:
        tlvs = [(es.TLV_USERNAME, b"admin\0"), (es.TLV_PASSWORD, b"secret\0"), (es.TLV_TOKEN, b"")]
        plain = es.build_packet(
            es.OP_LOGIN, host_mac=HOST_MAC, seq=0x1_0005, switch_mac=SWITCH_MAC, token=4242, tlvs=tlvs
        )
        parsed = es.parse_packet(es.crypt(es.crypt(plain)))
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(parsed["op"], es.OP_LOGIN)
        self.assertEqual(parsed["switchMac"], SWITCH_MAC)
        self.assertEqual(parsed["hostMac"], HOST_MAC)
        self.assertEqual(parsed["seq"], 5)  # sequence wraps at 16 bits
        self.assertEqual(parsed["token"], 4242)
        self.assertEqual(parsed["length"], len(plain))
        self.assertEqual(parsed["tlvs"], tlvs)
        self.assertTrue(plain.endswith(es.END))

    def test_parse_packet_rejects_short_input(self) -> None:
        with self.assertRaises(ValueError):
            es.parse_packet(b"\x01\x02")

    def test_mac_helpers(self) -> None:
        self.assertEqual(es.mac_bytes("AC-84-C6-93-B3-65"), SWITCH_MAC)
        self.assertEqual(es.mac_text(SWITCH_MAC), "ac:84:c6:93:b3:65")
        with self.assertRaises(ValueError):
            es.mac_bytes("ac:84:c6")

    def test_parse_discovery(self) -> None:
        tlvs = [
            (es.TLV_MODEL, b"TL-SG1016DE\0\0"),
            (es.TLV_HOSTNAME, b"switch\0"),
            (es.TLV_MAC, SWITCH_MAC),
            (es.TLV_IP, socket.inet_aton("192.168.0.1")),
            (es.TLV_MASK, socket.inet_aton("255.255.255.0")),
            (es.TLV_GATEWAY, socket.inet_aton("192.168.0.254")),
            (es.TLV_FIRMWARE, b"1.0.0 Build 20170101\0"),
            (es.TLV_HARDWARE, b"TL-SG1016DE 3.0\0"),
            (es.TLV_DHCP, b"\x00"),
            (es.TLV_NUM_PORTS, b"\x10"),
            (999, b"ignored"),
        ]
        self.assertEqual(
            es.parse_discovery(tlvs),
            {
                "model": "TL-SG1016DE",
                "hostname": "switch",
                "mac": "ac:84:c6:93:b3:65",
                "ip": "192.168.0.1",
                "mask": "255.255.255.0",
                "gateway": "192.168.0.254",
                "firmware": "1.0.0 Build 20170101",
                "hardware": "TL-SG1016DE 3.0",
                "dhcp": False,
                "numPorts": 16,
            },
        )

    def test_parse_port_stats(self) -> None:
        up = es.parse_port_stats(struct.pack("!BBBIIII", 3, 1, 6, 1000, 2, 900, 1))
        self.assertEqual(up["port"], 3)
        self.assertTrue(up["enabled"])
        self.assertTrue(up["linkUp"])
        self.assertEqual(up["link"], "1000M full")
        self.assertEqual(up["speedMbps"], 1000)
        self.assertTrue(up["fullDuplex"])
        self.assertEqual((up["txGood"], up["txBad"], up["rxGood"], up["rxBad"]), (1000, 2, 900, 1))

        down = es.parse_port_stats(struct.pack("!BBBIIII", 7, 1, 0, 0, 0, 0, 0))
        self.assertFalse(down["linkUp"])
        self.assertIsNone(down["speedMbps"])
        self.assertFalse(down["fullDuplex"])

        half = es.parse_port_stats(struct.pack("!BBBIIII", 1, 1, 4, 0, 0, 0, 0) + b"\x00\x00")
        self.assertEqual(half["link"], "100M half")
        self.assertFalse(half["fullDuplex"])

        odd = es.parse_port_stats(struct.pack("!BBBIIII", 2, 0, 9, 0, 0, 0, 0))
        self.assertEqual(odd["link"], "code 9")
        self.assertFalse(odd["enabled"])


if __name__ == "__main__":
    unittest.main()
