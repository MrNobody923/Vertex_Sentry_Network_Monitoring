"""TP-Link Easy Smart switch client (TL-SG1016DE and similar), over UDP 29808/29809.

The switch is managed by broadcast UDP, so it works even when the switch's own IP clashes with
the router and its web UI is unreachable. Every packet is XORed with an RC4-style keystream that
starts from the fixed table KEY (no key scheduling) and resets per packet.

Packet layout (big-endian): a 32-byte header `!BB6s6sHIHHHHI` (version, op, switch MAC, host MAC,
sequence, error, length, fragment, flag, token, checksum), then TLVs `!HH` + value, ending in
FF FF 00 00. The host sends to port 29808 and the switch broadcasts replies to port 29809, so the
socket must be bound to the LAN adapter's own IP: binding 0.0.0.0 sends the broadcast out the
wrong adapter on multi-homed PCs.

Protocol facts come from open-source reverse engineering (smrt, and foxt's Wireshark dissector).
Discovery is verified against the office switch; login and port statistics follow the documented
flow. The Cable Test feature (0x4200) has no public format and is not implemented yet.
"""

from __future__ import annotations

import random
import re
import socket
import struct
import subprocess
import time
from dataclasses import dataclass

KEY = bytes(
    (
        191, 155, 227, 202, 99, 162, 79, 104, 49, 18, 190, 164, 30, 76, 189, 131,
        23, 52, 86, 106, 207, 125, 126, 169, 196, 28, 172, 58, 188, 132, 160, 3,
        36, 120, 144, 168, 12, 231, 116, 44, 41, 97, 108, 213, 42, 198, 32, 148,
        218, 107, 247, 112, 204, 14, 66, 68, 91, 224, 206, 235, 33, 130, 203, 178,
        1, 134, 199, 78, 249, 123, 7, 145, 73, 208, 209, 100, 74, 115, 72, 118,
        8, 22, 243, 147, 64, 96, 5, 87, 60, 113, 233, 152, 31, 219, 143, 174,
        232, 153, 245, 158, 254, 70, 170, 75, 77, 215, 211, 59, 71, 133, 214, 157,
        151, 6, 46, 81, 94, 136, 166, 210, 4, 43, 241, 29, 223, 176, 67, 63,
        186, 137, 129, 40, 248, 255, 55, 15, 62, 183, 222, 105, 236, 197, 127, 54,
        179, 194, 229, 185, 37, 90, 237, 184, 25, 156, 173, 26, 187, 220, 2, 225,
        0, 240, 50, 251, 212, 253, 167, 17, 193, 205, 177, 21, 181, 246, 82, 226,
        38, 101, 163, 182, 242, 92, 20, 11, 95, 13, 230, 16, 121, 124, 109, 195,
        117, 39, 98, 239, 84, 56, 139, 161, 47, 201, 51, 135, 250, 10, 19, 150,
        45, 111, 27, 24, 142, 80, 85, 83, 234, 138, 216, 57, 93, 65, 154, 141,
        122, 34, 140, 128, 238, 88, 89, 9, 146, 171, 149, 53, 102, 61, 114, 69,
        217, 175, 103, 228, 35, 180, 252, 200, 192, 165, 159, 221, 244, 110, 119, 48,
    )
)  # fmt: skip

SWITCH_PORT = 29808
HOST_PORT = 29809
HEADER = struct.Struct("!BB6s6sHIHHHHI")
TLV = struct.Struct("!HH")
END = b"\xff\xff\x00\x00"

OP_DISCOVERY = 0
OP_GET = 1
OP_GET_REPLY = 2
OP_LOGIN = 3
OP_SET_REPLY = 4

TLV_MODEL = 1
TLV_HOSTNAME = 2
TLV_MAC = 3
TLV_IP = 4
TLV_MASK = 5
TLV_GATEWAY = 6
TLV_FIRMWARE = 7
TLV_HARDWARE = 8
TLV_DHCP = 9
TLV_NUM_PORTS = 10
TLV_USERNAME = 512
TLV_PASSWORD = 514
TLV_TOKEN = 2305
TLV_PORT_STATS = 16384
TLV_CABLE_TEST = 16896
CREDENTIAL_TLVS = frozenset({512, 513, 514})

# Link status codes reported in port statistics.
LINK_STATUS = {
    0: ("down", None),
    1: ("auto", None),
    2: ("10M half", 10),
    3: ("10M full", 10),
    4: ("100M half", 100),
    5: ("100M full", 100),
    6: ("1000M full", 1000),
}


def crypt(data: bytes) -> bytes:
    """Encrypt or decrypt a packet (the keystream XOR is its own inverse)."""
    out = bytearray(data)
    state = bytearray(KEY)
    j = 0
    for k in range(len(out)):
        i = (k + 1) & 255
        j = (j + state[i]) & 255
        state[i], state[j] = state[j], state[i]
        out[k] ^= state[(state[i] + state[j]) & 255]
    return bytes(out)


def mac_bytes(mac: str) -> bytes:
    clean = re.sub(r"[^0-9a-fA-F]", "", str(mac or ""))
    if len(clean) != 12:
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return bytes.fromhex(clean)


def mac_text(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def build_packet(
    op: int,
    *,
    host_mac: bytes,
    seq: int,
    switch_mac: bytes = b"\0" * 6,
    token: int = 0,
    tlvs: list[tuple[int, bytes]] | tuple = (),
) -> bytes:
    """Return the plaintext packet; pass it through crypt() before sending."""
    body = b"".join(TLV.pack(kind, len(value)) + value for kind, value in tlvs) + END
    header = HEADER.pack(1, op, switch_mac, host_mac, seq & 0xFFFF, 0, HEADER.size + len(body), 0, 0, token, 0)
    return header + body


def parse_packet(plain: bytes) -> dict:
    """Parse a decrypted packet into its header fields and TLV list."""
    if len(plain) < HEADER.size:
        raise ValueError("Packet shorter than the Easy Smart header")
    version, op, switch_mac, host_mac, seq, error, length, fragment, flag, token, checksum = HEADER.unpack_from(plain)
    tlvs: list[tuple[int, bytes]] = []
    pos = HEADER.size
    while pos + TLV.size <= len(plain):
        kind, size = TLV.unpack_from(plain, pos)
        if kind == 0xFFFF:
            break
        tlvs.append((kind, plain[pos + TLV.size : pos + TLV.size + size]))
        pos += TLV.size + size
    return {
        "version": version,
        "op": op,
        "switchMac": switch_mac,
        "hostMac": host_mac,
        "seq": seq,
        "error": error,
        "length": length,
        "flag": flag,
        "token": token,
        "tlvs": tlvs,
    }


def _text(value: bytes) -> str:
    return value.split(b"\0", 1)[0].decode("ascii", "replace").strip()


def _ip(value: bytes) -> str:
    return socket.inet_ntoa(value) if len(value) == 4 else ""


def parse_discovery(tlvs: list[tuple[int, bytes]]) -> dict:
    fields: dict = {}
    for kind, value in tlvs:
        if kind == TLV_MODEL:
            fields["model"] = _text(value)
        elif kind == TLV_HOSTNAME:
            fields["hostname"] = _text(value)
        elif kind == TLV_MAC and len(value) == 6:
            fields["mac"] = mac_text(value)
        elif kind == TLV_IP:
            fields["ip"] = _ip(value)
        elif kind == TLV_MASK:
            fields["mask"] = _ip(value)
        elif kind == TLV_GATEWAY:
            fields["gateway"] = _ip(value)
        elif kind == TLV_FIRMWARE:
            fields["firmware"] = _text(value)
        elif kind == TLV_HARDWARE:
            fields["hardware"] = _text(value)
        elif kind == TLV_DHCP and value:
            fields["dhcp"] = bool(value[0])
        elif kind == TLV_NUM_PORTS and value:
            fields["numPorts"] = int.from_bytes(value, "big")
    return fields


def parse_port_stats(value: bytes) -> dict:
    """Decode one TLV 16384 value: port, enabled, link code, then TX/RX good and bad packet counts."""
    port, enabled, link, tx_good, tx_bad, rx_good, rx_bad = struct.unpack("!BBBIIII", value[:19])
    label, speed = LINK_STATUS.get(link, (f"code {link}", None))
    return {
        "port": port,
        "enabled": bool(enabled),
        "linkCode": link,
        "link": label,
        "linkUp": link >= 2,
        "speedMbps": speed,
        "fullDuplex": label.endswith("full"),
        "txGood": tx_good,
        "txBad": tx_bad,
        "rxGood": rx_good,
        "rxBad": rx_bad,
    }


def windows_adapter_mac(host_ip: str) -> str:
    """Return the MAC address of the local adapter that holds host_ip, from `ipconfig /all`."""
    output = subprocess.run(
        ["ipconfig", "/all"], capture_output=True, text=True, timeout=10, check=False
    ).stdout
    mac = ""
    for line in output.splitlines():
        if line and not line.startswith(" "):
            mac = ""
        found = re.search(r"Physical Address[ .]*:\s*([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})", line)
        if found:
            mac = found.group(1)
        if "IPv4 Address" in line and host_ip in line and mac:
            return mac.replace("-", ":").lower()
    raise RuntimeError(f"No local network adapter holds {host_ip}")


@dataclass
class EasySmartClient:
    host_ip: str
    host_mac: str
    timeout: float = 12.0

    def __post_init__(self) -> None:
        self._host_mac = mac_bytes(self.host_mac)
        self._seq = random.randint(1, 30000)

    def _next_seq(self) -> int:
        self._seq = (self._seq % 0xFFFF) + 1
        return self._seq

    def _socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((self.host_ip, HOST_PORT))
        sock.settimeout(0.5)
        return sock

    def _exchange(self, plain: bytes, *, seq: int, reply_ops: set[int], first_only: bool = True) -> list[dict]:
        replies: list[dict] = []
        with self._socket() as sock:
            sock.sendto(crypt(plain), ("255.255.255.255", SWITCH_PORT))
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                try:
                    data, _addr = sock.recvfrom(4096)
                except TimeoutError:
                    continue
                try:
                    packet = parse_packet(crypt(data))
                except ValueError:
                    continue
                if packet["op"] not in reply_ops or packet["seq"] != seq or packet["hostMac"] != self._host_mac:
                    continue
                replies.append(packet)
                if first_only:
                    break
        return replies

    def discover(self) -> list[dict]:
        """Broadcast a discovery request and return every switch that answers within the timeout."""
        seq = self._next_seq()
        packets = self._exchange(
            build_packet(OP_DISCOVERY, host_mac=self._host_mac, seq=seq),
            seq=seq,
            reply_ops={OP_GET_REPLY, OP_SET_REPLY},
            first_only=False,
        )
        seen: dict[str, dict] = {}
        for packet in packets:
            info = parse_discovery(packet["tlvs"])
            info.setdefault("mac", mac_text(packet["switchMac"]))
            seen[info["mac"]] = info
        return list(seen.values())

    def _request(self, op: int, switch_mac: str, tlvs: list[tuple[int, bytes]], token: int = 0) -> dict:
        seq = self._next_seq()
        plain = build_packet(op, host_mac=self._host_mac, seq=seq, switch_mac=mac_bytes(switch_mac), token=token, tlvs=tlvs)
        replies = self._exchange(plain, seq=seq, reply_ops={OP_GET_REPLY, OP_SET_REPLY})
        if not replies:
            raise TimeoutError(f"Switch {switch_mac} did not answer within {self.timeout:.0f} s")
        reply = replies[0]
        if reply["error"]:
            raise RuntimeError(f"Switch {switch_mac} refused the request (error {reply['error']})")
        return reply

    def login(self, switch_mac: str, username: str, password: str) -> int:
        """Obtain a session token and log in with it. Returns the token for later requests."""
        token = self._request(OP_GET, switch_mac, [(TLV_TOKEN, b"")])["token"]
        self._request(
            OP_LOGIN,
            switch_mac,
            [
                (TLV_USERNAME, username.encode("ascii") + b"\0"),
                (TLV_PASSWORD, password.encode("ascii") + b"\0"),
            ],
            token=token,
        )
        return token

    def port_stats(self, switch_mac: str, username: str, password: str) -> list[dict]:
        token = self.login(switch_mac, username, password)
        reply = self._request(OP_GET, switch_mac, [(TLV_PORT_STATS, b"")], token=token)
        return [parse_port_stats(value) for kind, value in reply["tlvs"] if kind == TLV_PORT_STATS and len(value) >= 19]
