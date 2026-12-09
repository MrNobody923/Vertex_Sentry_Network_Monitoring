"""Stateless DNS, TLS 1.3 ClientHello SNI, HTTP Host, TZSP, and RFC 9001 QUIC Initial dissectors.

Implements native Windows CNG (`bcrypt.dll`) AES-128-ECB header-protection removal and
AES-128-GCM payload decryption for QUIC v1 (RFC 9001) and QUIC v2 (RFC 9369) Initial packets,
with bounded multi-packet CRYPTO stream reassembly for Post-Quantum TLS 1.3 handshakes.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import re
import socket
import struct
import threading
import time


def extract_dns_qname_payload(payload: bytes, is_tcp: bool = False) -> str:
    """Extract the queried DNS hostname cleanly from raw UDP/TCP DNS payload."""
    if not payload or len(payload) < 12:
        return ""
    if is_tcp and len(payload) >= 14:
        try:
            tcp_len = struct.unpack("!H", payload[:2])[0]
            if tcp_len == len(payload) - 2:
                payload = payload[2:]
        except struct.error:
            return ""
    if len(payload) < 12:
        return ""
    try:
        qdcount = struct.unpack("!H", payload[4:6])[0]
    except struct.error:
        return ""
    if qdcount < 1 or qdcount > 16:
        return ""
    pos = 12
    labels: list[str] = []
    total_len = 0
    while pos < len(payload) and len(labels) < 20:
        length = payload[pos]
        if length == 0:
            break
        if length >= 0xC0 or length > 63:
            return ""
        pos += 1
        if pos + length > len(payload):
            return ""
        lbl = payload[pos : pos + length].decode("ascii", "ignore").lower()
        if not lbl:
            return ""
        labels.append(lbl)
        total_len += len(lbl) + 1
        if total_len > 253:
            return ""
        pos += length
    if not labels:
        return ""
    qname = ".".join(labels).strip(".")
    if qname.endswith((".in-addr.arpa", ".ip6.arpa")):
        return ""
    return qname


_QUIC_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
_QUIC_SALT_V2 = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")
_DPI_STREAM_LOCK = threading.Lock()
_TLS_TCP_FRAGMENTS: dict[tuple[str, int, str, int], tuple[float, int, bytes]] = {}
_QUIC_CRYPTO_STREAMS: dict[bytes, tuple[float, dict[int, bytes]]] = {}
_FB_RESOLVED_FLOW_IPS: dict[tuple[str, str], tuple[float, str, str, str, float]] = {}

if os.name == "nt":

    class _BCryptAuthCipherModeInfo(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_ulong),
            ("dwInfoVersion", ctypes.c_ulong),
            ("pbNonce", ctypes.c_void_p),
            ("cbNonce", ctypes.c_ulong),
            ("pbAuthData", ctypes.c_void_p),
            ("cbAuthData", ctypes.c_ulong),
            ("pbTag", ctypes.c_void_p),
            ("cbTag", ctypes.c_ulong),
            ("pbMacContext", ctypes.c_void_p),
            ("cbMacContext", ctypes.c_ulong),
            ("cbAAD", ctypes.c_ulong),
            ("cbData", ctypes.c_ulonglong),
            ("dwFlags", ctypes.c_ulong),
        ]

    try:
        _BCRYPT_DLL = ctypes.WinDLL("bcrypt.dll")
        _H_AES_ECB = ctypes.c_void_p()
        _H_AES_GCM = ctypes.c_void_p()
        if (
            _BCRYPT_DLL.BCryptOpenAlgorithmProvider(
                ctypes.byref(_H_AES_ECB), ctypes.c_wchar_p("AES"), None, 0
            )
            == 0
        ):
            _ecb_m = "ChainingModeECB\x00".encode("utf-16-le")
            _BCRYPT_DLL.BCryptSetProperty(
                _H_AES_ECB, ctypes.c_wchar_p("ChainingMode"), _ecb_m, len(_ecb_m), 0
            )
        if (
            _BCRYPT_DLL.BCryptOpenAlgorithmProvider(
                ctypes.byref(_H_AES_GCM), ctypes.c_wchar_p("AES"), None, 0
            )
            == 0
        ):
            _gcm_m = "ChainingModeGCM\x00".encode("utf-16-le")
            _BCRYPT_DLL.BCryptSetProperty(
                _H_AES_GCM, ctypes.c_wchar_p("ChainingMode"), _gcm_m, len(_gcm_m), 0
            )
    except OSError:
        _BCRYPT_DLL = None
        _H_AES_ECB = None
        _H_AES_GCM = None
else:
    _BCRYPT_DLL = None
    _H_AES_ECB = None
    _H_AES_GCM = None


def _hkdf_extract_sha256(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label_sha256(secret: bytes, label: str, length: int) -> bytes:
    full_label = b"tls13 " + label.encode("ascii")
    hkdf_label = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00"
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(secret, prev + hkdf_label + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def _aes128_ecb_block(key16: bytes, block16: bytes) -> bytes:
    if _BCRYPT_DLL is None or not _H_AES_ECB or len(key16) != 16 or len(block16) != 16:
        return b""
    h_key = ctypes.c_void_p()
    if _BCRYPT_DLL.BCryptGenerateSymmetricKey(_H_AES_ECB, ctypes.byref(h_key), None, 0, key16, 16, 0) != 0:
        return b""
    try:
        out = ctypes.create_string_buffer(16)
        cb_res = ctypes.c_ulong()
        st = _BCRYPT_DLL.BCryptEncrypt(h_key, block16, 16, None, None, 0, out, 16, ctypes.byref(cb_res), 0)
        return out.raw if st == 0 else b""
    finally:
        _BCRYPT_DLL.BCryptDestroyKey(h_key)


def _aes128_gcm_decrypt(key16: bytes, nonce12: bytes, aad: bytes, ct_and_tag: bytes) -> bytes:
    if (
        _BCRYPT_DLL is None
        or not _H_AES_GCM
        or len(key16) != 16
        or len(nonce12) != 12
        or len(ct_and_tag) < 16
    ):
        return b""
    ct = ct_and_tag[:-16]
    tag = ct_and_tag[-16:]
    h_key = ctypes.c_void_p()
    if _BCRYPT_DLL.BCryptGenerateSymmetricKey(_H_AES_GCM, ctypes.byref(h_key), None, 0, key16, 16, 0) != 0:
        return b""
    try:
        nonce_buf = ctypes.create_string_buffer(nonce12, 12)
        aad_buf = ctypes.create_string_buffer(aad, len(aad))
        tag_buf = ctypes.create_string_buffer(tag, 16)
        info = _BCryptAuthCipherModeInfo()
        info.cbSize = ctypes.sizeof(_BCryptAuthCipherModeInfo)
        info.dwInfoVersion = 1
        info.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
        info.cbNonce = 12
        info.pbAuthData = ctypes.cast(aad_buf, ctypes.c_void_p)
        info.cbAuthData = len(aad)
        info.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
        info.cbTag = 16
        out = ctypes.create_string_buffer(max(1, len(ct)))
        cb_res = ctypes.c_ulong()
        st = _BCRYPT_DLL.BCryptDecrypt(
            h_key, ct, len(ct), ctypes.byref(info), None, 0, out, len(ct), ctypes.byref(cb_res), 0
        )
        return out.raw[: cb_res.value] if st == 0 else b""
    finally:
        _BCRYPT_DLL.BCryptDestroyKey(h_key)


def _read_quic_varint(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        return -1, pos
    first = buf[pos]
    prefix = first >> 6
    length = 1 << prefix
    if pos + length > len(buf):
        return -1, pos
    val = first & 0x3F
    for idx in range(1, length):
        val = (val << 8) | buf[pos + idx]
    return val, pos + length


def extract_quic_sni(
    payload: bytes,
    *,
    streams: dict[bytes, tuple[float, dict[int, bytes]]] | None = None,
    observed_at: float | None = None,
) -> str:
    """Decrypt RFC 9001 QUIC v1/v2 Client Initial packets (UDP 443) and extract TLS 1.3 ClientHello SNI."""
    if not payload or len(payload) < 48 or _BCRYPT_DLL is None:
        return ""
    b0 = payload[0]
    if (b0 & 0xC0) != 0xC0:
        return ""
    try:
        version = struct.unpack("!I", payload[1:5])[0]
    except struct.error:
        return ""
    pkt_type = (b0 & 0x30) >> 4
    if version == 0x00000001 and pkt_type == 0x00:
        salt = _QUIC_SALT_V1
        k_lbl, iv_lbl, hp_lbl = "quic key", "quic iv", "quic hp"
    elif version == 0x6B3343CF and pkt_type == 0x01:
        salt = _QUIC_SALT_V2
        k_lbl, iv_lbl, hp_lbl = "quicv2 key", "quicv2 iv", "quicv2 hp"
    else:
        return ""

    pos = 5
    if pos >= len(payload):
        return ""
    dcid_len = payload[pos]
    pos += 1
    if dcid_len > 20 or pos + dcid_len >= len(payload):
        return ""
    dcid = payload[pos : pos + dcid_len]
    pos += dcid_len
    scid_len = payload[pos]
    pos += 1
    if scid_len > 20 or pos + scid_len >= len(payload):
        return ""
    pos += scid_len

    token_len, pos = _read_quic_varint(payload, pos)
    if token_len < 0 or token_len > 2048 or pos + token_len >= len(payload):
        return ""
    pos += token_len

    rem_len, pn_offset = _read_quic_varint(payload, pos)
    if rem_len < 20 or pn_offset + 20 > len(payload):
        return ""
    pkt_end = min(len(payload), pn_offset + rem_len)
    if pkt_end - pn_offset < 20:
        return ""

    init_secret = _hkdf_extract_sha256(salt, dcid)
    client_init = _hkdf_expand_label_sha256(init_secret, "client in", 32)
    key = _hkdf_expand_label_sha256(client_init, k_lbl, 16)
    iv = _hkdf_expand_label_sha256(client_init, iv_lbl, 12)
    hp = _hkdf_expand_label_sha256(client_init, hp_lbl, 16)

    sample = payload[pn_offset + 4 : pn_offset + 20]
    mask = _aes128_ecb_block(hp, sample)
    if len(mask) != 16:
        return ""
    first_byte = b0 ^ (mask[0] & 0x0F)
    pn_len = (first_byte & 0x03) + 1
    if pn_offset + pn_len + 16 > pkt_end:
        return ""
    pn_bytes = bytes(payload[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
    aad = bytes([first_byte]) + payload[1:pn_offset] + pn_bytes
    nonce = bytearray(iv)
    for i in range(pn_len):
        nonce[12 - pn_len + i] ^= pn_bytes[i]
    ct_and_tag = payload[pn_offset + pn_len : pkt_end]
    plaintext = _aes128_gcm_decrypt(key, bytes(nonce), aad, ct_and_tag)
    if not plaintext:
        return ""

    chunks: dict[int, bytes] = {}
    fpos = 0
    while fpos < len(plaintext):
        ftype = plaintext[fpos]
        fpos += 1
        if ftype in (0x00, 0x01):
            continue
        if ftype == 0x06:
            c_off, fpos = _read_quic_varint(plaintext, fpos)
            c_len, fpos = _read_quic_varint(plaintext, fpos)
            if c_off < 0 or c_len < 0 or fpos + c_len > len(plaintext):
                break
            if c_off < 4096 and c_len > 0:
                chunks[c_off] = plaintext[fpos : fpos + min(c_len, 4096 - c_off)]
            fpos += c_len
            continue
        if ftype in (0x02, 0x03):
            _, fpos = _read_quic_varint(plaintext, fpos)
            _, fpos = _read_quic_varint(plaintext, fpos)
            rcnt, fpos = _read_quic_varint(plaintext, fpos)
            _, fpos = _read_quic_varint(plaintext, fpos)
            if rcnt < 0 or rcnt > 64:
                break
            for _ in range(rcnt):
                _, fpos = _read_quic_varint(plaintext, fpos)
                _, fpos = _read_quic_varint(plaintext, fpos)
            if ftype == 0x03:
                for _ in range(3):
                    _, fpos = _read_quic_varint(plaintext, fpos)
            continue
        break

    if not chunks:
        return ""

    streams = _QUIC_CRYPTO_STREAMS if streams is None else streams
    now_m = time.monotonic() if observed_at is None else observed_at
    with _DPI_STREAM_LOCK:
        if len(streams) > 256:
            stale = [k for k, (ts, _) in streams.items() if (now_m - ts) > 4.0]
            for k in stale:
                streams.pop(k, None)
        prev_entry = streams.get(dcid)
        merged = dict(prev_entry[1]) if (prev_entry and (now_m - prev_entry[0]) <= 4.0) else {}
        merged.update(chunks)
        streams[dcid] = (now_m, merged)

    if 0 not in merged:
        return ""
    max_end = min(4096, max(off + len(ch) for off, ch in merged.items()))
    assembled = bytearray(max_end)
    for off in sorted(merged):
        ch = merged[off]
        end_idx = min(max_end, off + len(ch))
        if end_idx > off:
            assembled[off:end_idx] = ch[: end_idx - off]
    tls_rec = b"\x16\x03\x03" + struct.pack("!H", len(assembled)) + bytes(assembled)
    sni = extract_tls_sni(tls_rec)
    if sni:
        with _DPI_STREAM_LOCK:
            streams.pop(dcid, None)
    return sni


def _extract_dns_answer_ipv4s(payload: bytes, is_tcp: bool = False) -> tuple[str, list[str]]:
    """Extract (qname, resolved_ipv4_list) from a DNS response packet."""
    if is_tcp and len(payload) >= 14:
        tcp_len = struct.unpack("!H", payload[:2])[0]
        if tcp_len == len(payload) - 2:
            payload = payload[2:]
    if len(payload) < 16 or not (payload[2] & 0x80) or (payload[3] & 0x0F) != 0:
        return "", []
    qname = extract_dns_qname_payload(payload, is_tcp=False)
    if not qname:
        return "", []
    qdcount, ancount = struct.unpack("!HH", payload[4:8])
    if qdcount < 1 or ancount < 1 or ancount > 32:
        return qname, []

    def _skip_dns_name(buf: bytes, pos: int) -> int:
        for _ in range(64):
            if pos >= len(buf):
                return -1
            b = buf[pos]
            if b == 0:
                return pos + 1
            if (b & 0xC0) == 0xC0:
                return pos + 2 if pos + 1 < len(buf) else -1
            if b > 63 or pos + 1 + b > len(buf):
                return -1
            pos += 1 + b
        return -1

    pos = 12
    for _ in range(qdcount):
        pos = _skip_dns_name(payload, pos)
        if pos < 0 or pos + 4 > len(payload):
            return qname, []
        pos += 4

    ips: list[str] = []
    for _ in range(ancount):
        pos = _skip_dns_name(payload, pos)
        if pos < 0 or pos + 10 > len(payload):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", payload[pos : pos + 10])
        pos += 10
        if pos + rdlen > len(payload):
            break
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, payload[pos : pos + 4]))
        elif rtype == 28 and rclass == 1 and rdlen == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, payload[pos : pos + 16]))
        pos += rdlen
    return qname, ips


def extract_tls_sni(payload: bytes) -> str:
    """Extract Server Name Indication (tls.handshake.extensions_server_name) from TLS ClientHello."""
    if not payload or len(payload) < 48:
        return ""
    # TLS Handshake record (0x16), SSL 3.0 / TLS 1.x version (0x03 0x00..0x04), ClientHello (0x01)
    if payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
        return ""
    try:
        pos = 43  # 5 record + 4 handshake header + 2 client version + 32 client random
        if pos >= len(payload):
            return ""
        sess_len = payload[pos]
        pos += 1 + sess_len
        if pos + 2 > len(payload):
            return ""
        cipher_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2 + cipher_len
        if pos >= len(payload):
            return ""
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return ""
        ext_total = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        end_ext = min(len(payload), pos + ext_total)
        while pos + 4 <= end_ext:
            ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
            pos += 4
            ext_end = pos + ext_len
            if ext_end > end_ext:
                break
            if ext_type == 0x0000 and ext_len >= 5:
                list_len = struct.unpack("!H", payload[pos : pos + 2])[0]
                spos = pos + 2
                send = min(ext_end, spos + list_len)
                while spos + 3 <= send:
                    name_type = payload[spos]
                    name_len = struct.unpack("!H", payload[spos + 1 : spos + 3])[0]
                    spos += 3
                    if spos + name_len > send:
                        break
                    if name_type == 0x00 and 3 <= name_len <= 253:
                        host = payload[spos : spos + name_len].decode("ascii", "ignore").strip().lower()
                        if re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]", host):
                            return host
                    spos += name_len
            pos = ext_end
    except (struct.error, IndexError):
        return ""
    return ""


def extract_http_host(payload: bytes) -> str:
    """Extract http.host header cleanly from cleartext HTTP request payloads."""
    if not payload or len(payload) < 12:
        return ""
    head = payload[:1024]
    if not head.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"CONNECT ", b"OPTIONS ")):
        return ""
    text = head.decode("ascii", "ignore")
    m = re.search(r"(?:^|\r\n)Host:\s*([A-Za-z0-9.-]{3,253})(?::\d+)?\s*(?:\r\n|$)", text, re.I)
    if m:
        return m.group(1).strip().lower()
    return ""


def unwrap_tzsp_packet(payload: bytes) -> tuple[bytes | None, int]:
    """Unwrap TaZmen Sniffer Protocol (TZSP, UDP 37008) encapsulated router/AP packet frames."""
    if not payload or len(payload) < 6 or payload[0] != 0x01:
        return None, 1
    try:
        encap = struct.unpack("!H", payload[2:4])[0]
    except struct.error:
        return None, 1
    # Map TZSP encap protocol to libpcap DLT (1 = Ethernet, 105 = IEEE 802.11)
    dlt = 1 if encap == 0x0001 else (105 if encap == 0x0012 else 1)
    pos = 4
    for _ in range(32):
        if pos >= len(payload):
            return None, dlt
        tag = payload[pos]
        pos += 1
        if tag == 0x00:  # Padding
            continue
        if tag == 0x01:  # End of tagged fields
            return payload[pos:], dlt
        if pos >= len(payload):
            return None, dlt
        tag_len = payload[pos]
        pos += 1 + tag_len
    return None, dlt

__all__ = [
    "extract_dns_qname_payload",
    "extract_http_host",
    "extract_quic_sni",
    "extract_tls_sni",
    "unwrap_tzsp_packet",
]
