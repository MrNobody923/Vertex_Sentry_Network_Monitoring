"""Read and verify per-device rules on compatible TP-Link LuCI and BE/AX encrypted routers."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import ssl
import threading
import time
import urllib.parse
import urllib.request
from typing import Any

from .config import normalize_mac, validate_ip

if os.name == "nt":
    try:
        _BCRYPT = ctypes.WinDLL("bcrypt.dll")
        _H_AES_CBC = ctypes.c_void_p()
        if _BCRYPT.BCryptOpenAlgorithmProvider(ctypes.byref(_H_AES_CBC), ctypes.c_wchar_p("AES"), None, 0) == 0:
            _cbc_prop = "ChainingModeCBC\x00".encode("utf-16-le")
            _BCRYPT.BCryptSetProperty(_H_AES_CBC, ctypes.c_wchar_p("ChainingMode"), _cbc_prop, len(_cbc_prop), 0)
        else:
            _H_AES_CBC = None
    except OSError:
        _BCRYPT = None
        _H_AES_CBC = None
else:
    _BCRYPT = None
    _H_AES_CBC = None


def _aes128_cbc_encrypt_b64(plaintext: str, key_str: str, iv_str: str) -> str:
    if _BCRYPT is None or not _H_AES_CBC:
        raise RuntimeError("Windows CNG AES-128-CBC provider unavailable")
    pt = plaintext.encode("utf-8")
    pad_len = 16 - (len(pt) % 16)
    padded = pt + bytes([pad_len]) * pad_len
    h_key = ctypes.c_void_p()
    if _BCRYPT.BCryptGenerateSymmetricKey(_H_AES_CBC, ctypes.byref(h_key), None, 0, key_str.encode(), 16, 0) != 0:
        raise RuntimeError("BCryptGenerateSymmetricKey failed")
    try:
        iv_buf = ctypes.create_string_buffer(iv_str.encode(), 16)
        out = ctypes.create_string_buffer(len(padded))
        cb = ctypes.c_ulong()
        st = _BCRYPT.BCryptEncrypt(h_key, padded, len(padded), None, iv_buf, 16, out, len(padded), ctypes.byref(cb), 0)
        if st != 0:
            raise RuntimeError(f"BCryptEncrypt failed: {st}")
        return base64.b64encode(out.raw).decode("ascii")
    finally:
        _BCRYPT.BCryptDestroyKey(h_key)


def _aes128_cbc_decrypt_b64(ct_b64: str, key_str: str, iv_str: str) -> str:
    if _BCRYPT is None or not _H_AES_CBC:
        raise RuntimeError("Windows CNG AES-128-CBC provider unavailable")
    ct = base64.b64decode(ct_b64)
    if not ct or len(ct) % 16 != 0:
        raise ValueError("Invalid AES-CBC ciphertext length")
    h_key = ctypes.c_void_p()
    if _BCRYPT.BCryptGenerateSymmetricKey(_H_AES_CBC, ctypes.byref(h_key), None, 0, key_str.encode(), 16, 0) != 0:
        raise RuntimeError("BCryptGenerateSymmetricKey failed")
    try:
        iv_buf = ctypes.create_string_buffer(iv_str.encode(), 16)
        out = ctypes.create_string_buffer(len(ct))
        cb = ctypes.c_ulong()
        st = _BCRYPT.BCryptDecrypt(h_key, ct, len(ct), None, iv_buf, 16, out, len(ct), ctypes.byref(cb), 0)
        if st != 0:
            raise RuntimeError(f"BCryptDecrypt failed: {st}")
        raw = out.raw
        pad_len = raw[-1]
        if not 1 <= pad_len <= 16:
            raise ValueError("Invalid PKCS#7 padding")
        return raw[:-pad_len].decode("utf-8")
    finally:
        _BCRYPT.BCryptDestroyKey(h_key)


def _rsa_pkcs1_v15_encrypt_hex(msg: str, n_hex: str, e_hex: str) -> str:
    m_bytes = msg.encode("utf-8")
    k = len(n_hex) // 2
    ps_len = k - len(m_bytes) - 3
    if ps_len < 8:
        raise ValueError("RSA message too long for PKCS#1 v1.5")
    ps = bytes(secrets.randbelow(255) + 1 for _ in range(ps_len))
    em = b"\x00\x02" + ps + b"\x00" + m_bytes
    c = pow(int.from_bytes(em, "big"), int(e_hex, 16), int(n_hex, 16))
    return c.to_bytes(k, "big").hex()


def _mgf1_sha1(seed: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha1(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


def _rsa_oaep_sha1_encrypt_hex(msg: str, n_hex: str, e_hex: str) -> str:
    m_bytes = msg.encode("utf-8")
    k = len(n_hex) // 2
    hlen = 20
    ps_len = k - len(m_bytes) - 2 * hlen - 2
    if ps_len < 0:
        raise ValueError("RSA message too long for OAEP")
    lhash = hashlib.sha1(b"").digest()
    db = lhash + (b"\x00" * ps_len) + b"\x01" + m_bytes
    seed = os.urandom(hlen)
    db_mask = _mgf1_sha1(seed, k - hlen - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
    seed_mask = _mgf1_sha1(masked_db, hlen)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))
    em = b"\x00" + masked_seed + masked_db
    c = pow(int.from_bytes(em, "big"), int(e_hex, 16), int(n_hex, 16))
    return c.to_bytes(k, "big").hex()


def router_clients(data: object) -> list[dict] | None:
    if isinstance(data, dict):
        data = data.get("list")
    if not isinstance(data, list):
        return None
    clients = {}
    for row in data:
        if not isinstance(row, dict):
            continue
        try:
            ip = validate_ip(row.get("ip") or row.get("ipaddr"))
            mac = normalize_mac(row.get("mac") or row.get("macaddr"))
        except ValueError:
            continue
        if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
            continue
        name = str(row.get("hostname") or row.get("name") or ip)[:100]
        clients[(ip, mac)] = {"ip": ip, "mac": mac, "name": name}
    return list(clients.values()) if clients or not data else None


def _enabled(value: object) -> bool | None:
    token = str(value).strip().lower()
    if token in {"true", "1", "on", "enabled"}:
        return True
    if token in {"false", "0", "off", "disabled"}:
        return False
    return None


def _mac(row: dict) -> str:
    return str(row.get("mac") or row.get("macaddr") or "").upper().replace(":", "-")


class RouterGameControl:
    def __init__(self, config: dict, post) -> None:
        self.host = config["ip"]
        self.port = int(config.get("port") or 80)
        self.scheme = "https" if config.get("useHttps") or self.port in (443, 8443) else "http"
        self.prefix = "/cgi-bin/luci/;stok=" + urllib.parse.quote(str(config["stok"]), safe="") + "/admin/"
        self.post = post

    def _request(self, endpoint: str, **fields):
        reply = self.post(
            self.host,
            self.port,
            self.scheme,
            self.prefix + endpoint,
            timeout=1.2,
            data=urllib.parse.urlencode(fields or {"operation": "read"}).encode(),
        )
        if isinstance(reply, dict) and reply.get("success") is True:
            return reply.get("data")
        return None

    @staticmethod
    def _endpoint(mode: str) -> str:
        return "qos?form=device_list" if mode == "throttle" else "access_control?form=black_devices"

    def clients(self) -> list[dict] | None:
        return router_clients(self._request("client?form=client_list"))

    def has_client(self, ip: str, mac: str) -> bool:
        return any(row["ip"] == ip and _mac(row) == mac for row in self.clients() or [])

    def deny_list_enabled(self) -> bool | None:
        settings = self._request("access_control?form=setting")
        if not isinstance(settings, dict) or "enable" not in settings:
            return None
        enabled = _enabled(settings["enable"])
        if enabled is not True:
            return enabled
        return str(settings.get("mode") or "").lower() in {"black", "blacklist", "deny", "denylist"}

    def read(self, mode: str, mac: str) -> dict | None:
        if mode == "cut":
            if self.deny_list_enabled() is not True:
                return None
        data = self._request(self._endpoint(mode))
        if isinstance(data, dict):
            data = data.get("list")
        if not isinstance(data, list) or any(not isinstance(row, dict) or not _mac(row) for row in data):
            return None
        hits = [row for row in data if _mac(row) == mac]
        if len(hits) > 1:
            return None
        if mode == "cut":
            return (
                {
                    "present": bool(hits),
                    "key": str(hits[0].get("key") or mac),
                    "name": str(hits[0].get("name") or ""),
                }
                if hits
                else {"present": False}
            )
        if not hits:
            return None
        row = hits[0]
        enabled = _enabled(row.get("enable"))
        # Only use an exposed hard-limit form. A device-priority flag is insufficient.
        if enabled is None or any(
            field not in row for field in ("up_band", "down_band", "up_unit", "down_unit")
        ):
            return None
        if any(str(row[field]) not in {"Kbps", "kbps", "KB/s"} for field in ("up_unit", "down_unit")):
            return None
        return {
            "enable": "on" if enabled else "off",
            "key": str(row.get("key") or mac),
            **{field: str(row[field]) for field in ("up_band", "down_band", "up_unit", "down_unit")},
        }

    def change(self, plan: dict, restore: bool = False) -> bool:
        mode, mac, before = plan["mode"], plan["mac"], plan["before"]
        current = self.read(mode, mac)
        if current is None:
            return False
        endpoint = self._endpoint(mode)
        if mode == "throttle":
            desired = plan["after"]
            expected = before if restore else desired
            if current == expected:
                return restore
            if current != (desired if restore else before):
                return False
            self._request(endpoint, operation="update", mac=mac, **expected)
            return self.read(mode, mac) == expected
        if restore:
            if not current["present"]:
                return True
            if current["name"] and current["name"] != plan["name"]:
                return False
            self._request(endpoint, operation="remove", key=current["key"], mac=mac)
        else:
            if current["present"]:
                return False
            self._request(endpoint, operation="insert", mac=mac, name=plan["name"])
        readback = self.read(mode, mac)
        return (
            readback is not None
            and readback["present"] is not restore
            and (restore or not readback["name"] or readback["name"] == plan["name"])
        )


class TPLinkEncryptedControl:
    """Encrypted `stok` session controller for TP-Link Archer AX / BE Wi-Fi 7 routers (e.g. BE230 / BE3600)."""

    _instances_lock = threading.Lock()
    _instances: dict[tuple[str, int, str], TPLinkEncryptedControl] = {}

    def __init__(self, host: str, port: int = 80, scheme: str = "http") -> None:
        self.host = host
        self.port = port
        self.scheme = scheme
        self._lock = threading.RLock()
        self.stok = ""
        self._sysauth = ""
        self._aes_key = ""
        self._aes_iv = ""
        self._hash = ""
        self._seq = 0
        self._sig_n = ""
        self._sig_e = ""
        self._use_sha256 = True
        self._use_oaep = True
        self._replace_hash = True
        self._rejected_pwd_digest = ""
        self.last_error = ""
        self._last_login_at = 0.0

    @classmethod
    def for_router(cls, config: dict[str, Any]) -> TPLinkEncryptedControl | None:
        host = str(config.get("ip") or "").strip()
        pwd = str(config.get("password") or "")
        if not host or not pwd or _BCRYPT is None:
            return None
        port = int(config.get("port") or 80)
        scheme = "https" if config.get("useHttps") or port in (443, 8443) else "http"
        key = (host, port, scheme)
        with cls._instances_lock:
            inst = cls._instances.get(key)
            if inst is None:
                inst = cls(host, port, scheme)
                cls._instances[key] = inst
        inst.ensure_authenticated(pwd)
        return inst

    def _post_unencrypted(self, path: str, fields: dict[str, Any], timeout: float = 2.5) -> dict[str, Any] | None:
        url = f"{self.scheme}://{self.host}:{self.port}{path}"
        body = urllib.parse.urlencode(fields).encode("utf-8")
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Cache-Control": "no-cache",
            "User-Agent": "Pulse/2.1",
        }
        # Newer BE firmware ties the session to a `sysauth` cookie set at login.
        if self.stok and getattr(self, "_sysauth", ""):
            headers["Cookie"] = f"sysauth={self._sysauth}"
        req = urllib.request.Request(url, data=body, headers=headers)
        ctx = ssl._create_unverified_context() if self.scheme == "https" else None
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                for cookie in resp.headers.get_all("Set-Cookie") or []:
                    if cookie.startswith("sysauth="):
                        self._sysauth = cookie.split(";", 1)[0][len("sysauth="):]
                return json.loads(resp.read(131072).decode("utf-8", "ignore"))
        except Exception:
            return None

    def _detect_cert_features_locked(self) -> None:
        cfg_res = self._post_unencrypted("/cgi-bin/luci/;stok=/device_config?form=config", {"operation": "read"})
        data = cfg_res.get("data") if isinstance(cfg_res, dict) else None
        certs = data.get("certification") if isinstance(data, dict) else None
        if isinstance(certs, list):
            cert_set = {str(c) for c in certs}
            self._use_sha256 = bool(
                cert_set & {"SG CLS L1 STAGE2", "SG CLS L4", "CE RED", "RG"}
            )
            self._use_oaep = "SG CLS L1 STAGE2" in cert_set
            self._replace_hash = "SG CLS L1 STAGE2" in cert_set

    def _sign_payload_locked(self, ct_len: int, *, with_aes_key: bool) -> str:
        aes_fmt = f"k={self._aes_key}&i={self._aes_iv}"
        raw_sig = f"h={self._hash}&s={self._seq + ct_len}"
        if with_aes_key:
            raw_sig = f"{aes_fmt}&{raw_sig}"
        chunks = [raw_sig[i : i + 53] for i in range(0, len(raw_sig), 53)]
        if with_aes_key:
            enc_fn = _rsa_oaep_sha1_encrypt_hex if self._use_oaep else _rsa_pkcs1_v15_encrypt_hex
            return "".join(enc_fn(ch, self._sig_n, self._sig_e) for ch in chunks)
        if not self._use_oaep:
            return "".join(_rsa_pkcs1_v15_encrypt_hex(ch, self._sig_n, self._sig_e) for ch in chunks)
        return "".join(
            hmac.new(aes_fmt.encode("utf-8"), ch.encode("utf-8"), hashlib.sha256).hexdigest() for ch in chunks
        )

    def ensure_authenticated(self, password: str) -> bool:
        if not password:
            return False
        pwd_digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
        with self._lock:
            if self.stok and (time.monotonic() - self._last_login_at) < 300.0 and self._rejected_pwd_digest != pwd_digest:
                return True
            if self._rejected_pwd_digest == pwd_digest:
                self.last_error = (
                    f"Main router ({self.host}) rejected the saved admin password. "
                    "Open Settings -> Router Settings and enter your TP-Link router admin password."
                )
                return False
            return self._login_locked(password, pwd_digest)

    def _login_locked(self, password: str, pwd_digest: str, *, confirm_conflict: bool = False) -> bool:
        self._detect_cert_features_locked()
        keys_res = self._post_unencrypted("/cgi-bin/luci/;stok=/login?form=keys", {"operation": "read"})
        auth_res = self._post_unencrypted("/cgi-bin/luci/;stok=/login?form=auth", {"operation": "read"})
        k_data = keys_res.get("data") if isinstance(keys_res, dict) else None
        a_data = auth_res.get("data") if isinstance(auth_res, dict) else None
        if not isinstance(k_data, dict) or not isinstance(a_data, dict):
            self.last_error = f"Main router ({self.host}) did not expose TP-Link encrypted login keys."
            return False
        pwd_pair = k_data.get("password")
        sig_pair = a_data.get("key")
        if not (isinstance(pwd_pair, list) and len(pwd_pair) >= 2 and isinstance(sig_pair, list) and len(sig_pair) >= 2):
            return False

        pwd_n, pwd_e = str(pwd_pair[0]), str(pwd_pair[1])
        self._sig_n, self._sig_e = str(sig_pair[0]), str(sig_pair[1])
        self._seq = int(a_data.get("seq") or 0)
        self._aes_key = "".join(str(secrets.randbelow(10)) for _ in range(16))
        self._aes_iv = "".join(str(secrets.randbelow(10)) for _ in range(16))
        raw_cred = f"admin{password}".encode("utf-8")
        self._hash = (
            hashlib.sha256(raw_cred).hexdigest() if self._use_sha256 else hashlib.md5(raw_cred).hexdigest()
        )

        enc_pwd = _rsa_pkcs1_v15_encrypt_hex(password, pwd_n, pwd_e)
        fields: dict[str, Any] = {"password": enc_pwd, "operation": "login"}
        if confirm_conflict:
            fields["confirm"] = "true"
        plain = urllib.parse.urlencode(fields)
        ct_b64 = _aes128_cbc_encrypt_b64(plain, self._aes_key, self._aes_iv)
        sign_hex = self._sign_payload_locked(len(ct_b64), with_aes_key=True)
        raw_reply = self._post_unencrypted(
            "/cgi-bin/luci/;stok=/login?form=login", {"sign": sign_hex, "data": ct_b64}, timeout=4.0
        )
        if not isinstance(raw_reply, dict):
            self.last_error = f"No response from router {self.host} during login."
            return False
        dec = raw_reply
        if isinstance(raw_reply.get("data"), str) and raw_reply["data"]:
            try:
                dec = json.loads(_aes128_cbc_decrypt_b64(raw_reply["data"], self._aes_key, self._aes_iv))
            except Exception:
                dec = raw_reply

        err_code = str(dec.get("errorcode") or dec.get("error_code") or dec.get("error") or "").strip().lower()
        if dec.get("success") is True and isinstance(dec.get("data"), dict) and dec["data"].get("stok"):
            self.stok = str(dec["data"]["stok"])
            self._last_login_at = time.monotonic()
            self._rejected_pwd_digest = ""
            self.last_error = ""
            return True
        if err_code == "user conflict" and not confirm_conflict:
            return self._login_locked(password, pwd_digest, confirm_conflict=True)
        if "login failed" in err_code or "incorrect" in err_code or "attempt" in err_code:
            self._rejected_pwd_digest = pwd_digest
            self.stok = ""
            self.last_error = (
                f"Main router ({self.host}) rejected the saved admin password. "
                "Open Settings -> Router Settings and enter your TP-Link router admin password."
            )
            return False
        self.stok = ""
        self.last_error = f"Router {self.host} login failed ({err_code or 'unrecognized response'})."
        return False

    def request_encrypted(self, endpoint: str, _timeout: float = 9.0, **fields: Any) -> dict[str, Any] | None:
        with self._lock:
            if not self.stok:
                return None
            ep = endpoint if endpoint.startswith("/") else f"/admin/{endpoint}"
            serialized_parts: list[str] = []
            payload = fields or {"operation": "read"}
            for k, v in payload.items():
                if v is None:
                    continue
                val_s = v if isinstance(v, (str, int, float, bool)) else json.dumps(v, separators=(",", ":"))
                if isinstance(val_s, bool):
                    val_s = "true" if val_s else "false"
                serialized_parts.append(
                    f"{urllib.parse.quote(str(k), safe='')}={urllib.parse.quote(str(val_s), safe='')}"
                )
            plain = "&".join(serialized_parts)
            ct_b64 = _aes128_cbc_encrypt_b64(plain, self._aes_key, self._aes_iv)
            if self._replace_hash:
                self._hash = hashlib.sha256(ct_b64.encode("ascii")).hexdigest()
            sign_hex = self._sign_payload_locked(len(ct_b64), with_aes_key=False)
            enc_stok = urllib.parse.quote(self.stok, safe="")
            raw = self._post_unencrypted(
                f"/cgi-bin/luci/;stok={enc_stok}{ep}",
                {"sign": sign_hex, "data": ct_b64},
                timeout=_timeout,
            )
            if not isinstance(raw, dict) or not isinstance(raw.get("data"), str) or not raw["data"]:
                if isinstance(raw, dict) and str(raw.get("errorcode") or "") == "timeout":
                    self.stok = ""
                return None
            try:
                dec = json.loads(_aes128_cbc_decrypt_b64(raw["data"], self._aes_key, self._aes_iv))
            except Exception:
                self.stok = ""
                return None
            if not isinstance(dec, dict):
                return None
            if dec.get("success") is False and str(dec.get("errorcode") or "") == "timeout":
                self.stok = ""
                return None
            return dec

    def _load_smart_clients(self) -> list[dict[str, Any]] | None:
        res = self.request_encrypted("/admin/smart_network?form=game_accelerator", operation="loadDevice")
        if not isinstance(res, dict) or res.get("success") is not True:
            return None
        data = res.get("data")
        if isinstance(data, dict):
            data = data.get("list") or data.get("data")
        return data if isinstance(data, list) else None

    def clients(self) -> list[dict[str, str]] | None:
        rows = self._load_smart_clients()
        if rows is None:
            res = self.request_encrypted("/admin/dhcps?form=client", operation="read")
            rows = res.get("data") if isinstance(res, dict) and isinstance(res.get("data"), list) else None
        if rows is None:
            return None
        out: dict[tuple[str, str], dict[str, str]] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            raw_ip = str(row.get("ip") or row.get("ipaddr") or "").strip()
            if not raw_ip or raw_ip == "0.0.0.0":
                continue
            try:
                ip = validate_ip(raw_ip)
                mac = normalize_mac(row.get("mac") or row.get("macaddr"))
            except ValueError:
                continue
            name = str(row.get("deviceName") or row.get("hostname") or row.get("name") or ip)[:100]
            out[(ip, mac)] = {"ip": ip, "mac": mac, "name": name}
        return list(out.values())

    def has_client(self, ip: str, mac: str) -> bool:
        target_mac = mac.upper().replace(":", "-")
        rows = self._load_smart_clients()
        if rows is not None:
            if any(_mac(r) == target_mac or str(r.get("ip") or "") == ip for r in rows if isinstance(r, dict)):
                return True
        return any(row["ip"] == ip or _mac(row) == target_mac for row in self.clients() or [])

    def read(self, mode: str, mac: str) -> dict[str, Any] | None:
        target_mac = mac.upper().replace(":", "-")
        if mode == "throttle":
            rows = self._load_smart_clients()
            if rows is None:
                return None
            hits = [r for r in rows if isinstance(r, dict) and _mac(r) == target_mac]
            if not hits:
                # BE3600 allows writing `client_speed_limit` for any LAN client MAC even before it appears in active traffic
                return {
                    "enable": "off",
                    "key": target_mac,
                    "up_band": "-1",
                    "down_band": "-1",
                    "up_unit": "Kbps",
                    "down_unit": "Kbps",
                }
            row = hits[0]
            enabled = _enabled(row.get("enableLimit")) is True
            dl = int(row.get("downloadLimit") if row.get("downloadLimit") is not None else -1)
            ul = int(row.get("uploadLimit") if row.get("uploadLimit") is not None else -1)
            return {
                "enable": "on" if enabled else "off",
                "key": target_mac,
                "up_band": str(ul),
                "down_band": str(dl),
                "up_unit": "Kbps",
                "down_unit": "Kbps",
            }

        # mode == "cut" -> TP-Link BE3600 Access Control Blacklist
        en_res = self.request_encrypted("/admin/access_control?form=enable", operation="read")
        md_res = self.request_encrypted("/admin/access_control?form=mode", operation="read")
        # BE230 firmware 1.2.x never answers this read (the router's own page hangs too),
        # so a silent reply means "unreadable", not "failed".
        bl_res = self.request_encrypted("/admin/access_control?form=black_list", _timeout=4.0, operation="load")
        if not (isinstance(en_res, dict) and isinstance(md_res, dict)):
            return None
        unreadable = not isinstance(bl_res, dict)
        if unreadable:
            bl_res = {}
        en_data = en_res.get("data") if isinstance(en_res.get("data"), dict) else {}
        md_data = md_res.get("data") if isinstance(md_res.get("data"), dict) else {}
        ac_mode = str(md_data.get("access_mode") or md_data.get("mode") or "black").strip().lower()
        if ac_mode == "white":
            self.last_error = "Router Access Control is set to Whitelist mode; refusing to switch to Blacklist."
            return None
        ac_enabled = _enabled(en_data.get("enable")) is True
        bl_rows = bl_res.get("data")
        if isinstance(bl_rows, dict):
            bl_rows = bl_rows.get("data") or bl_rows.get("list")
        if not isinstance(bl_rows, list):
            bl_rows = []
        for idx, row in enumerate(bl_rows):
            if isinstance(row, dict) and _mac(row) == target_mac:
                return {
                    "present": ac_enabled,
                    "key": str(row.get("key") or f"key-{idx}"),
                    "index": idx,
                    "name": str(row.get("name") or ""),
                    "acWasOff": not ac_enabled,
                }
        return {"present": False, "acWasOff": not ac_enabled, "unreadable": unreadable}

    def change(self, plan: dict[str, Any], restore: bool = False) -> bool:
        mode = plan["mode"]
        mac = str(plan["mac"]).upper().replace(":", "-")
        before = plan["before"]
        current = self.read(mode, mac)
        if current is None:
            return False

        if mode == "throttle":
            desired = plan["after"]
            expected = before if restore else desired
            en_flag = str(expected.get("enable") or "off")
            dl_val = int(expected["down_band"]) if en_flag == "on" else int(before.get("down_band") or -1)
            ul_val = int(expected["up_band"]) if en_flag == "on" else int(before.get("up_band") or -1)
            if en_flag == "off":
                dl_val = -1 if dl_val <= 0 else dl_val
                ul_val = -1 if ul_val <= 0 else ul_val
            res = self.request_encrypted(
                "/admin/smart_network?form=client_speed_limit",
                operation="write",
                mac=mac,
                enableLimit=en_flag,
                downloadLimit=dl_val,
                uploadLimit=ul_val,
            )
            if not isinstance(res, dict) or res.get("success") is not True:
                return False
            readback = self.read(mode, mac)
            return readback is not None and readback.get("enable") == en_flag

        # mode == "cut"
        if restore:
            unreadable = bool(current.get("unreadable"))
            if not current.get("present") and not unreadable:
                return True
            idx = int(current.get("index") or 0)
            # The router keys deny-list entries by MAC, so this works even when the list can't be read.
            key = str(current.get("key") or (mac if unreadable else f"key-{idx}"))
            rem = self.request_encrypted(
                "/admin/access_control?form=black_list",
                operation="remove",
                key=key,
                index=idx,
            )
            if not isinstance(rem, dict) or rem.get("success") is not True:
                return False
            if before.get("acWasOff"):
                self.request_encrypted("/admin/access_control?form=enable", operation="write", enable="off")
            if unreadable:
                return True
            check = self.read(mode, mac)
            return check is not None and not check.get("present")

        if current.get("present"):
            return True
        self.request_encrypted("/admin/access_control?form=mode", operation="write", access_mode="black")
        self.request_encrypted("/admin/access_control?form=enable", operation="write", enable="on")
        ins = self.request_encrypted(
            "/admin/access_control?form=black_list",
            operation="insert",
            index=0,
            new=json.dumps({"name": plan["name"], "mac": mac}, separators=(",", ":")),
        )
        if not isinstance(ins, dict) or ins.get("success") is not True:
            return False
        if current.get("unreadable"):
            return True
        check = self.read(mode, mac)
        return check is not None and bool(check.get("present"))

