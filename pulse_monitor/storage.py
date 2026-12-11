"""SQLite persistence layer for discovered LAN inventory, events, favourites, and config."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, cast

from .config import (
    CONFIG_FILE,
    DATA_DIR,
    DATABASE_FILE,
    DEFAULT_CONFIG,
    KNOWN_OUI_VENDORS,
    LEGACY_SAMPLE_DEVICES,
    inferred_inventory_mac,
    normalize_mac,
    observed_inventory_mac,
    runtime_attr,
    utc_now,
    validate_device_ip,
    validate_ip,
    validate_port,
)

if TYPE_CHECKING:
    from .engine import Monitor


UPSTREAM_DEVICE_TYPES = {"gateway", "router", "switch", "ap", "firewall"}


def _is_sibling_mac(mac: str, base_mac: str, spread: int = 3) -> bool:
    """True when mac is another port of the device that owns base_mac (same first five bytes, last byte
    within spread). Routers number their LAN, WAN and Wi-Fi MACs consecutively."""
    a, b = mac.lower().split(":"), base_mac.lower().split(":")
    if len(a) != 6 or len(b) != 6 or a == b or a[:5] != b[:5]:
        return False
    try:
        return 0 < abs(int(a[5], 16) - int(b[5], 16)) <= spread
    except ValueError:
        return False


def _runtime_path(name: str, default: Path) -> Path:
    value: object = runtime_attr(name, default)
    if isinstance(value, Path):
        return value
    if isinstance(value, (str, os.PathLike)):
        return Path(os.fsdecode(value))
    raise TypeError(f"{name} must be a filesystem path")


class StorageMixin:
    """Provides persistent SQLite storage and JSON configuration management."""

    @staticmethod
    def _data_dir() -> Path:
        return _runtime_path("DATA_DIR", DATA_DIR)

    @staticmethod
    def _config_file() -> Path:
        return _runtime_path("CONFIG_FILE", CONFIG_FILE)

    @staticmethod
    def _database_file() -> Path:
        return _runtime_path("DATABASE_FILE", DATABASE_FILE)

    @contextmanager
    def _connect(self):
        with closing(sqlite3.connect(self._database_file(), timeout=5)) as db:
            db.row_factory = sqlite3.Row
            with db:
                yield db

    def _event_store(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS discovered_devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    suggested_name TEXT NOT NULL,
                    arp_type TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    authorized INTEGER NOT NULL DEFAULT 0,
                    is_online INTEGER NOT NULL DEFAULT 1,
                    last_scan_id TEXT
                );
                CREATE TABLE IF NOT EXISTS monitor_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS device_favorites (
                    asset_key TEXT PRIMARY KEY,
                    added_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS device_archives (
                    asset_key TEXT PRIMARY KEY,
                    archived_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS device_profiles (
                    mac TEXT PRIMARY KEY,
                    custom_name TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS network_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    mac TEXT,
                    ip TEXT,
                    device_name TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_network_events_timestamp
                    ON network_events(timestamp DESC);
                CREATE TABLE IF NOT EXISTS ping_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_id TEXT NOT NULL,
                    ts_epoch REAL NOT NULL,
                    alive INTEGER NOT NULL,
                    latency_ms REAL
                );
                CREATE INDEX IF NOT EXISTS idx_ping_samples_target_ts
                    ON ping_samples(target_id, ts_epoch DESC);
                CREATE INDEX IF NOT EXISTS idx_ping_samples_ts
                    ON ping_samples(ts_epoch);
                """
            )
            columns = {row["name"] for row in db.execute("PRAGMA table_info(discovered_devices)").fetchall()}
            if "is_online" not in columns:
                db.execute("ALTER TABLE discovered_devices ADD COLUMN is_online INTEGER NOT NULL DEFAULT 1")
            if "last_scan_id" not in columns:
                db.execute("ALTER TABLE discovered_devices ADD COLUMN last_scan_id TEXT")
            if "review_ignored" not in columns:
                db.execute(
                    "ALTER TABLE discovered_devices ADD COLUMN review_ignored INTEGER NOT NULL DEFAULT 0"
                )
            event_columns = {row["name"] for row in db.execute("PRAGMA table_info(network_events)")}
            if "device_id" not in event_columns:
                db.execute("ALTER TABLE network_events ADD COLUMN device_id TEXT")
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_network_events_device ON network_events(device_id, id DESC)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_network_events_mac ON network_events(mac COLLATE NOCASE, id DESC)"
            )

    def save_config(self) -> None:
        self = cast("Monitor", self)
        with self.lock:
            config_file = self._config_file()
            config_file.parent.mkdir(parents=True, exist_ok=True)
            temp_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=config_file.parent,
                    prefix=f".{config_file.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as temp_file:
                    temp_path = Path(temp_file.name)
                    json.dump(self.config, temp_file, indent=2)
                os.replace(temp_path, config_file)
            finally:
                if temp_path is not None:
                    temp_path.unlink(missing_ok=True)

    def update_router_config(self, body: dict, *, select_primary: bool = False) -> str:
        self = cast("Monitor", self)
        with self.lock:
            primary = self.config["router"]
            primary_ip = primary.get("ip", DEFAULT_CONFIG["router"]["ip"])
            target_ip = self._validate_ip(body.get("ip") or primary_ip)
            previous_routers = self.config.get("routers")
            saved = previous_routers
            if isinstance(saved, list):
                saved = {
                    str(router["ip"]): router
                    for router in saved
                    if isinstance(router, dict) and router.get("ip")
                }
            routers = (
                {key: dict(router) for key, router in (saved or {}).items() if isinstance(router, dict)}
                if isinstance(saved, dict)
                else {}
            )
            current = {**primary, **routers.get(primary_ip, {}), "ip": primary_ip}
            entry = dict(current if target_ip == primary_ip else routers.get(target_ip, {}))
            entry["ip"] = target_ip
            if body.get("port") is not None and str(body["port"]).strip():
                entry["port"] = self._validate_port(body["port"])
            if "useHttps" in body:
                entry["useHttps"] = bool(body["useHttps"])
            for key, limit in (("stok", 256), ("password", 256), ("username", 128)):
                if key in body:
                    entry[key] = str(body[key] or "")[:limit]
            if "snmpCommunity" in body:
                entry["snmpCommunity"] = str(body["snmpCommunity"] or "public")[:64]
            if "wanInterfaceIndex" in body:
                raw_index = body["wanInterfaceIndex"]
                index = "" if raw_index is None else str(raw_index).strip()
                if index and (
                    not index.isascii()
                    or not index.isdecimal()
                    or len(index) > 10
                    or not 0 < int(index) <= 2_147_483_647
                ):
                    raise ValueError("Enter a valid SNMP WAN interface index")
                entry["wanInterfaceIndex"] = int(index) if index else None
            for key, limit in (("name", 120), ("role", 60)):
                value = str(body.get(key) or "").strip()
                if value:
                    entry[key] = value[:limit]
            routers[target_ip] = entry

            if target_ip == primary_ip:
                new_primary = entry
            elif select_primary:
                routers[primary_ip] = current
                new_primary = {**DEFAULT_CONFIG["router"], **entry}
            else:
                new_primary = primary
            self.config.update(router=new_primary, routers=routers)
            try:
                self.save_config()
            except (OSError, TypeError, ValueError):
                self.config.update(router=primary, routers=previous_routers)
                raise
            return target_ip

    def get_devices(self) -> list[dict]:
        self = cast("Monitor", self)
        with self.lock:
            devices = [dict(device) for device in self.config.get("devices", [])]
        favorites = self._favorite_keys()
        archived = self._archived_keys()
        for device in devices:
            ip_key = f"ip:{device['ip']}"
            favorite_key = f"mac:{device['mac'].lower()}" if device.get("mac") else ip_key
            device["favoriteKey"] = (
                favorite_key if favorite_key in favorites or ip_key not in favorites else ip_key
            )
            device["favorite"] = device["favoriteKey"] in favorites
            device["archived"] = favorite_key in archived or ip_key in archived
        return devices

    def add_device(self, device: dict) -> dict:
        self = cast("Monitor", self)
        ip = validate_device_ip(device.get("ip"))
        name = str(device.get("name", "")).strip()
        if not name:
            raise ValueError("Device name is required")
        port = self._validate_port(device.get("port", 80))
        raw_mac = self._normalize_mac(device.get("mac")) if device.get("mac") else ""
        if not raw_mac:
            with self._connect() as db:
                row = db.execute(
                    "SELECT mac FROM discovered_devices WHERE ip=? ORDER BY last_seen DESC LIMIT 1",
                    (ip,),
                ).fetchone()
            if row and row["mac"]:
                raw_mac = str(row["mac"]).lower()
        new_device = {
            "id": str(device.get("id") or f"dev-custom-{uuid.uuid4().hex[:10]}"),
            "name": name[:120],
            "ip": ip,
            "type": str(device.get("type") or "ap")[:24],
            "vendor": str(device.get("vendor") or "")[:80],
            "subnet": self._subnet_for_ip(ip) if hasattr(self, "_subnet_for_ip") else "",
            "checkMethod": "auto",
            "port": port,
            "location": str(device.get("location") or "Office")[:120],
            "critical": bool(device.get("critical", True)),
            "manual": bool(device.get("manual", True)),
            "mac": raw_mac,
        }
        with self.lock:
            if any(d["ip"] == ip for d in self.config["devices"]):
                raise ValueError("A monitored device already uses this IP address")
            self.config["devices"].append(new_device)
            self.save_config()
        if new_device["mac"]:
            self.authorize_device(new_device["mac"])
        self._record_event(
            "DEVICE_ADDED",
            "INFO",
            "Monitored Device Added",
            f"Added {new_device['name']} ({ip}:{port}) [{new_device['type']}] to active monitoring.",
            mac=new_device["mac"],
            ip=ip,
            device_name=new_device["name"],
            device_id=new_device["id"],
        )
        return new_device

    def update_device(self, device_id: str, updates: dict) -> dict | None:
        self = cast("Monitor", self)
        allowed = {"name", "ip", "type", "port", "location", "critical", "checkMethod", "mac"}
        updates = {key: value for key, value in updates.items() if key in allowed}
        if "ip" in updates:
            updates["ip"] = self._validate_ip(updates["ip"])
        if "port" in updates:
            updates["port"] = self._validate_port(updates["port"])
        if "name" in updates:
            updates["name"] = str(updates["name"]).strip()[:120]
            if not updates["name"]:
                raise ValueError("Device name is required")
        if "mac" in updates and updates["mac"]:
            updates["mac"] = self._normalize_mac(updates["mac"])
        with self.lock:
            for device in self.config["devices"]:
                if device["id"] == device_id:
                    old_ip = device["ip"]
                    if "ip" in updates and updates["ip"] != device["ip"]:
                        validate_device_ip(updates["ip"])
                        if any(item["ip"] == updates["ip"] for item in self.config["devices"]):
                            raise ValueError("A monitored device already uses this IP address")
                    device.update(updates)
                    self.save_config()
                    result = dict(device)
                    break
            else:
                return None
        if result.get("mac"):
            self.authorize_device(result["mac"])
        if old_ip != result["ip"]:
            self._record_event(
                "MONITORED_IP_CHANGED",
                "INFO",
                "Monitored address changed",
                f"Monitoring moved from {old_ip} to {result['ip']}.",
                ip=result["ip"],
                device_name=result["name"],
                device_id=device_id,
            )
        return result

    def set_device_upstream(self, device_id: str, upstream_id: str) -> None:
        self = cast("Monitor", self)
        with self.lock:
            devices = {device["id"]: device for device in self.get_devices()}
            device = devices.get(device_id)
            if device is None:
                raise LookupError("Monitored device not found")
            if upstream_id:
                upstream = devices.get(upstream_id)
                if not upstream or upstream["archived"] or upstream.get("type") not in UPSTREAM_DEVICE_TYPES:
                    raise ValueError("Select a monitored router, switch, access point, or firewall")
                seen = {device_id}
                next_id = upstream_id
                while next_id:
                    if next_id in seen:
                        raise ValueError("Upstream dependencies cannot form a loop")
                    seen.add(next_id)
                    next_id = devices.get(next_id, {}).get("upstreamDeviceId")
            record = next(item for item in self.config["devices"] if item["id"] == device_id)
            previous = record.pop("upstreamDeviceId", None)
            if upstream_id:
                record["upstreamDeviceId"] = upstream_id
            try:
                self.save_config()
            except Exception:
                record.pop("upstreamDeviceId", None)
                if previous is not None:
                    record["upstreamDeviceId"] = previous
                raise

    def delete_device(self, device_id: str) -> bool:
        self = cast("Monitor", self)
        removed_dev = None
        with self.lock:
            before = len(self.config["devices"])
            kept = []
            for d in self.config["devices"]:
                if d["id"] == device_id and removed_dev is None:
                    removed_dev = dict(d)
                else:
                    kept.append(d)
            self.config["devices"] = kept
            if len(self.config["devices"]) == before:
                return False
            self.save_config()
        if removed_dev:
            rem_ip = removed_dev.get("ip", "")
            if rem_ip:
                self._clear_ip_state_and_alerts(rem_ip)
                self._prune_orphaned_device_alerts(save=True)
            self._record_event(
                "DEVICE_REMOVED",
                "WARNING",
                "Monitored Device Removed",
                f"Removed {removed_dev.get('name', rem_ip)} ({rem_ip}) from active monitoring.",
                mac=removed_dev.get("mac", ""),
                ip=rem_ip,
                device_name=removed_dev.get("name", ""),
            )
        return True

    def sync_infrastructure_devices(self) -> dict:
        """Auto-enroll real discovered Routers, Access Points, Switches, and Gateways from LAN inventory."""
        self = cast("Monitor", self)
        self.deduplicate_inventory_ips()
        with self._connect() as db:
            rows = db.execute("SELECT * FROM discovered_devices ORDER BY ip ASC").fetchall()

        if not rows:
            return {"synced": 0, "added": 0, "updated": 0, "removedPlaceholders": 0}

        local_nets = self._known_local_networks()
        known_gateways = self._known_local_gateways()
        router_ip = self.config.get("router", {}).get("ip", "192.168.0.1")
        net_plus_one = {str(n.network_address + 1) for n in local_nets}
        cached_fps = self._get_cached_fingerprints() if hasattr(self, "_get_cached_fingerprints") else {}

        discovered_ips = {row["ip"] for row in rows}
        db_by_mac = {str(row["mac"] or "").lower(): row for row in rows}
        device_profiles = self.get_device_profiles()
        newest_by_ip: dict[str, sqlite3.Row] = {}
        for r_item in sorted(
            rows,
            key=lambda r: (int(r["is_online"] or 0), str(r["last_seen"] or "")),
            reverse=True,
        ):
            r_ip = str(r_item["ip"] or "")
            if r_ip and r_ip not in newest_by_ip:
                newest_by_ip[r_ip] = r_item
        infra_candidates: list[dict] = []
        gateway_mac = str((newest_by_ip.get(router_ip) or {"mac": ""})["mac"] or "").lower()

        for row in rows:
            mac = str(row["mac"] or "").lower()
            ip = str(row["ip"] or "")
            # The main router's other ports (its WAN side, for example 192.168.10.201 facing the ISP
            # modem) carry MACs one or two above its LAN MAC. They are the same router, not another one,
            # and they never open an admin page, so they are not enrolled as separate infrastructure.
            if ip != router_ip and _is_sibling_mac(mac, gateway_mac):
                continue
            # Skip unplugged/offline devices whose DHCP IP has already been reassigned to another MAC
            newest_for_ip = newest_by_ip.get(ip)
            if (
                not row["is_online"]
                and newest_for_ip is not None
                and str(newest_for_ip["mac"] or "").lower() != mac
            ):
                continue
            vendor = str(row["vendor"] or "")
            suggested = str(row["suggested_name"] or "")
            oui = mac.replace(":", "")[:6]
            oui_vendor, oui_type = KNOWN_OUI_VENDORS.get(oui, (vendor, "device"))
            fp = cached_fps.get(ip, {})
            fp_role = str(fp.get("role") or "").lower()
            fp_vendor = str(fp.get("vendor") or "")
            fp_model = str(fp.get("model") or "")
            preferred_port = int(fp.get("preferredPort") or 80)

            # Live server/IoT/client fingerprints explicitly override false infrastructure guesses
            fp_mac = str(fp.get("mac") or "").lower()
            if fp_mac and mac and fp_mac != mac:
                fp = {}
                fp_role = fp_vendor = fp_model = ""
            if fp_role in {"server", "client", "iot"}:
                continue
            prof_role = str((device_profiles.get(mac) or {}).get("role") or "").lower()
            if prof_role in self._NON_INFRA_PROFILE_ROLES:
                continue

            octets = ip.split(".")
            last_octet = int(octets[3]) if len(octets) == 4 and octets[3].isdigit() else 0
            subnet_cidr = self._subnet_for_ip(ip, local_nets)
            subnet_zone = octets[2] if len(octets) == 4 else "0"

            vendor_lower = (fp_vendor or oui_vendor or vendor).lower()
            is_switch = (
                fp_role == "switch"
                or oui_type == "switch"
                or ("cisco" in vendor_lower and fp_role not in {"ap", "router"})
                or ("switch" in suggested.lower() and fp_role not in {"ap", "router"})
            )
            if local_nets:
                is_gateway = ip == router_ip or ip in known_gateways or ip in net_plus_one
            else:
                has_router_vendor = vendor_lower not in {"", "unknown vendor"} or oui_type in {
                    "ap",
                    "switch",
                    "gateway",
                    "router",
                }
                is_gateway = (
                    ip == router_ip
                    or ip in known_gateways
                    or "gateway" in suggested.lower()
                    or (last_octet == 1 and has_router_vendor)
                )
            is_router = (
                not is_gateway
                and not is_switch
                and (fp_role == "router" or (oui_type == "router" and fp_role != "ap"))
            )
            is_ap = (
                not is_gateway
                and not is_switch
                and not is_router
                and "client nic" not in vendor_lower
                and (
                    fp_role == "ap"
                    or oui_type == "ap"
                    or any(
                        token in vendor_lower
                        for token in (
                            "tp-link",
                            "ubiquiti",
                            "mikrotik",
                            "aruba",
                            "ruijie",
                            "omada",
                            "meraki",
                            "netgear",
                        )
                    )
                )
            )

            if not (is_gateway or is_switch or is_router or is_ap):
                continue

            clean_vendor = (
                fp_vendor
                if fp_vendor
                else (
                    oui_vendor
                    if oui_vendor and oui_vendor != "Unknown vendor"
                    else ("TP-Link" if ip == router_ip else "Office")
                )
            )
            short_model = (
                fp_model.split("Dual-Band")[0].split("4-Stream")[0].split("Mesh System")[0].strip()
                if fp_model
                else ""
            )
            if "deco" in fp_model.lower():
                clean_vendor = "TP-Link"
                short_model = "Deco Mesh"
            elif "omada eap" in fp_model.lower():
                clean_vendor = "TP-Link"
                short_model = "Omada EAP"
            prefixed_model = (
                short_model
                if short_model and short_model.lower().startswith(clean_vendor.lower())
                else f"{clean_vendor} {short_model}".strip()
            )

            if is_gateway:
                dev_type = "gateway"
                model_tag = prefixed_model if short_model else clean_vendor
                dev_name = (
                    f"Main Gateway Router ({model_tag} · {ip})"
                    if ip == router_ip
                    else f"Subnet Gateway Router ({model_tag} · {ip})"
                )
                location = f"Main Gateway · {subnet_cidr}"
            elif is_router:
                dev_type = "router"
                if "deco mesh" in fp_model.lower() or "deco" in prefixed_model.lower():
                    model_tag = "TP-Link Deco Mesh"
                    location = f"Deco Mesh Zone {subnet_zone} · {subnet_cidr}"
                else:
                    model_tag = prefixed_model if short_model else f"{clean_vendor} Router"
                    if "router" not in model_tag.lower():
                        model_tag = f"{model_tag} Router"
                    location = f"Router Zone {subnet_zone} · {subnet_cidr}"
                dev_name = f"{model_tag} · .{subnet_zone}.{last_octet}"
            elif is_switch:
                dev_type = "switch"
                dev_name = f"{short_model or 'Network Switch'} ({ip})"
                location = f"Network Switch · {subnet_cidr}"
            else:
                dev_type = "ap"
                model_tag = prefixed_model if short_model else f"{clean_vendor} Access Point"
                dev_name = f"{model_tag} · .{subnet_zone}.{last_octet}"
                location = f"Wi-Fi Zone {subnet_zone} · {subnet_cidr}"

            infra_candidates.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "vendor": clean_vendor,
                    "type": dev_type,
                    "name": dev_name,
                    "location": location,
                    "subnet": subnet_cidr,
                    "hardwareModel": fp_model,
                    "critical": True,
                    "port": preferred_port,
                }
            )

        cand_by_mac = {c["mac"]: c for c in infra_candidates if c.get("mac")}
        cand_by_ip = {c["ip"]: c for c in infra_candidates if c.get("ip")}

        added_count = 0
        updated_count = 0
        removed_placeholders = 0
        authorized_macs: list[str] = []
        ip_migrations: list[tuple[str, str, str]] = []

        def _is_auto_name(name_val: str) -> bool:
            return any(
                name_val.startswith(prefix)
                for prefix in (
                    "Cisco Managed Switch (",
                    "Network Switch (",
                    "TP-Link ",
                    "Main Gateway Router (",
                    "Subnet Gateway Router (",
                )
            )

        with self.lock:
            kept_devices: list[dict] = []
            removed_ips: set[str] = set()
            for dev in self.config.get("devices", []):
                dev_id = str(dev.get("id") or "")
                dev_ip = dev.get("ip", "")
                dev_mac = str(dev.get("mac") or "").lower()
                if dev_ip not in discovered_ips and dev in LEGACY_SAMPLE_DEVICES:
                    removed_placeholders += 1
                    removed_ips.add(dev_ip)
                    continue
                # Prune previously auto-enrolled entries whose MAC/IP is no longer verified infrastructure
                is_auto_enrolled = dev_id.startswith(
                    ("dev-gateway-", "dev-router-", "dev-ap-", "dev-switch-")
                ) and not dev.get("manual")
                if is_auto_enrolled and dev_ip != router_ip:
                    is_valid_cand = dev_mac in cand_by_mac or dev_ip in cand_by_ip
                    db_row = db_by_mac.get(dev_mac)
                    if not is_valid_cand and (db_row is not None or dev_mac):
                        removed_placeholders += 1
                        removed_ips.add(dev_ip)
                        continue
                # If a MAC-tracked device moved to a new DHCP IP in discovered_devices, follow its MAC
                if dev_mac and dev_mac in db_by_mac:
                    live_row = db_by_mac[dev_mac]
                    live_ip = str(live_row["ip"] or "").strip()
                    if (
                        live_ip
                        and live_ip != dev_ip
                        and bool(live_row["is_online"])
                        and not any(
                            d.get("ip") == live_ip for d in self.config.get("devices", []) if d is not dev
                        )
                    ):
                        removed_ips.add(dev_ip)
                        if dev_ip and dev_ip in str(dev.get("name") or ""):
                            dev["name"] = str(dev["name"]).replace(dev_ip, live_ip)
                        ip_migrations.append((dev_id, dev_ip, live_ip))
                        dev["ip"] = live_ip
                        updated_count += 1
                kept_devices.append(dev)

            for rem_ip in removed_ips:
                self._clear_ip_state_and_alerts(rem_ip)

            by_mac = {str(d.get("mac") or "").lower(): d for d in kept_devices if d.get("mac")}
            by_ip = {d.get("ip"): d for d in kept_devices if d.get("ip")}

            for cand in infra_candidates:
                existing = by_mac.get(cand["mac"]) or by_ip.get(cand["ip"])
                if existing is not None:
                    if existing.get("manual") or str(existing.get("id") or "").startswith("dev-custom-"):
                        if not existing.get("mac") and cand["mac"]:
                            existing["mac"] = cand["mac"]
                            updated_count += 1
                        continue
                    changed = False
                    if existing.get("ip") != cand["ip"]:
                        old_ip = existing.get("ip")
                        existing["ip"] = cand["ip"]
                        if old_ip:
                            ip_migrations.append((str(existing.get("id") or ""), str(old_ip), cand["ip"]))
                            self._clear_ip_state_and_alerts(old_ip)
                        if _is_auto_name(str(existing.get("name") or "")):
                            existing["name"] = cand["name"]
                            existing["location"] = cand["location"]
                        changed = True
                    elif _is_auto_name(str(existing.get("name") or "")) and (
                        existing.get("name") != cand["name"]
                        or existing.get("location") != cand["location"]
                        or existing.get("type") != cand["type"]
                        or existing.get("hardwareModel") != cand.get("hardwareModel", "")
                    ):
                        existing["name"] = cand["name"]
                        existing["location"] = cand["location"]
                        changed = True
                    if not existing.get("mac") and cand["mac"]:
                        existing["mac"] = cand["mac"]
                        changed = True
                    if existing.get("vendor") != cand["vendor"]:
                        existing["vendor"] = cand["vendor"]
                        changed = True
                    if existing.get("subnet") != cand["subnet"]:
                        existing["subnet"] = cand["subnet"]
                        changed = True
                    if existing.get("type") != cand["type"]:
                        existing["type"] = cand["type"]
                        changed = True
                    if cand.get("hardwareModel") and existing.get("hardwareModel") != cand["hardwareModel"]:
                        existing["hardwareModel"] = cand["hardwareModel"]
                        changed = True
                    if (
                        cand.get("port")
                        and existing.get("port") != cand["port"]
                        and str(existing.get("id") or "").startswith("dev-")
                    ):
                        existing["port"] = cand["port"]
                        changed = True
                    if changed:
                        updated_count += 1
                else:
                    mac_slug = cand["mac"].replace(":", "")[-6:]
                    new_dev = {
                        "id": f"dev-{cand['type']}-{mac_slug}",
                        "name": cand["name"],
                        "ip": cand["ip"],
                        "type": cand["type"],
                        "vendor": cand["vendor"],
                        "subnet": cand["subnet"],
                        "hardwareModel": cand.get("hardwareModel", ""),
                        "checkMethod": "auto",
                        "port": cand.get("port", 80),
                        "location": cand["location"],
                        "critical": True,
                        "mac": cand["mac"],
                    }
                    kept_devices.append(new_dev)
                    by_mac[cand["mac"]] = new_dev
                    by_ip[cand["ip"]] = new_dev
                    added_count += 1
                if cand["mac"]:
                    authorized_macs.append(cand["mac"])

            # Sort devices logically: gateways first, then secondary routers, switches, APs, then by IP
            type_rank = {"gateway": 0, "router": 1, "switch": 2, "ap": 3, "server": 4}
            kept_devices.sort(
                key=lambda d: (
                    type_rank.get(str(d.get("type", "")).lower(), 5),
                    [int(x) if x.isdigit() else 0 for x in str(d.get("ip", "0.0.0.0")).split(".")],
                )
            )
            self.config["devices"] = kept_devices
            self._prune_orphaned_device_alerts(save=False)
            if added_count or updated_count or removed_placeholders:
                self.save_config()

        with self._connect() as db:
            if authorized_macs:
                db.executemany(
                    "UPDATE discovered_devices SET authorized=1 WHERE mac=?",
                    [(m,) for m in authorized_macs],
                )
            # Keep topology_nodes IPs synchronized with MAC-tracked dynamic DHCP changes
            for d in kept_devices:
                did = str(d.get("id") or "")
                dip = str(d.get("ip") or "")
                if did and dip:
                    db.execute(
                        "UPDATE topology_nodes SET ip=? WHERE device_id=? AND ip!=?",
                        (dip, did, dip),
                    )
            for _did, old_ip, new_ip in ip_migrations:
                if old_ip and new_ip and old_ip != new_ip:
                    db.execute(
                        "UPDATE topology_nodes SET ip=? WHERE (device_id IS NULL OR device_id='') AND ip=?",
                        (new_ip, old_ip),
                    )

        return {
            "synced": len(infra_candidates),
            "added": added_count,
            "updated": updated_count,
            "migratedIps": len(ip_migrations),
            "removedPlaceholders": removed_placeholders,
        }

    def _clear_ip_state_and_alerts(self, ip: str) -> None:
        self = cast("Monitor", self)
        if not ip:
            return
        with self.lock:
            self.active_alerts.pop(f"dev-{ip}", None)
            self.active_alerts.pop(f"perf-{ip}", None)
            self.latest_devices.pop(ip, None)
            self.device_status.pop(ip, None)
            self.history.pop(ip, None)
            self.config["alerts"] = [a for a in self.config.get("alerts", []) if a.get("ip") != ip]

    def _prune_orphaned_device_alerts(self, save: bool = True) -> int:
        self = cast("Monitor", self)
        with self.lock:
            devices_by_ip = {d["ip"]: d for d in self.config.get("devices", []) if d.get("ip")}
            active_ips = set(devices_by_ip.keys())
            removed = 0
            updated = False
            for key in list(self.active_alerts.keys()):
                if key.startswith("dev-") or key.startswith("perf-"):
                    alert = self.active_alerts[key]
                    if alert.get("isDrill"):
                        continue
                    ip = alert.get("ip")
                    if ip not in active_ips:
                        self.active_alerts.pop(key, None)
                        alert["status"] = "RESOLVED"
                        alert["severity"] = "RESOLVED"
                        alert["resolvedAt"] = utc_now()
                        removed += 1
                    else:
                        dev = devices_by_ip[ip]
                        dev_name = dev.get("name") or ip
                        if alert.get("deviceName") != dev_name:
                            alert["deviceName"] = dev_name
                            alert["title"] = (
                                f"{dev_name} ({ip}) is DOWN / Unreachable"
                                if key.startswith("dev-")
                                else f"Latency / packet loss on {dev_name}"
                            )
                            updated = True
            before = len(self.config.get("alerts", []))
            self.config["alerts"] = [
                a
                for a in self.config.get("alerts", [])
                if not (
                    a.get("status") in {"ACTIVE", "ACKNOWLEDGED", "INVESTIGATING"}
                    and not a.get("isDrill")
                    and (
                        str(a.get("key") or "").startswith("dev-")
                        or str(a.get("key") or "").startswith("perf-")
                    )
                    and a.get("ip") not in active_ips
                )
            ]
            if save and (removed or updated or len(self.config["alerts"]) != before):
                self.save_config()
            return removed

    def _record_ping_sample(
        self,
        target_id: str,
        alive: bool,
        latency_ms: float | None,
        *,
        timestamp: float | None = None,
    ) -> None:
        now_ts = datetime.now().timestamp() if timestamp is None else timestamp
        last_prune = getattr(self, "_last_ping_prune", None)
        prune = last_prune is None or now_ts - last_prune >= 3600
        with self._connect() as db:
            db.execute(
                "INSERT INTO ping_samples (target_id, ts_epoch, alive, latency_ms) VALUES (?, ?, ?, ?)",
                (target_id, now_ts, 1 if alive else 0, latency_ms),
            )
            if prune:
                cutoff_30d = now_ts - (30 * 86400)
                db.execute("DELETE FROM ping_samples WHERE ts_epoch < ?", (cutoff_30d,))
        if prune:
            self._last_ping_prune = now_ts

    def _get_ping_uptime_stats(self, target_id: str) -> dict:
        now_ts = datetime.now().timestamp()
        cutoff_24h = now_ts - 86400
        cutoff_30d = now_ts - (30 * 86400)
        with self._connect() as db:
            row = db.execute(
                """SELECT COUNT(*) AS n30, COALESCE(SUM(alive), 0) AS ok30,
                          COUNT(CASE WHEN ts_epoch >= :cutoff24 THEN 1 END) AS n24,
                          COALESCE(SUM(CASE WHEN ts_epoch >= :cutoff24 THEN alive END), 0) AS ok24
                   FROM ping_samples WHERE target_id = :target AND ts_epoch >= :cutoff30""",
                {"target": target_id, "cutoff24": cutoff_24h, "cutoff30": cutoff_30d},
            ).fetchone()
        n24, ok24 = row["n24"], row["ok24"]
        n30, ok30 = row["n30"], row["ok30"]
        return {
            "uptime24hPct": round((ok24 / n24) * 100, 2) if n24 else None,
            "uptime30dPct": round((ok30 / n30) * 100, 2) if n30 else None,
            "samples24h": int(n24 or 0),
            "samples30d": int(n30 or 0),
        }

    def _load_recent_ping_samples(self, target_id: str, limit: int = 60) -> list[dict]:
        with self._connect() as db:
            rows = db.execute(
                """SELECT ts_epoch, alive, latency_ms FROM ping_samples
                   WHERE target_id=? ORDER BY ts_epoch DESC, id DESC LIMIT ?""",
                (target_id, limit),
            ).fetchall()
        out = []
        for r in reversed(rows):
            dt = datetime.fromtimestamp(float(r["ts_epoch"])).astimezone()
            alive = bool(r["alive"])
            out.append(
                {
                    "time": dt.strftime("%H:%M:%S"),
                    "dateTime": dt.strftime("%Y-%m-%d %H:%M:%S"),
                    "sampleEpoch": r["ts_epoch"],
                    "ms": r["latency_ms"],
                    "status": "online" if alive else "offline",
                    "message": (
                        f"200 - OK • Response in {r['latency_ms']} ms"
                        if alive
                        else "Connection LOST • Timeout"
                    ),
                }
            )
        return out

    @staticmethod
    def _validate_ip(value: object) -> str:
        return validate_ip(value)

    @staticmethod
    def _validate_port(value: object) -> int:
        return validate_port(value)

    @staticmethod
    def _normalize_mac(value: object) -> str:
        return normalize_mac(value)

    def _record_event(
        self,
        event_type: str,
        severity: str,
        title: str,
        message: str,
        mac: str = "",
        ip: str = "",
        device_name: str = "",
        device_id: str = "",
    ) -> dict:
        self = cast("Monitor", self)
        timestamp = utc_now()
        with self._connect() as db:
            cursor = db.execute(
                """INSERT INTO network_events
                   (timestamp, event_type, severity, title, message, mac, ip, device_name, device_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    timestamp,
                    event_type,
                    severity,
                    title,
                    message,
                    (mac or "").lower(),
                    ip,
                    device_name,
                    device_id or None,
                ),
            )
            event_id = cursor.lastrowid
        event = {
            "id": event_id,
            "timestamp": timestamp,
            "eventType": event_type,
            "severity": severity,
            "title": title,
            "message": message,
            "mac": mac,
            "ip": ip,
            "deviceName": device_name,
        }
        self.broadcast("network_event", event)
        return event

    def get_events(self, limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), 200))
        with self._connect() as db:
            rows = db.execute("SELECT * FROM network_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return self._serialize_network_events(rows)

    @staticmethod
    def _serialize_network_events(rows: list[sqlite3.Row]) -> list[dict]:
        return [
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "eventType": row["event_type"],
                "severity": row["severity"],
                "title": row["title"],
                "message": row["message"],
                "mac": row["mac"],
                "ip": row["ip"],
                "deviceName": row["device_name"],
            }
            for row in rows
        ]

    def clear_events(self) -> dict:
        self = cast("Monitor", self)
        with self._connect() as db:
            removed = int(db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] or 0)
            db.execute("DELETE FROM network_events")
        self.broadcast("events_cleared", {"removed": removed})
        return {"success": True, "removed": removed}

    def get_device_history(self, device_id: str, mac: str) -> dict:
        devices = self.get_devices() if device_id else []
        device = next((item for item in devices if item["id"] == device_id), None)
        if device_id and device is None:
            raise LookupError("Monitored device not found")
        mac = str(device.get("mac") or "") if device else self._normalize_mac(mac)
        with self._connect() as db:
            inventory = (
                db.execute("SELECT * FROM discovered_devices WHERE mac=?", (mac.lower(),)).fetchone()
                if mac
                else None
            )
            if device is not None:
                ip, name = device["ip"], device["name"]
            elif inventory is not None:
                ip, name = inventory["ip"], inventory["suggested_name"]
            else:
                raise LookupError("Discovered device not found")
            rows = db.execute(
                """SELECT * FROM network_events
                   WHERE (? <> '' AND device_id=?) OR (? <> '' AND mac=? COLLATE NOCASE)
                   ORDER BY id DESC LIMIT 100""",
                (device_id, device_id, mac, mac),
            ).fetchall()
        return {
            "deviceId": device_id or None,
            "deviceType": device.get("type") if device else None,
            "name": name,
            "ip": ip,
            "observedMac": observed_inventory_mac(mac, ip)
            if inventory and inventory["arp_type"] != "icmp" and inventory["ip"] == ip
            else "",
            "firstSeen": inventory["first_seen"] if inventory else None,
            "lastSeen": inventory["last_seen"] if inventory else None,
            "observationSource": inventory["arp_type"] if inventory else None,
            "observed": bool(inventory["is_online"]) if inventory else None,
            "upstreamDeviceId": device.get("upstreamDeviceId") if device else None,
            "upstreamChoices": [
                {"id": item["id"], "name": item["name"], "ip": item["ip"]}
                for item in devices
                if item["id"] != device_id
                and not item["archived"]
                and item.get("type") in UPSTREAM_DEVICE_TYPES
            ],
            "events": self._serialize_network_events(rows),
        }

    def get_inventory(self) -> list[dict]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM discovered_devices ORDER BY last_seen DESC").fetchall()
        known_macs = {d.get("mac", "").lower() for d in self.get_devices() if d.get("mac")}
        favorites = self._favorite_keys()
        archived = self._archived_keys()
        profiles = self.get_device_profiles()
        ap_assoc = self.get_ap_client_associations()
        dt_cls = runtime_attr("datetime", datetime)
        today = dt_cls.now().astimezone().date().isoformat()
        out = []
        for row in rows:
            mac_l = str(row["mac"] or "").lower()
            prof = profiles.get(mac_l) or {}
            assoc = ap_assoc.get(mac_l) or None
            display_name = prof.get("customName") or row["suggested_name"]
            out.append(
                {
                    "mac": row["mac"],
                    "observedMac": observed_inventory_mac(row["mac"], row["ip"])
                    if row["arp_type"] != "icmp"
                    else "",
                    "ip": row["ip"],
                    "vendor": row["vendor"],
                    "name": display_name,
                    "suggestedName": row["suggested_name"],
                    "customName": prof.get("customName", ""),
                    "role": prof.get("role", ""),
                    "notes": prof.get("notes", ""),
                    "apAssociation": assoc,
                    "arpType": row["arp_type"],
                    "firstSeen": row["first_seen"],
                    "lastSeen": row["last_seen"],
                    "authorized": bool(row["authorized"]) or row["mac"] in known_macs,
                    "reviewIgnored": bool(row["review_ignored"]),
                    "observed": bool(row["is_online"]),
                    "isOnline": bool(row["is_online"]),
                    "favorite": (f"mac:{row['mac']}" in favorites or f"ip:{row['ip']}" in favorites),
                    "favoriteKey": (
                        f"ip:{row['ip']}"
                        if f"ip:{row['ip']}" in favorites and f"mac:{row['mac']}" not in favorites
                        else f"mac:{row['mac']}"
                    ),
                    "archived": (f"mac:{row['mac']}" in archived or f"ip:{row['ip']}" in archived),
                    "isNew": row["first_seen"][:10] == today,
                }
            )
        return out

    _ALLOWED_PROFILE_ROLES = frozenset(
        {
            "",
            "infrastructure",
            "router",
            "ap",
            "switch",
            "server",
            "staff_pc",
            "mobile",
            "iot",
            "guest",
            "printer",
            "gateway",
            "vip",
        }
    )
    _NON_INFRA_PROFILE_ROLES = frozenset({"staff_pc", "mobile", "iot", "guest", "printer", "vip"})

    def get_device_profiles(self) -> dict[str, dict]:
        try:
            with self._connect() as db:
                rows = db.execute("SELECT * FROM device_profiles").fetchall()
            return {
                str(r["mac"]).lower(): {
                    "mac": str(r["mac"]).lower(),
                    "customName": str(r["custom_name"] or ""),
                    "role": str(r["role"] or ""),
                    "notes": str(r["notes"] or ""),
                    "updatedAt": str(r["updated_at"] or ""),
                }
                for r in rows
            }
        except Exception:
            return {}

    def set_device_profile(self, mac: str, payload: dict) -> dict:
        clean_mac = self._normalize_mac(mac)
        if not isinstance(payload, dict):
            raise ValueError("Invalid device profile payload")
        role = str(payload.get("role") or "").strip().lower()
        if role not in self._ALLOWED_PROFILE_ROLES:
            raise ValueError(f"Unsupported device role: {role}")
        custom_name = str(payload.get("customName") or "").strip()[:120]
        notes = str(payload.get("notes") or "").strip()[:240]
        now = utc_now()
        with self._connect() as db:
            if not role and not custom_name and not notes:
                db.execute("DELETE FROM device_profiles WHERE mac=?", (clean_mac,))
            else:
                db.execute(
                    """INSERT OR REPLACE INTO device_profiles (mac, custom_name, role, notes, updated_at)
                       VALUES (?, ?, ?, ?, ?)""",
                    (clean_mac, custom_name, role, notes, now),
                )
        return {
            "success": True,
            "profile": {
                "mac": clean_mac,
                "customName": custom_name,
                "role": role,
                "notes": notes,
                "updatedAt": now,
            },
        }

    def get_ap_client_associations(self) -> dict[str, dict]:
        try:
            with self._connect() as db:
                row = db.execute("SELECT value FROM monitor_metadata WHERE key='ap_client_map'").fetchone()
            if row and row["value"]:
                parsed = json.loads(row["value"])
                return parsed if isinstance(parsed, dict) else {}
        except Exception:
            pass
        return {}

    def save_ap_client_associations(self, updates: dict[str, dict]) -> None:
        if not updates:
            return
        try:
            current = self.get_ap_client_associations()
            for mac_k, info in updates.items():
                if mac_k and isinstance(info, dict):
                    current[str(mac_k).lower()] = info
            if len(current) > 1024:
                items = sorted(
                    current.items(), key=lambda kv: str(kv[1].get("updatedAt") or ""), reverse=True
                )[:1024]
                current = dict(items)
            with self._connect() as db:
                db.execute(
                    "INSERT OR REPLACE INTO monitor_metadata (key, value) VALUES ('ap_client_map', ?)",
                    (json.dumps(current),),
                )
        except Exception:
            pass

    def deduplicate_inventory_ips(self) -> dict:
        """Clean up duplicate online IPs and remove stale 02:00: inferred MAC rows superseded by real MACs."""
        removed_inferred = 0
        demoted_stale = 0
        with self._connect() as db:
            rows = db.execute(
                "SELECT mac, ip, is_online, last_seen, first_seen, authorized FROM discovered_devices ORDER BY last_seen DESC"
            ).fetchall()
            by_ip: dict[str, list] = {}
            for r in rows:
                by_ip.setdefault(str(r["ip"]), []).append(r)
            for ip_s, group in by_ip.items():
                try:
                    inferred_key = inferred_inventory_mac(ip_s)
                except ValueError:
                    inferred_key = ""
                real_rows = [r for r in group if str(r["mac"]).lower() != inferred_key]
                inferred_rows = [r for r in group if str(r["mac"]).lower() == inferred_key]
                if real_rows and inferred_rows:
                    keeper_mac = str(real_rows[0]["mac"]).lower()
                    for inf in inferred_rows:
                        inf_mac = str(inf["mac"]).lower()
                        db.execute(
                            "UPDATE OR IGNORE device_favorites SET asset_key=? WHERE asset_key=?",
                            (f"mac:{keeper_mac}", f"mac:{inf_mac}"),
                        )
                        db.execute("DELETE FROM device_favorites WHERE asset_key=?", (f"mac:{inf_mac}",))
                        db.execute("DELETE FROM discovered_devices WHERE mac=?", (inf["mac"],))
                        removed_inferred += 1
                online_rows = [r for r in real_rows if r["is_online"]]
                if len(online_rows) > 1:
                    for stale in online_rows[1:]:
                        db.execute(
                            "UPDATE discovered_devices SET is_online=0 WHERE mac=?",
                            (stale["mac"],),
                        )
                        demoted_stale += 1
        return {"removedInferred": removed_inferred, "demotedStale": demoted_stale}

    @staticmethod
    def _classify_history_category(event_type: str, source: str = "event") -> str:
        if source in {"alert", "notification"}:
            return "alerts"
        t = str(event_type or "").upper()
        if t.startswith("GAME_") or "GAMING" in t:
            return "gaming"
        if any(
            tok in t
            for tok in (
                "OFFLINE",
                "DOWN",
                "OUTAGE",
                "ALERT",
                "DUPLEX",
                "LOSS",
                "LATENCY",
                "DEGRADED",
                "ONLINE",
                "RECOVER",
            )
        ):
            return "alerts"
        if any(
            tok in t
            for tok in ("DEVICE_", "NEW_DEVICE", "IP_CHANGED", "ROUTER_", "PORT_SCAN", "AP_", "PROFILE")
        ):
            return "devices"
        return "system"

    def get_history_logs(
        self,
        *,
        category: str = "all",
        severity: str = "all",
        days: int = 0,
        search: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        """Query unified persistent history logs across network_events, alerts, and incident notifications."""
        cat_filter = str(category or "all").strip().lower()
        sev_filter = str(severity or "all").strip().upper()
        q = str(search or "").strip().lower()
        limit = max(1, min(int(limit or 50), 500))
        offset = max(0, int(offset or 0))
        cutoff_iso = ""
        try:
            days_i = int(days or 0)
            if days_i > 0:
                cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=days_i)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
        except (TypeError, ValueError):
            cutoff_iso = ""

        entries: list[dict] = []
        with self._connect() as db:
            ev_rows = db.execute(
                "SELECT id, timestamp, event_type, severity, title, message, mac, ip, device_name FROM network_events ORDER BY timestamp DESC, id DESC LIMIT 1500"
            ).fetchall()
            for r in ev_rows:
                ts = str(r["timestamp"] or "")
                if cutoff_iso and ts < cutoff_iso:
                    continue
                ev_type = str(r["event_type"] or "EVENT")
                sev = str(r["severity"] or "INFO").upper()
                entries.append(
                    {
                        "id": f"ev-{r['id']}",
                        "timestamp": ts,
                        "source": "event",
                        "category": self._classify_history_category(ev_type, "event"),
                        "eventType": ev_type,
                        "severity": sev,
                        "title": str(r["title"] or ""),
                        "message": str(r["message"] or ""),
                        "ip": str(r["ip"] or ""),
                        "mac": str(r["mac"] or ""),
                        "deviceName": str(r["device_name"] or ""),
                    }
                )
            try:
                al_rows = db.execute(
                    "SELECT id, alert_key, type, severity, status, title, message, ip, device_name, first_seen, resolved_at, last_seen FROM alerts ORDER BY last_seen DESC LIMIT 500"
                ).fetchall()
                for r in al_rows:
                    ts = str(r["resolved_at"] or r["first_seen"] or r["last_seen"] or "")
                    if cutoff_iso and ts < cutoff_iso:
                        continue
                    status_s = str(r["status"] or "ACTIVE").upper()
                    sev = "INFO" if status_s == "RESOLVED" else str(r["severity"] or "WARNING").upper()
                    entries.append(
                        {
                            "id": f"al-{r['id']}",
                            "timestamp": ts,
                            "source": "alert",
                            "category": "alerts",
                            "eventType": str(r["type"] or f"ALERT_{status_s}"),
                            "severity": sev,
                            "title": f"[{status_s}] {r['title'] or ''}".strip(),
                            "message": str(r["message"] or ""),
                            "ip": str(r["ip"] or ""),
                            "mac": "",
                            "deviceName": str(r["device_name"] or ""),
                        }
                    )
            except sqlite3.OperationalError:
                pass
            try:
                nt_rows = db.execute(
                    "SELECT id, created_at, kind, title, message, ip, delivery FROM incident_notifications ORDER BY created_at DESC LIMIT 300"
                ).fetchall()
                for r in nt_rows:
                    ts = str(r["created_at"] or "")
                    if cutoff_iso and ts < cutoff_iso:
                        continue
                    delivery = str(r["delivery"] or "in_app")
                    sev = "WARNING" if delivery == "failed" else "INFO"
                    entries.append(
                        {
                            "id": f"nt-{r['id']}",
                            "timestamp": ts,
                            "source": "notification",
                            "category": "alerts",
                            "eventType": f"NOTIFY_{str(r['kind'] or 'OUTAGE').upper()}",
                            "severity": sev,
                            "title": str(r["title"] or ""),
                            "message": f"{r['message'] or ''} (Delivery: {delivery})".strip(),
                            "ip": str(r["ip"] or ""),
                            "mac": "",
                            "deviceName": "",
                        }
                    )
            except sqlite3.OperationalError:
                pass

            # 4. Detailed detected game activity logs
            try:
                gm_rows = db.execute(
                    """SELECT id, timestamp, ip, player, mac, device_name, vendor, device_type,
                              game_id, game_name, game_category, game_icon, connected_to,
                              router_ip, zone_label, matched_indicator, detection_method,
                              is_active, is_dismissed, is_blocked
                       FROM game_activity_logs
                       ORDER BY timestamp DESC LIMIT 500"""
                ).fetchall()
                for r in gm_rows:
                    ts = str(r["timestamp"] or "")
                    if cutoff_iso and ts < cutoff_iso:
                        continue
                    is_blocked = bool(r["is_blocked"])
                    is_active = bool(r["is_active"])
                    is_dismissed = bool(r["is_dismissed"])
                    status_tag = (
                        "BLOCKED"
                        if is_blocked
                        else ("ACTIVE" if is_active else ("DISMISSED" if is_dismissed else "ENDED"))
                    )
                    sev = "CRITICAL" if is_blocked else ("WARNING" if is_active else "INFO")
                    icon = str(r["game_icon"] or "🎮")
                    game_name = str(r["game_name"] or r["game_id"] or "Unknown Game")
                    game_cat = str(r["game_category"] or "").strip()
                    method = str(r["detection_method"] or "Live Detection").strip()
                    indicator = str(r["matched_indicator"] or "").strip()
                    player = str(r["player"] or "").strip()
                    vendor = str(r["vendor"] or "").strip()
                    dev_type = str(r["device_type"] or "").strip()
                    connected_to = str(r["connected_to"] or "").strip()
                    router_ip = str(r["router_ip"] or "").strip()
                    zone = str(r["zone_label"] or "").strip()

                    detail_parts: list[str] = [f"Method: {method}"]
                    if indicator:
                        detail_parts.append(f"Indicator: {indicator}")
                    if player:
                        detail_parts.append(f"Player: {player}")
                    if vendor or dev_type:
                        v_str = " / ".join(x for x in (vendor, dev_type) if x)
                        detail_parts.append(f"Hardware: {v_str}")
                    if connected_to or router_ip:
                        ap_str = connected_to or router_ip
                        if connected_to and router_ip and router_ip not in connected_to:
                            ap_str = f"{connected_to} ({router_ip})"
                        detail_parts.append(f"Connected via: {ap_str}")
                    if zone:
                        detail_parts.append(f"Zone: {zone}")

                    title_cat = f" ({game_cat})" if game_cat else ""
                    entries.append(
                        {
                            "id": f"gm-{r['id']}",
                            "timestamp": ts,
                            "source": "game",
                            "category": "gaming",
                            "eventType": "GAME_BLOCKED" if is_blocked else "GAME_DETECTED",
                            "severity": sev,
                            "title": f"{icon} {game_name}{title_cat} — [{status_tag}]",
                            "message": " · ".join(detail_parts),
                            "ip": str(r["ip"] or ""),
                            "mac": str(r["mac"] or ""),
                            "deviceName": str(r["device_name"] or ""),
                            "gameDetails": {
                                "gameId": str(r["game_id"] or ""),
                                "gameName": game_name,
                                "gameCategory": game_cat,
                                "gameIcon": icon,
                                "status": status_tag,
                                "detectionMethod": method,
                                "matchedIndicator": indicator,
                                "player": player,
                                "vendor": vendor,
                                "deviceType": dev_type,
                                "connectedTo": connected_to,
                                "routerIp": router_ip,
                                "zoneLabel": zone,
                            },
                        }
                    )
            except sqlite3.OperationalError:
                pass

            # 5. Game block / throttle enforcement rules
            try:
                gb_rows = db.execute(
                    """SELECT id, created_at, ip, mac, device_name, game_id, game_name,
                              scope, cut_wifi, active
                       FROM game_block_rules
                       ORDER BY created_at DESC LIMIT 200"""
                ).fetchall()
                for r in gb_rows:
                    ts = str(r["created_at"] or "")
                    if cutoff_iso and ts < cutoff_iso:
                        continue
                    active_s = "ACTIVE" if r["active"] else "LIFTED"
                    action_s = "Wi-Fi Cut / Blocked" if r["cut_wifi"] else "Bandwidth Throttled"
                    gname = str(r["game_name"] or r["game_id"] or "All Games")
                    scope_s = str(r["scope"] or "device_game")
                    entries.append(
                        {
                            "id": f"gb-{r['id']}",
                            "timestamp": ts,
                            "source": "game_rule",
                            "category": "gaming",
                            "eventType": "GAME_RULE",
                            "severity": "WARNING" if r["active"] else "INFO",
                            "title": f"🛡️ Game Restriction ({action_s}) — {gname} [{active_s}]",
                            "message": f"Scope: {scope_s} · Target: {r['device_name'] or r['ip'] or '*'}",
                            "ip": str(r["ip"] or ""),
                            "mac": str(r["mac"] or ""),
                            "deviceName": str(r["device_name"] or ""),
                        }
                    )
            except sqlite3.OperationalError:
                pass

        filtered: list[dict] = []
        for item in entries:
            if cat_filter and cat_filter != "all" and item["category"] != cat_filter:
                continue
            if sev_filter and sev_filter != "ALL":
                if sev_filter == "CRITICAL" and item["severity"] not in {"CRITICAL", "HIGH"}:
                    continue
                elif sev_filter != "CRITICAL" and item["severity"] != sev_filter:
                    continue
            if q:
                hay = f"{item['title']} {item['message']} {item['ip']} {item['mac']} {item['deviceName']} {item['eventType']}".lower()
                if q not in hay:
                    continue
            filtered.append(item)

        filtered.sort(key=lambda x: x["timestamp"], reverse=True)
        stats = {
            "total": len(filtered),
            "critical": sum(1 for x in filtered if x["severity"] in {"CRITICAL", "HIGH"}),
            "warning": sum(1 for x in filtered if x["severity"] == "WARNING"),
            "info": sum(1 for x in filtered if x["severity"] not in {"CRITICAL", "HIGH", "WARNING"}),
        }
        page = filtered[offset : offset + limit]
        return {
            "items": page,
            "total": len(filtered),
            "limit": limit,
            "offset": offset,
            "hasMore": (offset + len(page)) < len(filtered),
            "stats": stats,
        }

    def _favorite_keys(self) -> set[str]:
        with self._connect() as db:
            return {
                row["asset_key"] for row in db.execute("SELECT asset_key FROM device_favorites").fetchall()
            }

    def _archived_keys(self) -> set[str]:
        with self._connect() as db:
            return {
                row["asset_key"] for row in db.execute("SELECT asset_key FROM device_archives").fetchall()
            }

    def _normalize_asset_key(self, asset_key: str, error_label: str) -> str:
        if asset_key.startswith("mac:"):
            normalized = f"mac:{self._normalize_mac(asset_key[4:])}"
            exists = any(device.get("mac", "").lower() == normalized[4:] for device in self.get_devices())
            if not exists:
                with self._connect() as db:
                    exists = (
                        db.execute(
                            "SELECT 1 FROM discovered_devices WHERE mac=?",
                            (normalized[4:],),
                        ).fetchone()
                        is not None
                    )
        elif asset_key.startswith("ip:"):
            normalized = f"ip:{self._validate_ip(asset_key[3:])}"
            exists = any(device["ip"] == normalized[3:] for device in self.get_devices())
            if not exists:
                with self._connect() as db:
                    exists = (
                        db.execute(
                            "SELECT 1 FROM discovered_devices WHERE ip=?",
                            (normalized[3:],),
                        ).fetchone()
                        is not None
                    )
        else:
            raise ValueError(f"Invalid {error_label} device key")
        if not exists:
            raise ValueError("Device not found")
        return normalized

    def toggle_favorite(self, asset_key: str) -> bool:
        normalized = self._normalize_asset_key(asset_key, "favourite")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT 1 FROM device_favorites WHERE asset_key=?", (normalized,)).fetchone()
            if current:
                db.execute("DELETE FROM device_favorites WHERE asset_key=?", (normalized,))
                return False
            db.execute(
                "INSERT INTO device_favorites (asset_key, added_at) VALUES (?, ?)",
                (normalized, utc_now()),
            )
            return True

    def toggle_archive(self, asset_key: str) -> bool:
        normalized = self._normalize_asset_key(asset_key, "archive")
        with self._connect() as db:
            current = db.execute("SELECT 1 FROM device_archives WHERE asset_key=?", (normalized,)).fetchone()
            if current:
                db.execute("DELETE FROM device_archives WHERE asset_key=?", (normalized,))
                return False
            db.execute(
                "INSERT INTO device_archives (asset_key, archived_at) VALUES (?, ?)",
                (normalized, utc_now()),
            )
            return True

    def authorize_device(self, mac: str) -> bool:
        mac = self._normalize_mac(mac)
        with self._connect() as db:
            result = db.execute(
                "UPDATE discovered_devices SET authorized=1, review_ignored=0 WHERE mac=?", (mac,)
            )
            return result.rowcount > 0

    def set_device_review_ignored(self, mac: str, ignored: bool) -> bool:
        mac = self._normalize_mac(mac)
        with self._connect() as db:
            return (
                db.execute(
                    "UPDATE discovered_devices SET review_ignored=? WHERE mac=? AND authorized=0",
                    (int(ignored), mac),
                ).rowcount
                > 0
            )

    @staticmethod
    def _is_generic_device_name(name: str, ip: str = "") -> bool:
        low = str(name or "").strip().lower()
        if not low:
            return True
        generic_tokens = (
            "unknown",
            "wi-fi client",
            "private wi-fi",
            "lan host",
            "lan network device",
        )
        if any(tok in low for tok in generic_tokens):
            return True
        if ip and low.endswith(f"({ip.lower()})"):
            return True
        return bool(re.search(r"\(\d{1,3}(?:\.\d{1,3}){3}\)$", low))

    def refresh_inventory_identities(self, resolve_live: bool = False) -> int:
        """Backfill OUI vendors and resolved hostnames across discovered_devices without losing user authorizations."""
        self = cast("Monitor", self)
        with self._connect() as db:
            db.execute(
                "DELETE FROM discovered_devices WHERE lower(mac) IN ('ff:ff:ff:ff:ff:ff', '00:00:00:00:00:00')"
            )
            rows = db.execute("SELECT * FROM discovered_devices").fetchall()
        if not rows:
            return 0

        mac_by_ip = {r["ip"]: r["mac"] for r in rows if r["is_online"] and r["arp_type"] != "icmp"}
        if resolve_live and hasattr(self, "_resolve_hostnames_bulk"):
            online_ips = [str(r["ip"]) for r in rows if r["is_online"] and r["ip"]]
            if online_ips:
                self._resolve_hostnames_bulk(online_ips, mac_by_ip)

        hostnames = self._get_cached_hostnames(mac_by_ip) if hasattr(self, "_get_cached_hostnames") else {}
        fps = self._get_cached_fingerprints() if hasattr(self, "_get_cached_fingerprints") else {}
        known_gateways = self._known_local_gateways() if hasattr(self, "_known_local_gateways") else set()
        gw_plus_one = (
            {str(n.network_address + 1) for n in self._known_local_networks()}
            if hasattr(self, "_known_local_networks")
            else set()
        )

        updates: list[tuple[str, str, str]] = []
        for row in rows:
            mac = str(row["mac"] or "").lower()
            ip = str(row["ip"] or "")
            oui = mac.replace(":", "")[:6]
            oui_vendor, oui_type = (
                self._vendor_for_oui(oui)
                if hasattr(self, "_vendor_for_oui")
                else ("LAN Network Device", "device")
            )
            if ip in known_gateways or ip in gw_plus_one:
                oui_type = "gateway"
            if not row["is_online"]:
                continue
            hostname = str(hostnames.get(ip) or "").strip() if mac_by_ip.get(ip) == mac else ""
            fp = fps.get(ip)
            if fp and fp.get("mac") != mac:
                fp = None

            if hasattr(self, "_build_device_label"):
                resolved_vendor, label = self._build_device_label(
                    ip, mac, oui_vendor, oui_type, hostname=hostname, fp=fp
                )
            else:
                resolved_vendor = oui_vendor
                label = f"{hostname} ({resolved_vendor})" if hostname else f"{resolved_vendor} ({ip})"

            old_vendor = str(row["vendor"] or "")
            old_name = str(row["suggested_name"] or "")
            final_vendor = (
                resolved_vendor
                if not old_vendor or "unknown" in old_vendor.lower() or old_vendor != resolved_vendor
                else old_vendor
            )
            has_better_identity = bool(hostname or (isinstance(fp, dict) and fp.get("model")))
            final_name = (
                label if (self._is_generic_device_name(old_name, ip) or has_better_identity) else old_name
            )
            if final_vendor != old_vendor or final_name != old_name:
                updates.append((final_vendor, final_name, row["mac"]))

        if updates:
            with self._connect() as db:
                db.executemany(
                    "UPDATE discovered_devices SET vendor=?, suggested_name=? WHERE mac=?",
                    updates,
                )
        return len(updates)

    def _upsert_inventory(self, item: dict, scan_id: str = "") -> None:
        now = utc_now()
        event_args = None
        displaced = []
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if item["arpType"] != "icmp" and observed_inventory_mac(item["mac"], item["ip"]):
                try:
                    old_key = inferred_inventory_mac(item["ip"])
                except ValueError:
                    old_key = ""
                if old_key:
                    promoted = db.execute(
                        """UPDATE OR IGNORE discovered_devices
                           SET mac=?, authorized=0, review_ignored=0
                           WHERE mac=? AND arp_type='icmp'""",
                        (item["mac"], old_key),
                    ).rowcount
                    if promoted:
                        for table in ("device_favorites", "device_archives"):
                            db.execute(
                                f"UPDATE OR IGNORE {table} SET asset_key=? WHERE asset_key=?",
                                (f"mac:{item['mac']}", f"mac:{old_key}"),
                            )
                    displaced = db.execute(
                        "SELECT mac, suggested_name FROM discovered_devices WHERE ip=? AND mac<>? AND is_online=1",
                        (item["ip"], item["mac"]),
                    ).fetchall()
                    db.execute(
                        "UPDATE discovered_devices SET is_online=0 WHERE ip=? AND mac<>? AND is_online=1",
                        (item["ip"], item["mac"]),
                    )
            previous = db.execute("SELECT * FROM discovered_devices WHERE mac=?", (item["mac"],)).fetchone()
            if previous is None:
                known = any(d.get("mac", "").lower() == item["mac"] for d in self.get_devices())
                db.execute(
                    """INSERT INTO discovered_devices
                       (mac, ip, vendor, suggested_name, arp_type, first_seen, last_seen,
                        authorized, is_online, last_scan_id)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
                    (
                        item["mac"],
                        item["ip"],
                        item["vendor"],
                        item["suggestedName"],
                        item["arpType"],
                        now,
                        now,
                        int(known),
                        scan_id,
                    ),
                )
                event_args = (
                    "NEW_DEVICE",
                    "WARNING" if not known else "INFO",
                    "New network device detected" if not known else "Known device detected",
                    f"{item['suggestedName']} appeared at {item['ip']}."
                    + (" Review and authorize it if expected." if not known else ""),
                    item["mac"],
                    item["ip"],
                    item["suggestedName"],
                )
            else:
                new_name = str(item.get("suggestedName") or "").strip()
                old_name = str(previous["suggested_name"] or "").strip()
                should_rename = bool(
                    new_name
                    and (
                        self._is_generic_device_name(old_name, str(previous["ip"] or ""))
                        or item.get("hostname")
                    )
                )
                final_name = new_name if should_rename else (old_name or new_name)
                if previous["ip"] != item["ip"]:
                    event_args = (
                        "IP_CHANGED",
                        "INFO",
                        "Device IP address changed",
                        f"{item['mac']} moved from {previous['ip']} to {item['ip']}.",
                        item["mac"],
                        item["ip"],
                        final_name,
                    )
                elif not previous["is_online"]:
                    event_args = (
                        "DEVICE_REAPPEARED",
                        "INFO",
                        "Device reconnected",
                        f"{final_name} ({item['ip']}) was seen again.",
                        item["mac"],
                        item["ip"],
                        final_name,
                    )
                db.execute(
                    """UPDATE discovered_devices
                       SET ip=?, vendor=?, suggested_name=?, arp_type=?, last_seen=?, is_online=1,
                           last_scan_id=? WHERE mac=?""",
                    (
                        item["ip"],
                        item["vendor"],
                        final_name,
                        item["arpType"],
                        now,
                        scan_id,
                        item["mac"],
                    ),
                )
        for row in displaced:
            self._record_event(
                "ADDRESS_REASSIGNED",
                "INFO",
                "Address observed on a different device",
                f"Discovery saw a different MAC address at {item['ip']}.",
                row["mac"],
                item["ip"],
                row["suggested_name"],
            )
        if event_args:
            self._record_event(*event_args)
