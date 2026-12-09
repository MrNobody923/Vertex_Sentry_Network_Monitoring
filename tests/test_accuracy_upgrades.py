import socket
import struct
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from pulse_monitor.wireshark_capture import WiresharkCaptureEngine
from tests.support import MonitorTestCase


def _build_eth_ipv4_tcp_frame(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes = b""
) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\x01\xaa\xbb\xcc\xdd\xee\x02\x08\x00"
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        1,
        0,
        (5 << 4),
        0x02,
        65535,
        0,
        0,
    )
    total_len = 20 + len(tcp_header) + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_header + tcp_header + payload


class AccuracyUpgradesTests(MonitorTestCase):
    def test_notification_secrets_survive_partial_and_rejected_updates(self):
        url = "https://hooks.example.test/secret"
        self.monitor.save_notification_settings({"webhookUrl": url, "telegramChatId": "123"})
        settings = self.monitor.save_notification_settings({"offlineConfirmCount": 2})["notificationSettings"]
        self.assertTrue(settings["hasWebhookUrl"])
        self.assertNotIn(url, str(self.monitor.get_operations()))
        with self.assertRaises(ValueError):
            self.monitor.save_notification_settings({"webhookUrl": "", "offlineConfirmCount": "invalid"})
        self.assertEqual(self.monitor.config["notifications"]["webhookUrl"], url)
        self.assertEqual(self.monitor.config["notifications"]["telegramChatId"], "123")
        self.monitor.save_notification_settings({"webhookUrl": ""})
        self.assertEqual(self.monitor.config["notifications"]["webhookUrl"], "")

    def test_notification_retry_only_sends_to_outstanding_channels(self):
        with self.monitor._connect() as db:
            db.execute(
                "INSERT INTO incident_notices VALUES ('incident', 'outage', '', '', '', '', 'pending', 0)"
            )
        with (
            patch.object(self.monitor, "_alert_email_enabled", return_value=False),
            patch.object(self.monitor, "_alert_webhook_enabled", return_value=True),
            patch.object(self.monitor, "_alert_telegram_enabled", return_value=True),
            patch.object(self.monitor, "_send_incident_webhook") as webhook,
            patch.object(self.monitor, "_send_incident_telegram", side_effect=[OSError(), None]) as telegram,
        ):
            self.monitor._deliver_incident_notifications()
            self.monitor._deliver_incident_notifications()
        webhook.assert_called_once()
        self.assertEqual(telegram.call_count, 2)
        self.assertEqual(self.monitor.get_operations()["notifications"][0]["delivery"], "sent")

    def test_flapping_protection_debounces_single_offline_miss(self):
        self.monitor.config["thresholds"]["offlineConfirmCount"] = 2
        device = self.monitor.add_device(
            {
                "name": "Office AP 1",
                "ip": "192.168.10.50",
                "type": "ap",
                "location": "Floor 2",
                "critical": True,
            }
        )
        # First offline probe should be suppressed (debounced)
        self.monitor._evaluate_device({**device, "alive": False})
        self.assertEqual(self.monitor.get_active_alerts(), [])
        self.assertEqual(self.monitor._pending_offline_counts.get("192.168.10.50"), 1)

        # Second consecutive offline probe should trigger the alert
        self.monitor._evaluate_device({**device, "alive": False})
        active = self.monitor.get_active_alerts()
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["type"], "DEVICE_OFFLINE")

        # Recovery should clear alert and reset debounce counter
        self.monitor._evaluate_device({**device, "alive": True, "latencyMs": 3.0})
        self.assertEqual(self.monitor.get_active_alerts(), [])
        self.assertEqual(self.monitor._pending_offline_counts.get("192.168.10.50", 0), 0)

    def test_external_notification_settings_and_test_delivery(self):
        saved = self.monitor.save_notification_settings(
            {
                "enabled": True,
                "webhookUrl": "https://hooks.example.test/services/abc",
                "telegramBotToken": "123456:TESTTOKEN",
                "telegramChatId": "-100999888",
                "offlineConfirmCount": 3,
            }
        )
        self.assertTrue(saved["success"])
        ns = saved["notificationSettings"]
        self.assertTrue(ns["enabled"])
        self.assertEqual(ns["offlineConfirmCount"], 3)
        self.assertEqual(self.monitor.config["thresholds"]["offlineConfirmCount"], 3)

        ops = self.monitor.get_operations()
        self.assertTrue(ops["webhookEnabled"])
        self.assertTrue(ops["telegramEnabled"])
        self.assertEqual(ops["notificationSettings"]["offlineConfirmCount"], 3)

        fake_resp = MagicMock()
        fake_resp.status = 200
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.__exit__.return_value = False
        with patch("pulse_monitor.operations.urllib.request.urlopen", return_value=fake_resp) as mock_open:
            res = self.monitor.test_notification_channels()
        self.assertTrue(res["success"])
        self.assertEqual(res["results"].get("webhook"), "sent")
        self.assertEqual(res["results"].get("telegram"), "sent")
        self.assertEqual(mock_open.call_count, 2)

    def test_passive_top_talkers_and_encrypted_dns_detection(self):
        engine = WiresharkCaptureEngine(
            on_detection=lambda _m: None,
            pcap_path=Path(self.temp_dir.name) / "test_passive.pcap",
        )
        now = 1_700_000_000.0
        # Simulated DoT (:853) frame from LAN client 192.168.10.42 -> 1.1.1.1:853
        dot_frame = _build_eth_ipv4_tcp_frame("192.168.10.42", "1.1.1.1", 51234, 853, b"x" * 200)
        # Simulated DoH (:443) frame from LAN client 192.168.10.43 -> 8.8.8.8:443
        doh_frame = _build_eth_ipv4_tcp_frame("192.168.10.43", "8.8.8.8", 51235, 443, b"y" * 500)

        unanswered = _build_eth_ipv4_tcp_frame("192.168.10.42", "192.168.10.99", 51236, 80, b"probe")
        engine._record_passive_frame_metrics(unanswered, 1, now)
        engine._record_passive_frame_metrics(dot_frame, 1, now)
        engine._record_passive_frame_metrics(doh_frame, 1, now + 0.5)

        with patch("pulse_monitor.wireshark_capture.time.time", return_value=now + 1.0):
            snap = engine.status_snapshot()

        talkers = {t["ip"]: t for t in snap["topTalkers"]}
        self.assertNotIn("192.168.10.99", talkers)
        self.assertIn("192.168.10.42", talkers)
        self.assertIn("192.168.10.43", talkers)
        self.assertGreater(talkers["192.168.10.43"]["txBytes"], talkers["192.168.10.42"]["txBytes"])

        enc = {c["ip"]: c for c in snap["encryptedDnsClients"]}
        self.assertIn("192.168.10.42", enc)
        self.assertEqual(enc["192.168.10.42"]["protocol"], "DoT :853")
        self.assertIn("192.168.10.43", enc)
        self.assertEqual(enc["192.168.10.43"]["protocol"], "DoH :443")

    def test_device_role_tagging_and_ap_client_association(self):
        mac = "aa:bb:cc:dd:ee:44"
        self.monitor._upsert_inventory(
            {
                "ip": "192.168.10.88",
                "mac": mac,
                "vendor": "TP-Link Technologies",
                "suggestedName": "TP-Link (192.168.10.88)",
                "arpType": "dynamic",
            }
        )
        # Tag device as staff_pc with custom name
        profile_res = self.monitor.set_device_profile(
            mac, {"customName": "Finance Laptop", "role": "staff_pc", "notes": "Accounting desk"}
        )
        self.assertTrue(profile_res["success"])
        profile = profile_res["profile"]
        self.assertEqual(profile["role"], "staff_pc")
        self.assertEqual(profile["customName"], "Finance Laptop")

        # Save AP association for this client MAC
        self.monitor.save_ap_client_associations(
            {
                mac: {
                    "apIp": "192.168.10.2",
                    "apName": "Floor 2 Deco AP",
                    "band": "5 GHz",
                    "rssi": -54,
                    "source": "tp-link-stok",
                }
            }
        )

        inv = {item["mac"]: item for item in self.monitor.get_inventory()}
        entry = inv[mac]
        self.assertEqual(entry["name"], "Finance Laptop")
        self.assertEqual(entry["role"], "staff_pc")
        self.assertEqual(entry["apAssociation"]["apName"], "Floor 2 Deco AP")
        self.assertEqual(entry["apAssociation"]["band"], "5 GHz")

        # Non-infra role (staff_pc) must be excluded from automatic infrastructure enrollment
        sync_res = self.monitor.sync_infrastructure_devices()
        self.assertEqual(sync_res.get("added", 0), 0)
        self.assertFalse(any(d.get("ip") == "192.168.10.88" for d in self.monitor.get_devices()))

    def test_arp_parser_resolves_same_subnet_conflicts_and_filters_multicast(self):
        from unittest.mock import Mock

        arp_out = "\n".join(
            [
                "Interface: 172.27.3.1 --- 0x9",
                "  Internet Address      Physical Address      Type",
                "  192.168.0.50          aa-aa-aa-aa-aa-aa     static",
                "Interface: 192.168.0.109 --- 0x4",
                "  Internet Address      Physical Address      Type",
                "  192.168.0.50          68-7f-f0-1d-06-e0     dynamic",
                "  192.168.0.255         ff-ff-ff-ff-ff-ff     static",
                "  224.0.0.22            01-00-5e-00-00-16     static",
            ]
        )
        fake_run = Mock(return_value=Mock(returncode=0, stdout=arp_out, stderr=""))
        entries = self.monitor._read_arp_entries("nt", fake_run)
        self.assertEqual(entries, [("192.168.0.50", "68:7f:f0:1d:06:e0", "dynamic")])

    def test_inventory_prevents_duplicate_online_ips_and_promotes_inferred_macs(self):
        from pulse_monitor.config import inferred_inventory_mac

        ip = "192.168.10.77"
        fake_mac = inferred_inventory_mac(ip)
        self.monitor._upsert_inventory(
            {
                "ip": ip,
                "mac": fake_mac,
                "vendor": "LAN Host",
                "suggestedName": f"LAN Host ({ip})",
                "arpType": "icmp",
            }
        )
        self.monitor.toggle_favorite(f"mac:{fake_mac}")
        inv_before = {item["mac"]: item for item in self.monitor.get_inventory()}
        self.assertEqual(inv_before[fake_mac]["observedMac"], "")

        # Real MAC arrives for same IP -> fake 02:00: row deleted and favorite migrated
        real_mac_1 = "aa:bb:cc:11:22:33"
        self.monitor._upsert_inventory(
            {
                "ip": ip,
                "mac": real_mac_1,
                "vendor": "TP-Link",
                "suggestedName": "Office PC",
                "arpType": "dynamic",
            }
        )
        inv_after = {item["mac"]: item for item in self.monitor.get_inventory()}
        self.assertNotIn(fake_mac, inv_after)
        self.assertIn(real_mac_1, inv_after)
        self.assertEqual(inv_after[real_mac_1]["observedMac"], real_mac_1)
        self.assertTrue(inv_after[real_mac_1]["favorite"])

        # DHCP reassigns same IP to a second real MAC -> first MAC must become offline (no duplicate online IPs)
        real_mac_2 = "aa:bb:cc:44:55:66"
        self.monitor._upsert_inventory(
            {
                "ip": ip,
                "mac": real_mac_2,
                "vendor": "Intel",
                "suggestedName": "New Laptop",
                "arpType": "dynamic",
            }
        )
        online_on_ip = [
            item["mac"] for item in self.monitor.get_inventory() if item["ip"] == ip and item["isOnline"]
        ]
        self.assertEqual(online_on_ip, [real_mac_2])

    def test_unified_history_logs_filtering_and_pagination(self):
        self.monitor._record_event(
            "DEVICE_OFFLINE",
            "CRITICAL",
            "AP Down",
            "Floor 2 AP unreachable",
            mac="aa:bb:cc:11:22:33",
            ip="192.168.10.2",
            device_name="Floor 2 AP",
        )
        self.monitor._record_event(
            "NEW_DEVICE",
            "WARNING",
            "New device joined",
            "Staff phone joined LAN",
            mac="aa:bb:cc:44:55:66",
            ip="192.168.10.99",
            device_name="Staff Phone",
        )
        self.monitor._record_event(
            "NETWORK_SCAN",
            "INFO",
            "LAN Scan",
            "Completed daily scan",
        )

        all_logs = self.monitor.get_history_logs(limit=2, offset=0)
        self.assertEqual(all_logs["total"], 3)
        self.assertEqual(len(all_logs["items"]), 2)
        self.assertTrue(all_logs["hasMore"])
        self.assertEqual(all_logs["stats"]["critical"], 1)
        self.assertEqual(all_logs["stats"]["warning"], 1)
        self.assertEqual(all_logs["stats"]["info"], 1)

        alerts_only = self.monitor.get_history_logs(category="alerts", severity="CRITICAL")
        self.assertEqual(alerts_only["total"], 1)
        self.assertEqual(alerts_only["items"][0]["ip"], "192.168.10.2")

        search_hit = self.monitor.get_history_logs(search="192.168.10.99")
        self.assertEqual(search_hit["total"], 1)
        self.assertEqual(search_hit["items"][0]["deviceName"], "Staff Phone")

        # Insert a detected game session and verify detailed game history log output
        with self.monitor._connect() as db:
            db.execute(
                """INSERT INTO game_activity_logs
                   (id, timestamp, ip, player, mac, device_name, vendor, device_type,
                    game_id, game_name, game_category, game_icon, connected_to,
                    router_ip, zone_label, matched_indicator, detection_method, is_active)
                   VALUES ('sess-1', '2026-11-24T06:00:00Z', '192.168.10.55', 'vincent',
                           'aa:bb:cc:77:88:99', 'Staff Android', 'Samsung', 'mobile',
                           'mlbb', 'Mobile Legends: Bang Bang', 'MOBA', '🎮', 'Floor 2 AP',
                           '192.168.10.1', 'Main Office', 'api.mobilelegends.com', 'Wireshark TLS SNI', 1)"""
            )
        gaming_logs = self.monitor.get_history_logs(category="gaming")
        self.assertEqual(gaming_logs["total"], 1)
        g = gaming_logs["items"][0]
        self.assertEqual(g["eventType"], "GAME_DETECTED")
        self.assertIn("Mobile Legends: Bang Bang", g["title"])
        self.assertIn("api.mobilelegends.com", g["message"])
        self.assertIn("Wireshark TLS SNI", g["message"])
        self.assertEqual(g["gameDetails"]["player"], "vincent")
        self.assertEqual(g["gameDetails"]["connectedTo"], "Floor 2 AP")

    def test_lan_target_speedtest_measures_router_and_rejects_invalid_ip(self):
        with (
            patch.object(self.monitor, "_probe_icmp", return_value=(True, 1.4)),
            patch.object(self.monitor, "_probe_tcp_socket", return_value=(False, False, None)),
        ):
            res = self.monitor.run_speedtest(
                target={"targetType": "router", "targetIp": "192.168.10.1", "targetName": "Main Router"}
            )
        self.assertEqual(res["targetType"], "router")
        self.assertEqual(res["targetIp"], "192.168.10.1")
        self.assertEqual(res["targetName"], "Main Router")
        self.assertEqual(res["pingMs"], 1.4)
        self.assertEqual(res["packetLossPct"], 0.0)
        self.assertIn("Latency Only", res["rating"])
        self.assertIsNone(res["downloadMbps"])
        self.assertIsNone(res["uploadMbps"])

        with self.assertRaises(RuntimeError):
            self.monitor.run_speedtest(
                target={"targetType": "device", "targetIp": "127.0.0.1", "targetName": "Loopback"}
            )

    def test_lan_transfer_counts_successful_response_bodies_only(self):
        target = {"targetType": "router", "targetIp": "192.168.10.1"}
        with (
            patch.object(self.monitor, "_probe_tcp_socket", return_value=(True, True, 1.0)),
            patch.object(self.monitor, "_probe_icmp", return_value=(True, 1.0)),
            patch("pulse_monitor.isp_speed.http.client.HTTPConnection") as connect,
        ):
            response = connect.return_value.getresponse.return_value
            response.read.return_value = b"x" * 8192
            for status in (403, 200):
                response.status = status
                result = self.monitor.run_speedtest(target=target)
                if status == 200:
                    self.assertGreater(result["downloadMbps"], 0)
                else:
                    self.assertIsNone(result["downloadMbps"])
                self.assertIsNone(result["uploadMbps"])
            self.assertTrue(
                all(call.args[0] == "GET" for call in connect.return_value.request.call_args_list)
            )

    def test_dynamic_dhcp_ip_migration_updates_devices_names_topology_and_boot_sync(self):
        mac = "aa:bb:cc:dd:ee:77"
        old_ip = "192.168.10.64"
        new_ip = "192.168.10.120"

        self.monitor._upsert_inventory(
            {
                "ip": old_ip,
                "mac": mac,
                "vendor": "Gigabyte",
                "suggestedName": f"Gigabyte PC ({old_ip})",
                "arpType": "dynamic",
            }
        )
        dev = self.monitor.add_device(
            {
                "name": f"Gigabyte PC ({old_ip})",
                "ip": old_ip,
                "mac": mac,
                "type": "server",
                "manual": True,
            }
        )
        node = self.monitor.add_topology_node(
            {
                "name": "Gigabyte Server",
                "ip": old_ip,
                "deviceId": dev["id"],
                "nodeType": "server",
            }
        )["node"]
        self.assertEqual(node["ip"], old_ip)

        # Simulate DHCP reassigning the same MAC to a brand-new IP on app startup
        self.monitor._upsert_inventory(
            {
                "ip": new_ip,
                "mac": mac,
                "vendor": "Gigabyte",
                "suggestedName": f"Gigabyte PC ({new_ip})",
                "arpType": "dynamic",
            }
        )
        sync_res = self.monitor.sync_infrastructure_devices()
        self.assertGreaterEqual(sync_res["migratedIps"], 1)

        updated_dev = next(d for d in self.monitor.get_devices() if d["id"] == dev["id"])
        self.assertEqual(updated_dev["ip"], new_ip)
        self.assertEqual(updated_dev["name"], f"Gigabyte PC ({new_ip})")

        topo_nodes = {n["id"]: n for n in self.monitor.get_topology()["nodes"]}
        self.assertEqual(topo_nodes[node["id"]]["ip"], new_ip)

        # Verify startup dynamic bootstrap runs cleanly to ready=True & 100%
        self.monitor._skip_live_probe_in_test = True
        with (
            patch.object(
                self.monitor, "discover_devices", return_value={"infrastructureSync": {"migratedIps": 1}}
            ),
            patch.object(self.monitor, "probe_all_devices", return_value=[]),
            patch.object(self.monitor, "probe_routers_fleet", return_value=[]),
        ):
            boot = self.monitor.trigger_dynamic_ip_sync(force=True, blocking=True)
        self.assertTrue(boot["ready"])
        self.assertFalse(boot["running"])
        self.assertEqual(boot["progressPct"], 100)
        self.assertIn("bootStatus", self.monitor.snapshot())

    def test_facebook_feature_names_in_news_headlines_do_not_trigger_browser_detection(self):
        from pulse_monitor.win32_inspector import match_facebook_browser_title

        for feature in ("Watch", "Reels", "Marketplace", "Gaming"):
            with self.subTest(feature=feature):
                title = f"Facebook {feature}"
                self.assertEqual(match_facebook_browser_title(f"{title} - Google Chrome"), title)
                self.assertEqual(
                    match_facebook_browser_title(f"{title} safety tips - Example News - Google Chrome"), ""
                )

    def test_facebook_detector_catches_app_and_website_while_excluding_messenger(self):
        from pulse_monitor.game_detector import GameDetectorMixin, host_game_processes

        GameDetectorMixin.reset_messenger_suppression()
        match = self.monitor._match_game_signature

        # 1. Messenger web, Messenger app MQTT/chat/calls, shared image CDNs, and 3rd-party SDKs NEVER match Facebook
        for non_fb_domain in (
            "messenger.com",
            "www.messenger.com",
            "edge-chat.messenger.com",
            "messenger.facebook.com",
            "edge-mqtt.facebook.com",
            "mqtt-mini.facebook.com",
            "edge-chat.facebook.com",
            "chat.facebook.com",
            "orcart.facebook.com",
            "rupload.facebook.com",
            "scontent.fmnl4-1.fna.fbcdn.net",
            "static.xx.fbcdn.net",
            "fbsbx.com",
            "connect.facebook.net",
            "pixel.facebook.com",
        ):
            with self.subTest(domain=non_fb_domain):
                self.assertIsNone(match(domain=non_fb_domain))

        # 2. Direct Facebook Website & Facebook App signals match cleanly when user is NOT in Messenger
        fb_user_ip = "192.168.0.91"
        self.monitor._upsert_inventory(self.discovered_device(fb_user_ip))
        for web_dom in (
            "facebook.com",
            "www.facebook.com",
            "web.facebook.com",
            "m.facebook.com",
            "fb.com",
            "fb.watch",
        ):
            sig = match(domain=web_dom)
            self.assertIsNotNone(sig)
            self.assertEqual(sig["id"], "facebook_web")
            self.assertFalse(GameDetectorMixin.should_suppress_for_messenger(fb_user_ip, web_dom, sig))

        for app_dom in (
            "graph.facebook.com",
            "b-graph.facebook.com",
            "b-api.facebook.com",
            "lookaside.facebook.com",
            "fblite.c10r.facebook.com",
        ):
            sig = match(domain=app_dom)
            self.assertIsNotNone(sig)
            self.assertEqual(sig["id"], "facebook_app")
            self.assertFalse(GameDetectorMixin.should_suppress_for_messenger(fb_user_ip, app_dom, sig))

        # 3a. Shared push socket edge-mqtt.facebook.com must NOT self-suppress Facebook App (b-graph / b-api)!
        mobile_fb_ip = "192.168.0.93"
        self.assertFalse(
            GameDetectorMixin.should_suppress_for_messenger(mobile_fb_ip, "edge-mqtt.facebook.com", None)
        )
        self.assertFalse(
            GameDetectorMixin.should_suppress_for_messenger(
                mobile_fb_ip, "b-graph.facebook.com", match(domain="b-graph.facebook.com")
            )
        )

        # 3b. Active Messenger user (messenger.com or orcart.facebook.com) suppresses background SSO overlap!
        msg_user_ip = "192.168.0.92"
        self.assertTrue(
            GameDetectorMixin.should_suppress_for_messenger(msg_user_ip, "www.messenger.com", None)
        )
        sso_sig = match(domain="www.facebook.com")
        bg_sig = match(domain="b-graph.facebook.com")
        self.assertTrue(
            GameDetectorMixin.should_suppress_for_messenger(msg_user_ip, "www.facebook.com", sso_sig)
        )
        self.assertTrue(
            GameDetectorMixin.should_suppress_for_messenger(msg_user_ip, "b-graph.facebook.com", bg_sig)
        )
        # Explicit Facebook-only portals (web.facebook.com, gateway.facebook.com, fb.watch) STILL detect immediately!
        explicit_sig = match(domain="gateway.facebook.com")
        self.assertEqual(explicit_sig["id"], "facebook_web")
        self.assertFalse(
            GameDetectorMixin.should_suppress_for_messenger(msg_user_ip, "gateway.facebook.com", explicit_sig)
        )

        # 3c. Post-Quantum 2-segment split TCP TLS 1.3 ClientHello SNI reassembly catches gateway.facebook.com!
        from pulse_monitor.wireshark_capture import dissect_raw_packet

        host_b = b"gateway.facebook.com"
        dummy_pq_keyshare = struct.pack("!HH", 0x0033, 900) + (b"\x42" * 900)
        sni_ext_data = struct.pack("!HBH", len(host_b) + 3, 0, len(host_b)) + host_b
        sni_ext = struct.pack("!HH", 0x0000, len(sni_ext_data)) + sni_ext_data
        all_exts = dummy_pq_keyshare + sni_ext
        ch_body = (
            b"\x03\x03"
            + (b"\x22" * 32)
            + b"\x00"
            + struct.pack("!HH", 2, 0x1301)
            + b"\x01\x00"
            + struct.pack("!H", len(all_exts))
            + all_exts
        )
        hs = b"\x01" + struct.pack("!I", len(ch_body))[1:] + ch_body
        tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
        seg1 = _build_eth_ipv4_tcp_frame("192.168.0.94", "157.240.20.35", 53111, 443, tls_rec[:700])
        seg2 = _build_eth_ipv4_tcp_frame("192.168.0.94", "157.240.20.35", 53111, 443, tls_rec[700:])
        self.assertIsNone(dissect_raw_packet(seg1, dlt=1))
        split_hit = dissect_raw_packet(seg2, dlt=1)
        self.assertIsNotNone(split_hit)
        self.assertEqual(split_hit["gameId"], "facebook_web")
        self.assertEqual(split_hit["domain"], "gateway.facebook.com")

        # 4. Windows process, Browser Tab & Android package: Facebook.exe / Facebook tab / com.facebook.katana match, Messenger ignored
        from pulse_monitor.game_detector import match_facebook_browser_title

        self.assertEqual(match_facebook_browser_title("(3) Facebook - Google Chrome"), "Facebook")
        self.assertEqual(
            match_facebook_browser_title("Watch | Facebook - Microsoft Edge"), "Watch | Facebook"
        )
        self.assertEqual(match_facebook_browser_title("Messenger - Google Chrome"), "")
        self.assertEqual(
            match_facebook_browser_title("Facebook Detector | Vertex Sentry - Google Chrome"), ""
        )
        self.assertEqual(match_facebook_browser_title("facebook login - Google Search - Google Chrome"), "")
        procs = host_game_processes(fb_user_ip, ["Messenger.exe", "Facebook.exe"])
        self.assertEqual(list(procs.keys()), [(fb_user_ip, "facebook_app")])
        self.monitor._skip_live_probe_in_test = True
        with self.assertRaisesRegex(ValueError, "Unrecognized Android game package"):
            self.monitor.report_android_game_activity({"ip": fb_user_ip, "package": "com.facebook.orca"})
        ok_fb = self.monitor.report_android_game_activity(
            {"ip": fb_user_ip, "package": "com.facebook.katana"}
        )
        self.assertEqual(ok_fb["detection"]["gameId"], "facebook_app")
        self.monitor.record_game_detection(
            {"ip": fb_user_ip, "domain": "web.facebook.com", "detectionMethod": "Live DNS"}
        )
        self.monitor.record_game_detection(
            {"ip": fb_user_ip, "domain": "api.mobilelegends.com", "detectionMethod": "Live DNS"}
        )

        # 5. Game summary and Facebook summary are cleanly separated + scoped clear preserves the other page's history
        act = self.monitor.get_game_activity()
        self.assertEqual(act["summary"]["activeCount"], 1)
        self.assertEqual(act["summary"]["topGame"], "Mobile Legends: Bang Bang")
        self.assertEqual(act["facebookSummary"]["activeCount"], 2)
        self.assertEqual(act["facebookSummary"]["appActiveCount"], 1)
        self.assertEqual(act["facebookSummary"]["webActiveCount"], 1)

        after_fb_clear = self.monitor.clear_game_activity("facebook")["gameActivity"]
        self.assertEqual(after_fb_clear["facebookSummary"]["totalCount"], 0)
        self.assertEqual(after_fb_clear["summary"]["activeCount"], 1)

        after_game_clear = self.monitor.clear_game_activity("games")["gameActivity"]
        self.assertEqual(after_game_clear["summary"]["totalCount"], 0)
        GameDetectorMixin.reset_messenger_suppression()


if __name__ == "__main__":
    unittest.main()
