"""Unit tests for the dedicated pulse_monitor.facebook_detector module."""

from __future__ import annotations

import unittest

from pulse_monitor.facebook_detector import (
    FACEBOOK_APP_ID,
    FACEBOOK_IDS,
    FACEBOOK_WEB_ID,
    FacebookActivityDetector,
    build_facebook_summary,
    confirm_live_facebook_signal,
    is_facebook_id,
    is_messenger_domain,
    match_facebook_browser_title,
    match_facebook_domain,
    reset_messenger_suppression,
    should_suppress_for_messenger,
)


def _matched_id(domain: str) -> str:
    signature = match_facebook_domain(domain)
    assert signature is not None, domain
    return signature["id"]

class FacebookDetectorModuleTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_messenger_suppression()

    def tearDown(self) -> None:
        reset_messenger_suppression()

    def test_domain_matching_separates_app_web_and_excludes_messenger(self) -> None:
        self.assertEqual(_matched_id("www.facebook.com"), FACEBOOK_WEB_ID)
        self.assertEqual(_matched_id("m.facebook.com"), FACEBOOK_WEB_ID)
        self.assertEqual(_matched_id("fb.watch"), FACEBOOK_WEB_ID)
        self.assertEqual(_matched_id("b-graph.facebook.com"), FACEBOOK_APP_ID)
        self.assertEqual(_matched_id("fblite.c10r.facebook.com"), FACEBOOK_APP_ID)

        for msg_dom in (
            "messenger.com",
            "www.messenger.com",
            "gateway.messenger.com",
            "orcart.facebook.com",
            "web-chat-e2ee.facebook.com",
            "edge-chat.facebook.com",
            "z-m-gateway.facebook.com",
        ):
            self.assertIsNone(match_facebook_domain(msg_dom), msg_dom)
        self.assertTrue(is_messenger_domain("messenger.com"))
        self.assertTrue(is_messenger_domain("web-chat-e2ee.facebook.com"))
        self.assertTrue(is_messenger_domain("edge-chat.facebook.com"))
        # Shared inbox badge endpoint must NOT block Facebook Mobile App!
        self.assertFalse(is_messenger_domain("chat-e2ee-mini.facebook.com"))
        self.assertFalse(is_messenger_domain("www.facebook.com"))

    def test_messenger_website_on_pc_and_laptop_never_triggers_facebook(self) -> None:
        pc_ip = "192.168.1.149"
        for dom in (
            "www.messenger.com",
            "gateway.messenger.com",
            "web-chat-e2ee.facebook.com",
            "www.facebook.com",
            "gateway.facebook.com",
            "static.xx.fbcdn.net",
            "scontent.fceb6-3.fna.fbcdn.net",
        ):
            sig, _ = confirm_live_facebook_signal(pc_ip, dom, match_facebook_domain(dom))
            self.assertIsNone(sig, f"Messenger Web leaked on {dom}")

        # SSO race: www.facebook.com + scontent arrive 100ms BEFORE web-chat-e2ee.facebook.com -> retracted!
        race_ip = "192.168.0.119"
        confirm_live_facebook_signal(race_ip, "www.facebook.com", match_facebook_domain("www.facebook.com"))
        s2, d2 = confirm_live_facebook_signal(race_ip, "scontent.fceb6-1.fna.fbcdn.net", None)
        assert s2 is not None
        self.assertEqual(s2["id"], FACEBOOK_WEB_ID)
        self.assertEqual(d2, "www.facebook.com")
        retracted = FacebookActivityDetector.record_messenger_and_check_retract(
            race_ip, "web-chat-e2ee.facebook.com"
        )
        self.assertEqual(retracted, FACEBOOK_WEB_ID)

        

        # Static/rupload alone (Messenger file upload) never promotes www.facebook.com
        upload_ip = "192.168.0.140"
        for dom in ("www.facebook.com", "static.xx.fbcdn.net", "rupload.facebook.com"):
            sig, _ = confirm_live_facebook_signal(upload_ip, dom, match_facebook_domain(dom))
            self.assertIsNone(sig, f"Static/rupload leaked on {dom}")

    def test_messenger_mobile_app_excluded_while_real_facebook_app_and_web_detect_instantly(self) -> None:
        # 1. Messenger Mobile App (`orcart.facebook.com` + `z-m-gateway` + `gateway` + `graph` + `b-graph`) -> excluded!
        orca_ip = "192.168.1.46"
        for dom in (
            "orcart.facebook.com",
            "chat-e2ee-mini.facebook.com",
            "edge-mqtt.facebook.com",
            "z-m-gateway.facebook.com",
            "gateway.facebook.com",
            "graph.facebook.com",
            "b-graph.facebook.com",
            "web.facebook.com",
        ):
            sig, _ = confirm_live_facebook_signal(orca_ip, dom, match_facebook_domain(dom))
            self.assertIsNone(sig, f"Messenger Mobile leaked on {dom}")

        # 2a. Background sync: the installed Android app calls `b-graph` with nobody using it. One lookup is NOT proof.
        idle_android = "192.168.0.23"
        confirm_live_facebook_signal(idle_android, "chat-e2ee-mini.facebook.com", None)
        self.assertIsNone(
            confirm_live_facebook_signal(
                idle_android, "b-graph.facebook.com", match_facebook_domain("b-graph.facebook.com")
            )[0]
        )

        # 2b. Real Android Facebook App: feed media (`scontent`) plus `b-graph` -> detected.
        android_fb = "192.168.0.22"
        confirm_live_facebook_signal(android_fb, "chat-e2ee-mini.facebook.com", None)
        confirm_live_facebook_signal(android_fb, "scontent-sin6-1.xx.fbcdn.net", None)
        s_app, d_app = confirm_live_facebook_signal(
            android_fb, "b-graph.facebook.com", match_facebook_domain("b-graph.facebook.com")
        )
        assert s_app is not None
        self.assertEqual(s_app["id"], FACEBOOK_APP_ID)
        self.assertEqual(d_app, "b-graph.facebook.com")

        # 3. Real iOS Facebook App (`graph.facebook.com` + `star.fallback.c10r.facebook.com`) -> detects immediately!
        ios_fb = "192.168.0.27"
        self.assertIsNone(
            confirm_live_facebook_signal(ios_fb, "graph.facebook.com", match_facebook_domain("graph.facebook.com"))[0]
        )
        s_ios, d_ios = confirm_live_facebook_signal(ios_fb, "star.fallback.c10r.facebook.com", None)
        assert s_ios is not None
        self.assertEqual(s_ios["id"], FACEBOOK_APP_ID)
        self.assertEqual(d_ios, "graph.facebook.com")

        # 4. Real PC opening web.facebook.com OR www.facebook.com + 1 scontent shard -> detects as soon as media loads.
        web_pc_1 = "192.168.0.248"
        self.assertIsNone(
            confirm_live_facebook_signal(web_pc_1, "web.facebook.com", match_facebook_domain("web.facebook.com"))[0]
        )
        s_w_direct, _ = confirm_live_facebook_signal(web_pc_1, "scontent-sin6-1.xx.fbcdn.net", None)
        assert s_w_direct is not None
        self.assertEqual(s_w_direct["id"], FACEBOOK_WEB_ID)

        web_pc_2 = "192.168.0.249"
        self.assertIsNone(
            confirm_live_facebook_signal(web_pc_2, "www.facebook.com", match_facebook_domain("www.facebook.com"))[0]
        )
        s_w2, d_w2 = confirm_live_facebook_signal(web_pc_2, "scontent.fceb2-1.fna.fbcdn.net", None)
        assert s_w2 is not None
        self.assertEqual(s_w2["id"], FACEBOOK_WEB_ID)
        self.assertEqual(d_w2, "www.facebook.com")

    def test_browser_title_matching_ignores_messenger_and_sentry(self) -> None:
        self.assertEqual(match_facebook_browser_title("(3) Facebook - Google Chrome"), "Facebook")
        self.assertEqual(match_facebook_browser_title("Reels | Facebook - Microsoft Edge"), "Reels | Facebook")
        self.assertEqual(match_facebook_browser_title("Messenger - Google Chrome"), "")
        self.assertEqual(match_facebook_browser_title("Vertex Sentry - Facebook Detector - Google Chrome"), "")

    def test_summary_and_log_filtering(self) -> None:
        logs = [
            {"gameId": FACEBOOK_APP_ID, "isActive": True, "hintType": None, "connectedTo": "Office AP"},
            {"gameId": FACEBOOK_WEB_ID, "isActive": True, "hintType": None, "connectedTo": "Office AP"},
            {"gameId": FACEBOOK_WEB_ID, "isActive": False, "hintType": None, "connectedTo": "Lobby AP"},
            {"gameId": "mlbb", "isActive": True, "hintType": None, "connectedTo": "Office AP"},
        ]
        blocks = [{"gameId": FACEBOOK_WEB_ID}, {"gameId": "mlbb"}]
        self.assertTrue(is_facebook_id(FACEBOOK_APP_ID))
        self.assertFalse(is_facebook_id("mlbb"))
        self.assertEqual(len(FacebookActivityDetector.filter_logs(logs)), 3)
        self.assertEqual(len(FacebookActivityDetector.exclude_logs(logs)), 1)
        self.assertEqual(
            build_facebook_summary(logs, blocks),
            {
                "activeCount": 2,
                "appActiveCount": 1,
                "webActiveCount": 1,
                "blockedCount": 1,
                "totalCount": 3,
                "topZone": "Office AP",
            },
        )
        self.assertEqual(FACEBOOK_IDS, frozenset({FACEBOOK_APP_ID, FACEBOOK_WEB_ID}))
        self.assertTrue(should_suppress_for_messenger("192.168.2.55", "orcart.facebook.com", None))

    def test_architectural_invariants_prevent_past_regressions(self) -> None:
        from unittest.mock import MagicMock

        from host_game_sensor import HostGameSensor
        from pulse_monitor.facebook_detector import MESSENGER_SIGNAL_DOMAINS

        # Invariant A: Messenger window must stay short (<= 60s) so laptops/phones are never blinded for 45 min
        self.assertLessEqual(FacebookActivityDetector.LIVE_MESSENGER_WINDOW_SEC, 60.0)

        # Invariant B: Shared mobile push/inbox endpoints must NEVER be placed in MESSENGER_SIGNAL_DOMAINS
        for shared_mobile_host in (
            "chat-e2ee-mini.facebook.com",
            "chat-e2ee-mini-fallback.facebook.com",
            "edge-mqtt.facebook.com",
            "mqtt-mini.facebook.com",
        ):
            self.assertNotIn(shared_mobile_host, MESSENGER_SIGNAL_DOMAINS)
            self.assertFalse(is_messenger_domain(shared_mobile_host))

        # Invariant C: Host monitoring PC (`dns_host`) ignores forwarded DNS wire hits,
        # but DOES detect local outbound QUIC/TLS SNI Facebook connections.
        fake_mon = MagicMock()
        sensor = HostGameSensor(
            upstream_dns="192.168.0.1",
            api_url="http://127.0.0.1:3000/api/gaming/detect",
            dns_host="192.168.2.81",
            detect_processes=False,
            direct_monitor=fake_mon,
        )
        submitted: list[dict] = []
        sensor._submit_live_detection = submitted.append  # type: ignore[method-assign]

        # Forwarded DNS wire packet on 192.168.2.81 -> must be ignored!
        sensor._handle_wireshark_detection(
            {
                "ip": "192.168.2.81",
                "gameId": FACEBOOK_WEB_ID,
                "gameName": "Facebook Website",
                "domain": "www.facebook.com",
                "protocol": "DNS",
                "detectionMethod": "Wireshark DNS Wire",
            }
        )
        self.assertEqual(submitted, [])

        # A shared-host handshake needs corroboration even on the monitoring PC.
        handshake = {
            "ip": "192.168.2.81", "gameId": FACEBOOK_WEB_ID, "gameName": "Facebook Website",
            "domain": "www.facebook.com", "protocol": "QUIC SNI", "detectionMethod": "Wireshark QUIC HTTP/3",
        }
        sensor._handle_wireshark_detection(handshake)
        self.assertEqual(submitted, [])
        sensor._handle_wireshark_detection({**handshake, "domain": "m.facebook.com"})
        self.assertEqual(len(submitted), 1)
        self.assertEqual(submitted[0]["gameId"], FACEBOOK_WEB_ID)

    def test_tplink_be3600_encrypted_speed_limit_and_blacklist_lifecycle(self) -> None:
        from pulse_monitor.router_game_control import (
            TPLinkEncryptedControl,
            _aes128_cbc_decrypt_b64,
            _aes128_cbc_encrypt_b64,
        )

        ct = _aes128_cbc_encrypt_b64("operation=read&mac=34-5A-60-BF-D5-90", "1234567890123456", "6543210987654321")
        self.assertEqual(
            _aes128_cbc_decrypt_b64(ct, "1234567890123456", "6543210987654321"),
            "operation=read&mac=34-5A-60-BF-D5-90",
        )

        ctrl = TPLinkEncryptedControl("192.168.0.1")
        ctrl.stok = "teststok"
        device_state = {
            "mac": "34-5A-60-BF-D5-90",
            "ip": "192.168.0.230",
            "deviceName": "DESKTOP-D0F957U",
            "enableLimit": "off",
            "downloadLimit": -1,
            "uploadLimit": -1,
        }
        black_list: list[dict] = []
        ac_state = {"enable": "off", "access_mode": "black"}

        def fake_req(endpoint: str, **fields):
            if endpoint == "/admin/smart_network?form=game_accelerator":
                return {"success": True, "data": [dict(device_state)]}
            if endpoint == "/admin/smart_network?form=client_speed_limit":
                device_state["enableLimit"] = fields["enableLimit"]
                device_state["downloadLimit"] = fields["downloadLimit"]
                device_state["uploadLimit"] = fields["uploadLimit"]
                return {"success": True, "data": {}}
            if endpoint == "/admin/access_control?form=enable":
                if fields.get("operation") == "write":
                    ac_state["enable"] = fields["enable"]
                return {"success": True, "data": {"enable": ac_state["enable"]}}
            if endpoint == "/admin/access_control?form=mode":
                if fields.get("operation") == "write":
                    ac_state["access_mode"] = fields["access_mode"]
                return {"success": True, "data": {"access_mode": ac_state["access_mode"]}}
            if endpoint == "/admin/access_control?form=black_list":
                op = fields.get("operation")
                if op == "insert":
                    import json as _json

                    black_list.insert(0, _json.loads(fields["new"]))
                elif op == "remove":
                    black_list.pop(int(fields["index"]))
                return {"success": True, "data": list(black_list)}
            return {"success": False}

        ctrl.request_encrypted = fake_req  # type: ignore[method-assign]
        self.assertTrue(ctrl.has_client("192.168.0.230", "34-5A-60-BF-D5-90"))
        before_t = ctrl.read("throttle", "34-5A-60-BF-D5-90")
        assert before_t is not None
        self.assertEqual(before_t["enable"], "off")
        plan_t = {
            "mode": "throttle",
            "mac": "34-5A-60-BF-D5-90",
            "before": before_t,
            "after": {**before_t, "enable": "on", "down_band": "512", "up_band": "256"},
        }
        self.assertTrue(ctrl.change(plan_t, restore=False))
        self.assertEqual(device_state["downloadLimit"], 512)
        self.assertEqual(device_state["uploadLimit"], 256)
        self.assertTrue(ctrl.change(plan_t, restore=True))
        self.assertEqual(device_state["enableLimit"], "off")

        before_c = ctrl.read("cut", "34-5A-60-BF-D5-90")
        plan_c = {"mode": "cut", "mac": "34-5A-60-BF-D5-90", "name": "Pulse test", "before": before_c}
        self.assertTrue(ctrl.change(plan_c, restore=False))
        self.assertEqual(ac_state["enable"], "on")
        self.assertEqual(len(black_list), 1)
        self.assertTrue(ctrl.change(plan_c, restore=True))
        self.assertEqual(len(black_list), 0)
        self.assertEqual(ac_state["enable"], "off")

    def test_session_stability_deduplicates_app_web_and_resumes_cleanly(self) -> None:
        import tempfile
        from datetime import datetime, timedelta, timezone
        from pathlib import Path
        from unittest.mock import MagicMock, patch

        import monitor as monitor_module
        from host_game_sensor import HostGameSensor

        # 1. A lone `web.facebook.com` lookup (embedded widget, SSO) is not a Facebook session.
        lone_ip = "192.168.0.221"
        self.assertIsNone(
            confirm_live_facebook_signal(lone_ip, "web.facebook.com", match_facebook_domain("web.facebook.com"))[0]
        )

        # 1b. Mobile App: feed media plus `b-graph` -> `facebook_app`; the in-app WebView lookups that follow
        #    (`web.facebook.com`, `m.facebook.com`) do NOT spawn a duplicate Web row.
        phone_ip = "192.168.0.220"
        confirm_live_facebook_signal(phone_ip, "scontent-sin6-1.xx.fbcdn.net", None)
        s_app, _ = confirm_live_facebook_signal(
            phone_ip, "b-graph.facebook.com", match_facebook_domain("b-graph.facebook.com")
        )
        assert s_app is not None
        self.assertEqual(s_app["id"], FACEBOOK_APP_ID)
        self.assertIsNone(
            confirm_live_facebook_signal(phone_ip, "web.facebook.com", match_facebook_domain("web.facebook.com"))[0]
        )
        self.assertFalse(FacebookActivityDetector.pop_retracted_web_for_app(phone_ip))
        # Subsequent in-app WebView query (`m.facebook.com`) while App is active does NOT spawn a duplicate Web row!
        self.assertIsNone(
            confirm_live_facebook_signal(phone_ip, "m.facebook.com", match_facebook_domain("m.facebook.com"))[0]
        )

        # 2. Desktop browser opening `web.facebook.com` followed by `graph-fallback.facebook.com` + `scontent`
        #    keeps a single `facebook_web` session and does NOT spawn a duplicate `facebook_app` row!
        pc_ip = "192.168.1.100"
        confirm_live_facebook_signal(pc_ip, "scontent.fceb6-1.fna.fbcdn.net", None)
        s_pc_web, _ = confirm_live_facebook_signal(pc_ip, "web.facebook.com", match_facebook_domain("web.facebook.com"))
        assert s_pc_web is not None
        self.assertEqual(s_pc_web["id"], FACEBOOK_WEB_ID)
        self.assertIsNone(
            confirm_live_facebook_signal(
                pc_ip, "graph-fallback.facebook.com", match_facebook_domain("graph-fallback.facebook.com")
            )[0]
        )
        self.assertIsNone(confirm_live_facebook_signal(pc_ip, "scontent.fceb6-1.fna.fbcdn.net", None)[0])

        # 3. Duplicate DNS Wire prevention: packets addressed directly to `dns_host:53` (`dstIp == dns_host`)
        #    are ignored in `_handle_wireshark_detection` because `_process_dns_query` already handles them.
        sensor = HostGameSensor(
            upstream_dns="192.168.0.1",
            api_url="http://127.0.0.1:3000/api/gaming/detect",
            dns_host="192.168.2.81",
            detect_processes=False,
            direct_monitor=MagicMock(),
        )
        sensor._dns_forwarding_enabled = True
        submitted: list[dict] = []
        sensor._submit_live_detection = submitted.append  # type: ignore[method-assign]
        sensor._handle_wireshark_detection(
            {
                "ip": "192.168.0.5",
                "dstIp": "192.168.2.81",
                "gameId": FACEBOOK_WEB_ID,
                "gameName": "Facebook Website",
                "domain": "web.facebook.com",
                "protocol": "DNS",
                "detectionMethod": "Wireshark DNS Wire",
            }
        )
        self.assertEqual(submitted, [])

        # 4. Configured session timeout + seamless 15-minute session continuity (no duplicate row churn!)
        with tempfile.TemporaryDirectory() as tmp_dir:
            data_dir = Path(tmp_dir)
            with patch.multiple(
                monitor_module,
                DATA_DIR=data_dir,
                CONFIG_FILE=data_dir / "config.json",
                DATABASE_FILE=data_dir / "network.db",
            ):
                mon = monitor_module.Monitor()
                mon._skip_live_probe_in_test = True
                r1 = mon.record_game_detection(
                    {"ip": "192.168.2.59", "domain": "b-graph.facebook.com", "detectionMethod": "Live DNS"}
                )
                sid = r1["detection"]["id"]
                # A recent observation remains active until the configured timeout.
                t_recent = (datetime.now(timezone.utc) - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
                with mon._connect() as db:
                    db.execute("UPDATE game_activity_logs SET timestamp=? WHERE id=?", (t_recent, sid))
                self.assertEqual(mon.expire_stale_game_sessions(), 0)

                # Expire at the configured 150 seconds, even within the old five-minute hold.
                t_stale = (datetime.now(timezone.utc) - timedelta(seconds=151)).strftime("%Y-%m-%dT%H:%M:%SZ")
                with mon._connect() as db:
                    db.execute("UPDATE game_activity_logs SET timestamp=? WHERE id=?", (t_stale, sid))
                self.assertEqual(mon.expire_stale_game_sessions(), 1)

                r2 = mon.record_game_detection(
                    {"ip": "192.168.2.59", "domain": "b-graph.facebook.com", "detectionMethod": "Live DNS"}
                )
                self.assertEqual(r2["detection"]["id"], sid)
                self.assertTrue(r2["detection"]["isActive"])
                fb_logs = [x for x in mon.get_game_activity()["logs"] if x["ip"] == "192.168.2.59"]
                self.assertEqual(len(fb_logs), 1)

                # 5. Exempt Boss Device (`Merchant`, MAC `7c:c2:c6:4b:ad:27`, IP `192.168.0.225`) is never flagged or blocked
                mon._upsert_inventory(
                    {
                        "ip": "192.168.0.225",
                        "mac": "7c:c2:c6:4b:ad:27",
                        "vendor": "TP-Link Client NIC",
                        "suggestedName": "Merchant",
                        "arpType": "dynamic",
                    }
                )
                ex_res = mon.record_game_detection(
                    {"ip": "192.168.0.225", "domain": "www.facebook.com", "detectionMethod": "Live DNS"}
                )
                self.assertTrue(ex_res.get("exempt"))
                self.assertIsNone(ex_res["detection"])
                self.assertEqual(
                    [x for x in mon.get_game_activity()["logs"] if x["ip"] == "192.168.0.225"],
                    [],
                )
                with self.assertRaisesRegex(ValueError, "VIP / Reserved device"):
                    mon._validate_device_control_target(
                        "192.168.0.225", "7c:c2:c6:4b:ad:27", "7c:c2:c6:4b:ad:27"
                    )

    def test_wireshark_emit_hit_forwards_protocol_dst_ip_and_corroborates_lan_tls_sni(self) -> None:
        import tempfile
        from pathlib import Path
        from unittest.mock import MagicMock

        from host_game_sensor import HostGameSensor
        from pulse_monitor.wireshark_capture import WiresharkCaptureEngine

        # 1. `z-m-gateway.facebook.com` is strictly recognized as a Messenger signal domain
        self.assertTrue(is_messenger_domain("z-m-gateway.facebook.com"))

        # 2. `WiresharkCaptureEngine._emit_hit` forwards `protocol`, `dstIp`, and `gameName` cleanly
        received_payloads: list[dict] = []
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws_engine = WiresharkCaptureEngine(
                on_detection=received_payloads.append,
                pcap_path=Path(tmp_dir) / "test_ws.pcap",
            )
            ws_engine._emit_hit(
                {
                    "ip": "192.168.3.65",
                    "remoteIp": "192.168.2.81",
                    "dstIp": "192.168.2.81",
                    "gameId": FACEBOOK_WEB_ID,
                    "gameName": "Facebook Website",
                    "domain": "m.facebook.com",
                    "port": 53,
                    "protocol": "DNS",
                    "matchedIndicator": "DNS Wire: m.facebook.com",
                    "detectionMethod": "Wireshark DNS Wire",
                }
            )
        self.assertEqual(len(received_payloads), 1)
        self.assertEqual(received_payloads[0]["protocol"], "DNS")
        self.assertEqual(received_payloads[0]["dstIp"], "192.168.2.81")
        self.assertEqual(received_payloads[0]["gameName"], "Facebook Website")

        # 3. LAN client 1-shot TLS SNI pixel (`www.facebook.com`) does NOT fire without `scontent` corroboration,
        #    and `graph.facebook.com` after `web.facebook.com` within 300s does NOT spawn a duplicate `facebook_app`!
        sensor = HostGameSensor(
            upstream_dns="192.168.0.1",
            api_url="http://127.0.0.1:3000/api/gaming/detect",
            dns_host="192.168.2.81",
            detect_processes=False,
            direct_monitor=MagicMock(),
        )
        sensor._dns_forwarding_enabled = True
        submitted: list[dict] = []
        sensor._submit_live_detection = submitted.append  # type: ignore[method-assign]

        # 1-shot TLS SNI pixel on LAN client -> held pending corroboration
        sensor._handle_wireshark_detection(
            {
                "ip": "192.168.1.188",
                "dstIp": "157.240.1.35",
                "gameId": FACEBOOK_WEB_ID,
                "gameName": "Facebook Website",
                "domain": "www.facebook.com",
                "protocol": "TLS SNI",
                "detectionMethod": "Wireshark TLS SNI",
            }
        )
        self.assertEqual(submitted, [])

        # Regional `scontent` shard arrives -> promotes pending `www.facebook.com`!
        prom_sig, prom_dom = confirm_live_facebook_signal("192.168.1.188", "scontent.fmnl4-1.fna.fbcdn.net", None)
        assert prom_sig is not None
        self.assertEqual(prom_sig["id"], FACEBOOK_WEB_ID)
        self.assertEqual(prom_dom, "www.facebook.com")

        # Subsequent `graph.facebook.com` TLS SNI on the same LAN client -> suppressed by 300s web dedup!
        sensor._handle_wireshark_detection(
            {
                "ip": "192.168.1.188",
                "dstIp": "157.240.1.35",
                "gameId": FACEBOOK_APP_ID,
                "gameName": "Facebook App",
                "domain": "graph.facebook.com",
                "protocol": "TLS SNI",
                "detectionMethod": "Wireshark TLS SNI",
            }
        )
        self.assertEqual(submitted, [])

        # Wildcard device block (`gameId: "*"`) on a Facebook device counts in `build_facebook_summary`
        fb_sum = build_facebook_summary(
            [{"ip": "192.168.1.188", "gameId": FACEBOOK_WEB_ID, "isActive": True, "connectedTo": "Floor 1 AP"}],
            [{"ip": "192.168.1.188", "gameId": "*", "scope": "device_throttle", "controlStatus": "active"}],
        )
        self.assertEqual(fb_sum["blockedCount"], 1)
        self.assertEqual(fb_sum["activeCount"], 0)


if __name__ == "__main__":
    unittest.main()
