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


class FacebookDetectorModuleTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_messenger_suppression()

    def tearDown(self) -> None:
        reset_messenger_suppression()

    def test_domain_matching_separates_app_web_and_excludes_messenger(self) -> None:
        self.assertEqual(match_facebook_domain("www.facebook.com")["id"], FACEBOOK_WEB_ID)
        self.assertEqual(match_facebook_domain("m.facebook.com")["id"], FACEBOOK_WEB_ID)
        self.assertEqual(match_facebook_domain("fb.watch")["id"], FACEBOOK_WEB_ID)
        self.assertEqual(match_facebook_domain("b-graph.facebook.com")["id"], FACEBOOK_APP_ID)
        self.assertEqual(match_facebook_domain("fblite.c10r.facebook.com")["id"], FACEBOOK_APP_ID)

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
        self.assertIsNotNone(s2)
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

        # 2. Real Android Facebook App (`chat-e2ee-mini` + `b-graph.facebook.com`) -> detects IMMEDIATELY on 1st b-graph hit!
        android_fb = "192.168.0.22"
        confirm_live_facebook_signal(android_fb, "chat-e2ee-mini.facebook.com", None)
        s_app, d_app = confirm_live_facebook_signal(
            android_fb, "b-graph.facebook.com", match_facebook_domain("b-graph.facebook.com")
        )
        self.assertIsNotNone(s_app)
        self.assertEqual(s_app["id"], FACEBOOK_APP_ID)
        self.assertEqual(d_app, "b-graph.facebook.com")

        # 3. Real iOS Facebook App (`graph.facebook.com` + `star.fallback.c10r.facebook.com`) -> detects immediately!
        ios_fb = "192.168.0.27"
        self.assertIsNone(
            confirm_live_facebook_signal(ios_fb, "graph.facebook.com", match_facebook_domain("graph.facebook.com"))[0]
        )
        s_ios, d_ios = confirm_live_facebook_signal(ios_fb, "star.fallback.c10r.facebook.com", None)
        self.assertIsNotNone(s_ios)
        self.assertEqual(s_ios["id"], FACEBOOK_APP_ID)
        self.assertEqual(d_ios, "graph.facebook.com")

        # 4. Real PC opening web.facebook.com OR www.facebook.com + 1 scontent shard -> detects immediately!
        web_pc_1 = "192.168.0.248"
        s_w_direct, _ = confirm_live_facebook_signal(
            web_pc_1, "web.facebook.com", match_facebook_domain("web.facebook.com")
        )
        self.assertIsNotNone(s_w_direct)
        self.assertEqual(s_w_direct["id"], FACEBOOK_WEB_ID)

        web_pc_2 = "192.168.0.249"
        self.assertIsNone(
            confirm_live_facebook_signal(web_pc_2, "www.facebook.com", match_facebook_domain("www.facebook.com"))[0]
        )
        s_w2, d_w2 = confirm_live_facebook_signal(web_pc_2, "scontent.fceb2-1.fna.fbcdn.net", None)
        self.assertIsNotNone(s_w2)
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

        # Genuine local QUIC SNI handshake on 192.168.2.81 -> must detect immediately!
        sensor._handle_wireshark_detection(
            {
                "ip": "192.168.2.81",
                "gameId": FACEBOOK_WEB_ID,
                "gameName": "Facebook Website",
                "domain": "www.facebook.com",
                "protocol": "QUIC SNI",
                "detectionMethod": "Wireshark QUIC HTTP/3",
            }
        )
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

        # 1. Mobile App WebView race: `web.facebook.com` arrives 60ms before `b-graph.facebook.com` ->
        #    coalesces to `facebook_app` and flags `facebook_web` for retraction!
        phone_ip = "192.168.0.220"
        s_web, _ = confirm_live_facebook_signal(phone_ip, "web.facebook.com", match_facebook_domain("web.facebook.com"))
        self.assertIsNotNone(s_web)
        self.assertEqual(s_web["id"], FACEBOOK_WEB_ID)
        s_app, _ = confirm_live_facebook_signal(
            phone_ip, "b-graph.facebook.com", match_facebook_domain("b-graph.facebook.com")
        )
        self.assertIsNotNone(s_app)
        self.assertEqual(s_app["id"], FACEBOOK_APP_ID)
        self.assertTrue(FacebookActivityDetector.pop_retracted_web_for_app(phone_ip))
        self.assertFalse(FacebookActivityDetector.pop_retracted_web_for_app(phone_ip))
        # Subsequent in-app WebView query (`m.facebook.com`) while App is active does NOT spawn a duplicate Web row!
        self.assertIsNone(
            confirm_live_facebook_signal(phone_ip, "m.facebook.com", match_facebook_domain("m.facebook.com"))[0]
        )

        # 2. Desktop browser opening `web.facebook.com` followed by `graph-fallback.facebook.com` + `scontent`
        #    keeps a single `facebook_web` session and does NOT spawn a duplicate `facebook_app` row!
        pc_ip = "192.168.1.100"
        s_pc_web, _ = confirm_live_facebook_signal(pc_ip, "web.facebook.com", match_facebook_domain("web.facebook.com"))
        self.assertIsNotNone(s_pc_web)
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

        # 4. Session hold (300s) + seamless 15-minute session continuity (no duplicate row churn!)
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
                # At 200s idle (< 300s Facebook hold), default `expire_stale_game_sessions()` keeps Facebook active!
                t_200 = (datetime.now(timezone.utc) - timedelta(seconds=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
                with mon._connect() as db:
                    db.execute("UPDATE game_activity_logs SET timestamp=? WHERE id=?", (t_200, sid))
                self.assertEqual(mon.expire_stale_game_sessions(), 0)

                # Once ended (e.g. after 6 minutes idle), scrolling again at minute 7 reactivates the SAME session `id`!
                t_360 = (datetime.now(timezone.utc) - timedelta(seconds=360)).strftime("%Y-%m-%dT%H:%M:%SZ")
                with mon._connect() as db:
                    db.execute("UPDATE game_activity_logs SET timestamp=? WHERE id=?", (t_360, sid))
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


if __name__ == "__main__":
    unittest.main()
