"""Tests for Monitor.get_activity_day_report (the Game and Facebook detectors' Daily report)."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from tests.support import MonitorTestCase

MAC_A = "3c:22:fb:00:00:01"
MAC_B = "3c:22:fb:00:00:02"
VIP_MAC = "3c:22:fb:00:00:09"


def _local_iso(day: date, hour: int, minute: int = 0) -> str:
    """A local wall-clock time on `day`, stored the way the detector stores it (UTC, ms, 'Z')."""
    stamp = datetime(day.year, day.month, day.day, hour, minute).astimezone().astimezone(timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.000Z")


class ActivityDayReportTests(MonitorTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.monitor._skip_live_probe_in_test = True
        self.today = datetime.now().astimezone().date()
        self.day = self.today - timedelta(days=5)
        self.prev = self.day - timedelta(days=1)
        self._seq = 0

    def _log(
        self,
        *,
        started: str,
        last_seen: str,
        ip: str = "192.168.1.50",
        mac: str = MAC_A,
        name: str = "Phone A",
        game_id: str = "mobile_legends",
        game_name: str = "Mobile Legends",
        method: str = "Live DNS",
        blocked: int = 0,
    ) -> str:
        self._seq += 1
        row_id = f"row{self._seq}"
        with self.monitor._connect() as db:
            db.execute(
                """INSERT INTO game_activity_logs
                   (id, timestamp, started_at, ip, mac, device_name, game_id, game_name,
                    detection_method, is_active, is_blocked)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",
                (row_id, last_seen, started, ip, mac, name, game_id, game_name, method, blocked),
            )
        return row_id

    def test_sessions_are_clipped_to_the_local_day_and_bucketed_by_hour(self) -> None:
        crossing = self._log(started=_local_iso(self.prev, 23, 30), last_seen=_local_iso(self.day, 0, 30))
        morning = self._log(
            started=_local_iso(self.day, 10),
            last_seen=_local_iso(self.day, 10, 45),
            mac=MAC_B,
            ip="192.168.1.51",
            name="Phone B",
        )
        # Entirely on the previous day and entirely on the next day: both excluded.
        self._log(started=_local_iso(self.prev, 8), last_seen=_local_iso(self.prev, 9))
        self._log(
            started=_local_iso(self.day + timedelta(days=1), 1),
            last_seen=_local_iso(self.day + timedelta(days=1), 2),
        )

        report = self.monitor.get_activity_day_report(self.day.isoformat(), "games")

        self.assertEqual(report["day"], self.day.isoformat())
        self.assertFalse(report["isToday"])
        by_id = {s["id"]: s for s in report["sessions"]}
        self.assertEqual(set(by_id), {crossing, morning})
        self.assertEqual(by_id[crossing]["seconds"], 30 * 60)
        self.assertEqual(by_id[morning]["seconds"], 45 * 60)
        self.assertEqual(report["summary"]["seconds"], 75 * 60)
        self.assertEqual(report["hourlyMinutes"][0], 30.0)
        self.assertEqual(report["hourlyMinutes"][10], 45.0)
        self.assertEqual(sum(report["hourlyMinutes"]), 75.0)
        # The session that began yesterday is counted in hour 0, where it enters the day.
        self.assertEqual(report["hourlySessions"][0], 1)
        self.assertEqual(report["hourlySessions"][10], 1)
        self.assertIn(self.day.isoformat(), report["availableDays"])
        self.assertIn(self.prev.isoformat(), report["availableDays"])
        self.assertIn(self.today.isoformat(), report["availableDays"])

    def test_rows_without_a_start_count_as_sessions_of_unknown_length(self) -> None:
        legacy = self._log(started="", last_seen=_local_iso(self.day, 12))

        report = self.monitor.get_activity_day_report(self.day.isoformat(), "games")

        (session,) = report["sessions"]
        self.assertEqual(session["id"], legacy)
        self.assertFalse(session["durationKnown"])
        self.assertEqual(session["seconds"], 0)
        self.assertEqual(report["summary"]["sessions"], 1)
        self.assertEqual(report["summary"]["seconds"], 0)
        self.assertEqual(report["summary"]["unknownDurations"], 1)
        self.assertEqual(sum(report["hourlyMinutes"]), 0)
        self.assertEqual(report["hourlySessions"][12], 1)

    def test_games_and_facebook_are_reported_separately(self) -> None:
        game = self._log(started=_local_iso(self.day, 9), last_seen=_local_iso(self.day, 9, 30))
        fb = self._log(
            started=_local_iso(self.day, 9),
            last_seen=_local_iso(self.day, 9, 20),
            game_id="facebook_web",
            game_name="Facebook Website",
        )

        games = self.monitor.get_activity_day_report(self.day.isoformat(), "games")
        facebook = self.monitor.get_activity_day_report(self.day.isoformat(), "facebook")

        self.assertEqual([s["id"] for s in games["sessions"]], [game])
        self.assertEqual([s["id"] for s in facebook["sessions"]], [fb])
        self.assertEqual(facebook["kind"], "facebook")
        self.assertEqual(facebook["topItems"][0]["gameName"], "Facebook Website")

    def test_exempt_devices_and_hint_rows_are_left_out(self) -> None:
        kept = self._log(started=_local_iso(self.day, 14), last_seen=_local_iso(self.day, 14, 10))
        self._log(
            started=_local_iso(self.day, 14),
            last_seen=_local_iso(self.day, 15),
            mac="",
            ip="192.168.1.60",
            name="merchant (192.168.1.60)",
        )
        self.monitor.set_device_profile(VIP_MAC, {"role": "vip", "notes": "exempt_detection"})
        self._log(
            started=_local_iso(self.day, 14),
            last_seen=_local_iso(self.day, 15),
            mac=VIP_MAC,
            ip="192.168.1.61",
            name="Boss phone",
        )
        self._log(
            started=_local_iso(self.day, 14),
            last_seen=_local_iso(self.day, 15),
            method="Wireshark LAN Broadcast",
        )

        report = self.monitor.get_activity_day_report(self.day.isoformat(), "games")

        self.assertEqual([s["id"] for s in report["sessions"]], [kept])

    def test_leaderboard_groups_by_mac_and_ranks_by_time(self) -> None:
        self._log(started=_local_iso(self.day, 8), last_seen=_local_iso(self.day, 8, 10))
        self._log(
            started=_local_iso(self.day, 9),
            last_seen=_local_iso(self.day, 9, 10),
            ip="192.168.1.77",
            game_id="valorant",
            game_name="Valorant",
            blocked=1,
        )
        self._log(
            started=_local_iso(self.day, 11),
            last_seen=_local_iso(self.day, 12),
            mac=MAC_B,
            ip="192.168.1.51",
            name="Phone B",
        )

        report = self.monitor.get_activity_day_report(self.day.isoformat(), "games")

        first, second = report["leaderboard"]
        self.assertEqual(first["deviceKey"], MAC_B)
        self.assertEqual(first["seconds"], 3600)
        self.assertEqual(second["deviceKey"], MAC_A)
        self.assertEqual(second["sessions"], 2)
        self.assertEqual(second["seconds"], 1200)
        self.assertEqual(second["blocked"], 1)
        self.assertEqual(set(second["topItems"]), {"Mobile Legends", "Valorant"})
        self.assertEqual(report["summary"]["devices"], 2)
        self.assertEqual(report["summary"]["blocked"], 1)

    def test_future_days_fall_back_to_today_and_bad_input_is_rejected(self) -> None:
        future = (self.today + timedelta(days=3)).isoformat()
        report = self.monitor.get_activity_day_report(future, "games")
        self.assertEqual(report["day"], self.today.isoformat())
        self.assertTrue(report["isToday"])
        self.assertEqual(
            self.monitor.get_activity_day_report(None, "facebook")["day"], self.today.isoformat()
        )
        with self.assertRaises(ValueError):
            self.monitor.get_activity_day_report("2026-13-40", "games")
        with self.assertRaises(ValueError):
            self.monitor.get_activity_day_report(self.day.isoformat(), "tiktok")
