"""Static checks that the dashboard markup and its scripts agree on shared hooks."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

PUBLIC = Path(__file__).resolve().parent.parent / "public"


class TodayKpiCardHooksTests(unittest.TestCase):
    """The detectors' top cards are filled from the Daily report (activity-daily.js)."""

    def setUp(self) -> None:
        self.html = (PUBLIC / "index.html").read_text(encoding="utf-8")
        self.daily_js = (PUBLIC / "js" / "activity-daily.js").read_text(encoding="utf-8")

    def test_every_card_slot_is_filled_by_the_daily_report(self) -> None:
        hooks = re.findall(r'data-today-kpi="(games|facebook):([a-z-]+)"', self.html)
        self.assertTrue(hooks)
        filled = set(re.findall(r"set\('([a-z-]+)'", self.daily_js))
        for kind, slot in hooks:
            self.assertIn(slot, filled, f"{kind}:{slot} has no matching set() in activity-daily.js")
        # Both detectors show today's sessions and top device.
        for kind in ("games", "facebook"):
            for slot in ("sessions", "sessions-sub", "device", "device-sub"):
                self.assertIn((kind, slot), hooks)

    def test_detector_scripts_no_longer_write_all_time_totals_into_the_cards(self) -> None:
        for name, ids in (
            ("game-detector.js", ("gameStatTotal", "gameStatTopGame", "gameStatTopZone")),
            ("facebook-detector.js", ("fbStatTotal", "fbStatTopZone")),
        ):
            src = (PUBLIC / "js" / name).read_text(encoding="utf-8")
            for el_id in ids:
                self.assertNotIn(f"'{el_id}'", src, f"{name} still writes #{el_id}")

    def test_session_table_columns_match_row_cells(self) -> None:
        head = re.search(r"<thead><tr>(.*?)</tr></thead>", self.daily_js, re.S)
        self.assertIsNotNone(head)
        head_cols = re.findall(r'<th scope="col" class="(col-[a-z]+)"', head.group(1))
        row_cols = re.findall(r'<td class="(col-[a-z]+)"', self.daily_js)
        self.assertEqual(head_cols, row_cols)
        # Empty and loading rows span every column.
        self.assertNotIn('colspan="7"', self.daily_js)
        self.assertIn(f'colspan="{len(head_cols)}"', self.daily_js)
        # Every sortable header has a matching sort branch.
        for key in re.findall(r'data-act="sort" data-key="([a-z]+)"', self.daily_js):
            self.assertTrue(key == "start" or f"key === '{key}'" in self.daily_js, key)

    def test_daily_panels_are_mounted_for_both_detectors(self) -> None:
        self.assertIn('data-daily-kind="games"', self.html)
        self.assertIn('data-daily-kind="facebook"', self.html)


if __name__ == "__main__":
    unittest.main()
