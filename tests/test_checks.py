"""Pass criteria: every planted problem is found with the expected severity, no decoy is reported,
and the safe tree has no 高 or 中 finding. Run (in guest-checker/): python3 -m unittest discover -s tests -t ."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from guestcheck import checks, model
from guestcheck.__main__ import main
from tests import build_fixtures

# (check id, severity, substring of target) for every planted problem
PLANTED = [
    ("G01", "高", "Portal Profile"),
    ("G10", "高", "Portal Profile"),
    ("G02", "情報", "Contact"),
    ("G02", "情報", "Case"),
    ("G03", "情報", "Account"),
    ("G04", "高", "All_Events_For_Guests"),
    ("G04", "中", "All_Accounts_Name_Not_Blank"),
    ("G04", "中", "Accounts_Name_Or_Public"),
    ("G04", "情報", "Accounts_Name_And_Public"),
    ("G04", "情報", "Accounts_With_Description"),
    ("G05", "中", "Portal Profile"),
    ("G06", "高", "PortalController"),
    ("G06", "中", "HelperNoSharing"),
    ("G07", "中", "Guest_Update_Flow"),
    ("G07", "高", "Guest_Edit_By_Id_Flow"),
    ("G07", "中", "Guest_Fixed_Target_Flow"),
    ("G07", "中", "Guest_With_Sharing_Flow"),
    ("G08", "中", "Portal"),
    ("G08", "情報", "Portal"),
    ("G09", "情報", "enableCommunityUserVisibility"),
    ("G09", "情報", "enablePortalUserVisibility"),
]
DECOYS = ["Admin", "SafeController", "NotGranted", "Guest_Default_Flow", "Event__c / Portal", "LastName", "Account.Phone",
          "Line__c", "enableSecureGuestAccess"]


class GuestCheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        build_fixtures.build_unsafe(os.path.join(cls.tmp.name, "unsafe"))
        build_fixtures.build_safe(os.path.join(cls.tmp.name, "safe"))
        cls.unsafe = checks.run(model.load(os.path.join(cls.tmp.name, "unsafe")))
        build_fixtures.build_no_guest(os.path.join(cls.tmp.name, "no_guest"))
        cls.safe = checks.run(model.load(os.path.join(cls.tmp.name, "safe")))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_planted_problem_found(self):
        for cid, sev, target in PLANTED:
            with self.subTest(check=cid, target=target):
                self.assertTrue(any(f.check_id == cid and f.severity == sev and target in f.target for f in self.unsafe),
                                f"missed {cid} {sev} {target}")

    def test_no_unexpected_findings(self):
        self.assertEqual(len(self.unsafe), len(PLANTED), [(f.check_id, f.severity, f.target) for f in self.unsafe])

    def test_decoys_not_reported(self):
        for d in DECOYS:
            with self.subTest(decoy=d):
                self.assertFalse(any(d in f.target or d in f.detail for f in self.unsafe), d)

    def test_api_47_note_only_on_site_user_visibility(self):
        # Metadata API docs tie the API 47.0 guest note to enableCommunityUserVisibility only
        g09 = {f.target: f.detail for f in self.unsafe if f.check_id == "G09"}
        self.assertIn("47.0", g09["enableCommunityUserVisibility"])
        self.assertNotIn("47.0", g09["enablePortalUserVisibility"])

    def test_safe_tree_has_no_high_or_medium(self):
        self.assertEqual([f for f in self.safe if f.severity in ("高", "中")], [])

    def test_exit_codes(self):
        out = os.path.join(self.tmp.name, "r.md")
        self.assertEqual(main([os.path.join(self.tmp.name, "unsafe"), "-o", out]), 2)
        self.assertEqual(main([os.path.join(self.tmp.name, "safe"), "-o", out]), 0)
        with open(out, encoding="utf-8") as fh:
            self.assertIn("安全であることの保証ではありません", fh.read())

    def test_incomplete_check_exits_3_and_says_so(self):
        src = os.path.join(self.tmp.name, "no_guest")
        out = os.path.join(self.tmp.name, "incomplete.md")
        self.assertEqual(main([src, "-o", out]), 3)
        with open(out, encoding="utf-8") as fh:
            self.assertIn("点検できませんでした", fh.read())
        self.assertEqual(main([src, "--json", "-o", out]), 3)
        with open(out, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["status"], "incomplete")
        self.assertIn("点検できませんでした", data["message"])

    def test_json_ok_status(self):
        out = os.path.join(self.tmp.name, "ok.json")
        self.assertEqual(main([os.path.join(self.tmp.name, "safe"), "--json", "-o", out]), 0)
        with open(out, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["status"], "ok")
        self.assertIsInstance(data["findings"], list)

    def test_manual_check_says_public_api_is_not_judged(self):
        self.assertTrue(any("公開API" in c and "自動判定していません" in c for c in checks.MANUAL_CHECKS))


NAME_NOT_BLANK = ("Name", "notEqual", "")
PUBLIC = ("Public__c", "equals", "True")


class MatchesEveryRecordTest(unittest.TestCase):
    def check(self, items, boolean_filter, expected):
        with self.subTest(items=items, boolean_filter=boolean_filter):
            self.assertEqual(checks.matches_every_record(items, boolean_filter), expected)

    def test_rules(self):
        self.check([], "", True)                                     # no criteria
        self.check([NAME_NOT_BLANK], "", True)                       # always-set field is never blank
        self.check([("Name", "notEqual", "x")], "", False)           # compares with a real value
        self.check([("Description", "notEqual", "")], "", False)     # optional field can be blank
        self.check([NAME_NOT_BLANK, PUBLIC], "", False)              # implicit AND narrows
        self.check([NAME_NOT_BLANK, PUBLIC], "1 OR 2", True)
        self.check([NAME_NOT_BLANK, PUBLIC], "1 AND 2", False)
        self.check([NAME_NOT_BLANK, PUBLIC, PUBLIC], "(1 OR 2) AND 3", False)
        self.check([NAME_NOT_BLANK, PUBLIC, PUBLIC], "1 OR (2 AND 3)", True)
        self.check([NAME_NOT_BLANK, PUBLIC], "NOT 1 OR 2", False)

    def test_malformed_filter_is_not_treated_as_broad(self):
        self.check([NAME_NOT_BLANK, PUBLIC], "1 OR", False)
        self.check([NAME_NOT_BLANK, PUBLIC], "(1 OR 2", False)
        self.check([NAME_NOT_BLANK, PUBLIC], "1 OR 9", False)


if __name__ == "__main__":
    unittest.main()
