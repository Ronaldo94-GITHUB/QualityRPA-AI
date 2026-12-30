import json
from pathlib import Path
from tempfile import TemporaryDirectory
import secrets
import subprocess
import unittest
from unittest.mock import patch

from app.identity import Unavailable
from scripts.retention_inventory_reader import decode_inventory, RetentionSocketReader, ROLES


def raw(tenant="DEMO-A"):
    return {"tenant":tenant,"policy":{"version":1,"rejected_days":30,"superseded_days":60,"obsolete_days":90},
            "inventory":[{"tenant":tenant,"family":"DEMO-D-"+"1"*32,"revision":1,"record":"DEMO-R-"+"1"*32,
                          "author":"DEMO-AUTHOR","content_ref":"DEMO-C-"+"1"*32,"created_date":"2025-01-01",
                          "last_date":"2025-01-02","state":"rejeitada","version":2,"hold":"clear","hold_version":1}],
            "snapshot_complete":True,"review_authorized":False}


class InventoryReaderTests(unittest.TestCase):
    def test_exact_versioned_snapshot(self):
        data=decode_inventory("DEMO-A",json.dumps(raw()))
        self.assertEqual(data.policy.tenant,"DEMO-A")
        self.assertEqual(data.hold_versions,((data.revisions[0].record,1),))
        self.assertTrue(data.complete)

    def test_invalid_envelope(self):
        for edit in ({"snapshot_complete":False},{"review_authorized":True},{"extra":1},
                     {"tenant":"DEMO-B"},{"policy":{}},{"inventory":[]}):
            with self.subTest(edit=edit),self.assertRaises(Unavailable):
                decode_inventory("DEMO-A",json.dumps({**raw(),**edit}))

    def test_duplicate_json_key_denied(self):
        text=json.dumps(raw()).replace('"tenant": "DEMO-A"','"tenant": "DEMO-A", "tenant": "DEMO-A"',1)
        with self.assertRaises(Unavailable):
            decode_inventory("DEMO-A",text)

    def test_invalid_revision(self):
        for edit in ({"hold_version":True},{"hold_version":0},{"hold_version":-1},{"tenant":"DEMO-B"},
                     {"created_date":"20250101"},{"version":True},{"state":"unknown"}):
            d=raw()
            d["inventory"][0].update(edit)
            with self.subTest(edit=edit),self.assertRaises(Unavailable):
                decode_inventory("DEMO-A",json.dumps(d))

    def test_missing_hold_version_and_unknown(self):
        d=raw()
        d["inventory"][0].pop("hold_version")
        with self.assertRaises(Unavailable):
            decode_inventory("DEMO-A",json.dumps(d))
        d["inventory"][0].update(hold="unknown",hold_version=0)
        self.assertEqual(decode_inventory("DEMO-A",json.dumps(d)).hold_versions[0][1],0)

    def test_role_isolation_read_only_and_redaction(self):
        with TemporaryDirectory() as tmp:
            keys={role:secrets.token_urlsafe(32) for role in ROLES.values()}
            reader=RetentionSocketReader(Path(tmp),Path(tmp),keys)
            def run(args,**kw):
                self.assertEqual(kw["env"]["PGPASSWORD"],keys[ROLES["DEMO-A"]])
                self.assertIn("READ ONLY",kw["input"])
                self.assertIn("qualityrpa.tenant='DEMO-A'",kw["input"])
                self.assertIn(ROLES["DEMO-A"],args)
                self.assertNotIn("qrp_bootstrap",args)
                self.assertNotIn(keys[ROLES["DEMO-B"]],kw["env"].values())
                return subprocess.CompletedProcess(args,0,ROLES["DEMO-A"]+":on:on\n"+json.dumps(raw()),"")
            with patch("scripts.retention_inventory_reader.subprocess.run",side_effect=run) as m:
                self.assertEqual(reader.read("DEMO-A").policy.tenant,"DEMO-A")
                with self.assertRaises(Unavailable):
                    reader.read("not-a-tenant")
                self.assertEqual(m.call_count,1)
            self.assertNotIn(keys[ROLES["DEMO-A"]],repr(reader))

    def test_failed_transport_and_bad_session(self):
        with TemporaryDirectory() as tmp:
            reader=RetentionSocketReader(Path(tmp),Path(tmp),{r:secrets.token_urlsafe(32) for r in ROLES.values()})
            for result in (subprocess.CompletedProcess([],1,"","redacted"),
                           subprocess.CompletedProcess([],0,"qrp_retention_a:off:on\n"+json.dumps(raw()),""),
                           subprocess.CompletedProcess([],0,"qrp_retention_a:on:on","")):
                with patch("scripts.retention_inventory_reader.subprocess.run",return_value=result),self.assertRaises(Unavailable):
                    reader.read("DEMO-A")
