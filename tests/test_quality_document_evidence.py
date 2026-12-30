from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import json
import os
import unittest
from unittest.mock import patch

from scripts.ci_quality_document_evidence import (MATRIX,PHASES,SOURCES,EvidenceError,load_matrix,expected_lines,
    verify_phase,source_hashes,consolidate,run_gate,child_env)


class DocumentEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.spec,self.digest=load_matrix()
        self.head="a"*40
        self.sources={name:"b"*64 for name in SOURCES}

    def output(self,phase,lines=None):
        return ("\n".join(expected_lines(phase,self.spec) if lines is None else lines)+"\n").encode("ascii")

    def verify(self,phase="D2",lines=None,code=0,stderr=b""):
        return verify_phase(phase,self.spec,self.output(phase,lines),code,stderr)

    def test_inventory(self):
        self.assertEqual([len(self.spec[p]["cases"]) for p in PHASES],[v[2] for v in PHASES.values()])
        self.assertEqual(len(source_hashes()),len(SOURCES))

    def test_each_complete_phase(self):
        for phase,row in PHASES.items():
            with self.subTest(phase=phase):
                result=self.verify(phase)
                self.assertEqual(result.cases,row[2])
                self.assertEqual(len(result.stdout_sha256),64)

    def test_missing_duplicate_or_reordered_denied(self):
        lines=expected_lines("D2",self.spec)
        for broken in (lines[1:],[lines[0],*lines],[lines[1],lines[0],*lines[2:]]):
            with self.assertRaises(EvidenceError):
                self.verify(lines=broken)

    def test_wrong_count_or_missing_cleanup_or_blocker_denied(self):
        for index in (-4,-3,-2,-1):
            lines=expected_lines("D2",self.spec)
            del lines[index]
            with self.subTest(index=index),self.assertRaises(EvidenceError):
                self.verify(lines=lines)

    def test_failure_stderr_or_extra_output_denied(self):
        for code,stderr in ((1,b""),(0,b"private fixture")):
            with self.assertRaises(EvidenceError) as exc:
                self.verify(code=code,stderr=stderr)
            self.assertNotIn("private",str(exc.exception))
        with self.assertRaises(EvidenceError):
            self.verify(lines=[*expected_lines("D2",self.spec),"UNEXPECTED=PASS"])

    def test_invalid_encoding_or_line_ending_denied(self):
        for output in (b"\xff",self.output("D2").replace(b"\n",b"\r\n"),self.output("D2")[:-1]):
            with self.assertRaises(EvidenceError):
                verify_phase("D2",self.spec,output,0,b"")

    def test_manifest_duplicate_denied(self):
        data=json.loads(MATRIX.read_text())
        data["phases"]["D2"]["cases"][0]=data["phases"]["D2"]["cases"][1]
        with TemporaryDirectory() as t:
            p=Path(t)/"bad.json"
            p.write_text(json.dumps(data))
            with self.assertRaises(EvidenceError):
                load_matrix(p)

    def test_missing_phases_or_source_identity_denied(self):
        results=[self.verify(p) for p in PHASES]
        for phases,head,sources in ((results[:-1],self.head,self.sources),(results,"invalid",self.sources),
                                   (results[::-1],self.head,self.sources),(results,self.head,{})):
            with self.assertRaises(EvidenceError):
                consolidate(phases,self.digest,head,sources)

    def test_orchestrator_fixed_modules_and_report(self):
        modules={v[0]:p for p,v in PHASES.items()}
        calls=[]
        def runner(args,**kw):
            calls.append(args[2])
            self.assertTrue(kw["close_fds"])
            self.assertNotIn("DATABASE_URL",kw["env"])
            return SimpleNamespace(stdout=self.output(modules[args[2]]),stderr=b"",returncode=0)
        with patch("builtins.print"):
            result=run_gate(self.head,runner=runner)
        self.assertEqual(calls,list(modules))
        self.assertEqual(result["distinct_document_lab_cases"],sum(v[2] for v in PHASES.values()))
        self.assertEqual(result["staging"],"BLOCKED")
        self.assertEqual(result["production"],"BLOCKED")
        self.assertFalse(result["operational_certification"])
        self.assertFalse(result["os_isolation_certified"])

    def test_failing_phase_prevents_later_labs(self):
        calls=[]
        def runner(args,**kw):
            calls.append(args[2])
            return SimpleNamespace(stdout=b"bad",stderr=b"",returncode=1)
        with patch("builtins.print"),self.assertRaises(EvidenceError):
            run_gate(self.head,runner=runner)
        self.assertEqual(calls,[PHASES["B1"][0]])

    def test_source_change_invalidates_gate(self):
        modules={v[0]:p for p,v in PHASES.items()}
        def runner(args,**kw):
            return SimpleNamespace(stdout=self.output(modules[args[2]]),stderr=b"",returncode=0)
        changed={**self.sources,SOURCES[0]:"c"*64}
        with patch("builtins.print"),patch("scripts.ci_quality_document_evidence.source_hashes",side_effect=[self.sources,changed]),self.assertRaises(EvidenceError):
            run_gate(self.head,runner=runner)

    def test_deployment_environment_excluded(self):
        with patch.dict(os.environ,{"DATABASE_URL":"synthetic-secret","PGPASSWORD":"synthetic-secret","API_KEY":"synthetic-secret"}):
            env=child_env()
        for key in ("DATABASE_URL","PGPASSWORD","API_KEY"):
            self.assertNotIn(key,env)


if __name__=="__main__":
    unittest.main()
