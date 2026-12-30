from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import json
import unittest

from scripts.ci_quality_evidence import (
    MATRIX,PHASES,EvidenceError,PhaseEvidence,load_matrix,expected_lines,
    verify_phase,consolidate,run_gate
)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.spec,self.digest=load_matrix()
        self.head="a"*40

    def output(self,phase,lines=None):
        return ("\n".join(expected_lines(phase,self.spec) if lines is None else lines)+"\n").encode("ascii")

    def verify(self,phase="D4",lines=None,code=0,stderr=b""):
        return verify_phase(phase,self.spec,self.output(phase,lines),code,stderr)

    def test_inventory_exact(self):
        self.assertEqual(sum(len(p["cases"]) for p in self.spec.values()),201)
        self.assertEqual([len(p["cases"]) for p in self.spec.values()],[45,15,24,29,22,35,31])

    def test_complete_phase(self):
        result=self.verify()
        self.assertEqual((result.phase,result.cases),("D4",31))
        self.assertEqual(len(result.digest),64)

    def test_missing_case_denied(self):
        with self.assertRaises(EvidenceError):
            self.verify(lines=expected_lines("D4",self.spec)[1:])

    def test_duplicate_case_denied(self):
        lines=expected_lines("D4",self.spec)
        with self.assertRaises(EvidenceError):
            self.verify(lines=[lines[0],*lines])

    def test_wrong_result_denied(self):
        lines=expected_lines("D4",self.spec)
        lines[0]=lines[0].replace("PASS","FAIL")
        with self.assertRaises(EvidenceError):
            self.verify(lines=lines)

    def test_wrong_total_denied(self):
        lines=expected_lines("D4",self.spec)
        lines[-4]="IND32D4_CASES=32"
        with self.assertRaises(EvidenceError):
            self.verify(lines=lines)

    def test_cleanup_or_gate_missing_denied(self):
        for index in (-3,-2,-1):
            lines=expected_lines("D4",self.spec)
            del lines[index]
            with self.subTest(index=index),self.assertRaises(EvidenceError):
                self.verify(lines=lines)

    def test_out_of_order_denied(self):
        lines=expected_lines("D4",self.spec)
        lines[0],lines[1]=lines[1],lines[0]
        with self.assertRaises(EvidenceError):
            self.verify(lines=lines)

    def test_nonzero_exit_or_stderr_denied(self):
        for code,stderr in ((1,b""),(0,b"unexpected confidential text")):
            with self.assertRaises(EvidenceError) as exc:
                self.verify(code=code,stderr=stderr)
            self.assertNotIn("confidential",str(exc.exception))

    def test_unknown_output_denied(self):
        with self.assertRaises(EvidenceError):
            self.verify(lines=[*expected_lines("D4",self.spec),"UNEXPECTED=PASS"])

    def test_invalid_encoding_denied(self):
        with self.assertRaises(EvidenceError):
            verify_phase("D4",self.spec,b"\xff",0,b"")

    def test_wrong_commit_or_missing_phase_denied(self):
        results=[self.verify(p) for p in PHASES]
        for phases,head in ((results[:-1],self.head),(results,"bad"),(results[::-1],self.head)):
            with self.assertRaises(EvidenceError):
                consolidate(phases,self.digest,head)

    def test_frozen_manifest_rejects_duplicate(self):
        raw=json.loads(MATRIX.read_text())
        raw["phases"]["D4"]["cases"][0]=raw["phases"]["D4"]["cases"][1]
        with TemporaryDirectory() as t:
            p=Path(t)/"bad.json"
            p.write_text(json.dumps(raw))
            with self.assertRaises(EvidenceError):
                load_matrix(p)

    def test_orchestrator_fixed_modules_and_report(self):
        modules={v[0]:p for p,v in PHASES.items()}
        calls=[]
        def runner(args,**kwargs):
            calls.append(args[2])
            return SimpleNamespace(stdout=self.output(modules[args[2]]),stderr=b"",returncode=0)
        from unittest.mock import patch
        with patch("builtins.print"):
            result=run_gate(self.head,runner=runner)
        self.assertEqual(calls,list(modules))
        self.assertEqual(result["distinct_lab_cases"],201)
        self.assertEqual(result["staging"],"BLOCKED")
        self.assertEqual(result["production"],"BLOCKED")

    def test_failing_phase_stops_following_labs(self):
        calls=[]
        def runner(args,**kwargs):
            calls.append(args[2])
            return SimpleNamespace(stdout=b"bad",stderr=b"",returncode=1)
        from unittest.mock import patch
        with patch("builtins.print"),self.assertRaises(EvidenceError):
            run_gate(self.head,runner=runner)
        self.assertEqual(calls,[PHASES["B"][0]])


if __name__=="__main__":
    unittest.main()
