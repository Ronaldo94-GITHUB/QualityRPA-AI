from collections import Counter
import unittest

from app.quality_document_lifecycle import _review
from scripts.ci_quality_document_capacity import (WORKERS,PROFILES,SAMPLES,MAX_ROUND_TRIP_NS,
    plan,percentile_ns,metrics)


class CapacityTests(unittest.TestCase):
    def test_workload_counts_and_unique_targets(self):
        all_tasks=[]
        for index,(profile,workers) in enumerate((p,w) for p in PROFILES for w in WORKERS):
            tasks=plan(profile,index)
            self.assertEqual(len(tasks),SAMPLES)
            self.assertEqual(Counter(t.operation for t in tasks),
                             {"doc-approve":8,"doc-reject":4,"doc-obsolete":4})
            self.assertEqual(sum(t.previous is not None for t in tasks),4)
            if profile=="two_tenants":
                self.assertEqual(Counter(t.tenant for t in tasks),{"DEMO-A":8,"DEMO-B":8})
                for tenant in ("DEMO-A","DEMO-B"):
                    self.assertEqual(Counter(t.operation for t in tasks if t.tenant==tenant),
                                     {"doc-approve":4,"doc-reject":2,"doc-obsolete":2})
            else:
                self.assertEqual({t.tenant for t in tasks},{"DEMO-A"})
            all_tasks.extend(tasks)
        self.assertEqual(len(all_tasks),128)
        self.assertEqual(len({(t.tenant,t.record) for t in all_tasks}),128)
        self.assertEqual(len({t.review.intent for t in all_tasks}),128)

    def test_all_review_bindings_are_closed_synthetic_grammar(self):
        for index,profile in enumerate(PROFILES):
            for t in plan(profile,index):
                rule=_review(t.review)
                self.assertEqual((rule[2],rule[3]),(t.state,t.to_version))
                self.assertEqual(t.review.expected_version,t.expected_version)

    def test_nearest_rank_percentiles(self):
        samples=tuple(range(1,17))
        self.assertEqual(percentile_ns(samples,50),8)
        self.assertEqual(percentile_ns(samples,95),16)
        self.assertEqual(percentile_ns(samples,99),16)
        self.assertEqual(percentile_ns(samples[::-1],50),8)

    def test_invalid_samples_denied(self):
        for samples,q in (((),50),((True,),50),((-1,),50),((1,),0),((1,),101),((1,),True)):
            with self.subTest(q=q),self.assertRaises(ValueError):
                percentile_ns(samples,q)

    def test_metrics_units(self):
        m=metrics("same_tenant",4,tuple(i*1_000_000 for i in range(1,17)),1_000_000_000)
        self.assertEqual((m["p50_ms"],m["p95_ms"],m["p99_ms"],m["ops_per_second"]),(8.0,16.0,16.0,16.0))
        self.assertEqual(m["operations"],16)

    def test_metrics_fail_closed(self):
        for profile,workers,latencies,wall in (
            ("invalid",1,(1,)*16,16),("same_tenant",True,(1,)*16,16),
            ("same_tenant",1,(1,)*15,16),("same_tenant",1,(1,)*16,0)):
            with self.assertRaises(ValueError):
                metrics(profile,workers,latencies,wall)
        for latency,wall in ((MAX_ROUND_TRIP_NS+1,MAX_ROUND_TRIP_NS+2),(2,1)):
            with self.assertRaises(RuntimeError):
                metrics("same_tenant",1,(latency,)*16,wall)

    def test_invalid_scenario(self):
        for profile,index in (("invalid",0),("same_tenant",True),("two_tenants",8)):
            with self.assertRaises(ValueError):
                plan(profile,index)


if __name__=="__main__":
    unittest.main()
