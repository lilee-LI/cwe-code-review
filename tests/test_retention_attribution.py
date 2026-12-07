import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"workbench/rsi"))
from retention_attribution import trace_reference


class AttributionTests(unittest.TestCase):
    def test_same_candidate_can_change_its_claim(self):
        args = ({"a":[1]}, {"a":[2]}, {"a":"CONFIRMED_STATIC"}, {"a"}, {"a"}, {})
        self.assertEqual(trace_reference(1,*args)["stage"], "no_matching_confirmation")
        self.assertEqual(trace_reference(2,*args)["stage"], "published_first")
        self.assertEqual(trace_reference(3,*args)["stage"], "not_discovered")

    def test_missing_run_and_patch_failure_are_distinct(self):
        self.assertEqual(trace_reference(1,{}, {}, {}, [], [], {}, [("p1","discovery")])["stage"], "discovery_incomplete")
        self.assertEqual(trace_reference(1,{"x":[1]}, {}, {}, [], [], {})["stage"], "adjudication_unavailable")
        args=({"x":[1]},{"x":[1]},{"x":"CONFIRMED_STATIC"},[])
        self.assertEqual(trace_reference(1,*args,[],{"x":["patch mismatch"]})["host_reasons"], {"x":["patch mismatch"]})
        self.assertEqual(trace_reference(1,*args,["x"],{})["stage"], "published_after_patch_repair")
        with self.assertRaises(ValueError):
            trace_reference(1,{}, {}, {}, ["lost"], [], {})
