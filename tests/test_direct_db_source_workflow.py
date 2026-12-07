import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("workflow",Path(__file__).resolve().parents[1]/"scripts/source-workflow.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SourceWorkflowTests(unittest.TestCase):
    def test_scoped_counts(self):
        r={"raw_report":{"Results":[{"Vulnerabilities":[{"Severity":"HIGH"},{"Severity":"CRITICAL"}]},
                                     {"Vulnerabilities":[{"Severity":"HIGH"}]}]}}
        self.assertEqual(m.counts(r),{"HIGH":2,"CRITICAL":1,"total":3})
        r["raw_report"]["Results"][0]["Vulnerabilities"].append({"Severity":"MEDIUM"})
        with self.assertRaises(ValueError):
            m.counts(r)
