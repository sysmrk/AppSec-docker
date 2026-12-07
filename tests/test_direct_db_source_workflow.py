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

    def test_distinct_output_names(self):
        self.assertNotEqual(m.CANDIDATE_RECEIPT,m.FINAL_SCAN_LABEL+".json")

    def test_full_source_inventory_binding(self):
        c={"source":"example","source_version":"1.0-1","required_binaries":[
            {"package":"example","architecture":"amd64"},{"package":"example-common","architecture":"all"}]}
        i={"example":{("1.0-1","example","1.0-1","amd64")},
           "example-common":{("1.0-1","example","1.0-1","all")},
           "other":{("2.0","other","2.0","amd64")}}
        self.assertEqual(m.verify_contract_inventory(c,i),2)
        with self.assertRaises(ValueError):
            m.verify_contract_inventory(c,{k:v for k,v in i.items() if k!="example-common"})
        with self.assertRaises(ValueError):
            m.verify_contract_inventory(c,{**i,"example-common":{("1.0-2","example","1.0-2","all")}})
