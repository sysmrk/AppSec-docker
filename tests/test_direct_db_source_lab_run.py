import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

spec=importlib.util.spec_from_file_location("lab",Path(__file__).resolve().parents[1]/"scripts/source-lab-run.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SourceLabRunTests(unittest.TestCase):
    def test_worklist_selection_pins_cves_and_contract(self):
        c={"source":"example","target_image_id":"sha256:"+"a"*64,"source_version":"1"}
        row={"source":"example","status":"awaiting_reviewed_lab_inputs","contract":c,
             "contract_sha256":m.json_hash(c),"advisories":["CVE-2024-12345"],
             "findings":[{"cve":"CVE-2024-12345"}]}
        data={"schema":"appsec.source-worklist/v1","status":"observed","execution_authorized":False,
              "publication_authorized":False,"target_image_id":c["target_image_id"],"entries":[row]}
        a=SimpleNamespace(worklist=Path("worklist.json"),source="example")
        helper={"read_json":lambda *args:data}
        gate={"validate":lambda raw,*args:raw}
        self.assertEqual(m.choose(a,helper,gate),(c,["CVE-2024-12345"]))
        row["contract_sha256"]="wrong"
        with self.assertRaises(ValueError):
            m.choose(a,helper,gate)

    def test_copy_rejects_symlinks_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"file").write_bytes(b"123")
            (root/"symlink").symlink_to(root/"file")
            for name,limit in (("symlink",10),("file",2)):
                with self.assertRaises(ValueError):
                    m.copy_regular(root/name,root/"out",limit)
            m.copy_regular(root/"file",root/"out",10)
            self.assertEqual((root/"out").read_bytes(),b"123")
