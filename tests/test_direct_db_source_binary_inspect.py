import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("inspector",Path(__file__).resolve().parents[1]/"scripts/source-binary-inspect.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SourceBinaryInspectionTests(unittest.TestCase):
    def elf(self):
        return {"class":"ELF64","data":"little endian","machine":"x86-64","type":"DYN",
                "soname":"libexample.so.1","needed":["libc.so.6"],"exports":["foo@@V1","bar"]}

    def test_clean_is_not_abi_proof(self):
        r=m.compare({"lib.so":self.elf()},{"lib.so":self.elf()})
        self.assertEqual(r["status"],"no_checked_elf_regression")
        self.assertFalse(r["abi_compatibility_proven"])

    def test_removed_symbol_new_needed_and_soname(self):
        old=self.elf()
        new={**old,"exports":["foo@@V1"],"needed":["libc.so.6","libother.so.1"],"soname":"libexample.so.2"}
        r=m.compare({"lib.so":old},{"lib.so":new})
        self.assertEqual({i["reason"] for i in r["issues"]},
                         {"soname_changed","exported_symbols_removed","new_needed_libraries"})

    def test_removed_elf(self):
        self.assertEqual(m.compare({"bin":self.elf()}, {})["issues"][0]["reason"],"elf_path_removed")
