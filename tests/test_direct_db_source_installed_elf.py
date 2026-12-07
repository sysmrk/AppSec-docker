import hashlib
import io
import tarfile
import unittest
from appsecctl import source_installed_elf as m


class InstalledELFTests(unittest.TestCase):
    def tar(self,data,name="libtest.so",kind=tarfile.REGTYPE):
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w") as t:
            member=tarfile.TarInfo(name)
            member.type=kind
            member.size=len(data) if kind==tarfile.REGTYPE else 0
            t.addfile(member,io.BytesIO(data) if kind==tarfile.REGTYPE else None)
        return stream.getvalue()

    def test_regular_bytes_only(self):
        data=b"\x7fELFexample"
        expected=(hashlib.sha256(data).hexdigest(),len(data))
        m.verify_tar(self.tar(data),"usr/lib/libtest.so",expected)
        for raw in (self.tar(b"\x7fELFtamper!"),self.tar(data,"other"),
                    self.tar(b"",kind=tarfile.SYMTYPE)):
            with self.assertRaises(ValueError):
                m.verify_tar(raw,"usr/lib/libtest.so",expected)

    def test_paths_and_coverage(self):
        row={"before_elf_count":1,"baseline_elf_payload":[
             {"path":"usr/lib/a.so","sha256":"a"*64,"bytes":10}]}
        self.assertEqual(m.expected_files({"packages":[row]},"baseline"),{"usr/lib/a.so":("a"*64,10)})
        row["baseline_elf_payload"][0]["path"]="../a.so"
        with self.assertRaises(ValueError):
            m.expected_files({"packages":[row]},"baseline")
        row["baseline_elf_payload"]=[]
        with self.assertRaises(ValueError):
            m.expected_files({"packages":[row]},"baseline")

    def test_no_elf_is_not_a_verification(self):
        self.assertEqual(m.expected_files({"packages":[{"before_elf_count":0,"baseline_elf_payload":[]}]},"baseline"),{})
