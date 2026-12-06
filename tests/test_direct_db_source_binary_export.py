import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("exporter",Path(__file__).resolve().parents[1]/"scripts/source-binary-export.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SourceBinaryExportTests(unittest.TestCase):
    def fixture(self):
        c={"target_image_id":"sha256:"+"a"*64,"architecture":"amd64","source":"example",
           "source_version":"1.0-1","required_binaries":[{"package":"example","architecture":"all"}]}
        row={"package":"example","architecture":"all","source":"example","version":"1.0-1+appsec1",
             "file":"example_1.0-1+appsec1_all.deb","bytes":3,"sha256":hashlib.sha256(b"abc").hexdigest()}
        r={"status":"disposable_build_completed","verified_fix_count":None,"publication_authorized":False,
           "build":{"status":"built","target_image_id":c["target_image_id"],"architecture":"amd64",
                    "local_version":row["version"],"required_output_coverage":{"status":"complete"},"binaries":[row]}}
        return c,r,row

    def test_roundtrip_and_tampering(self):
        c,r,row=self.fixture()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/row["file"]).write_bytes(b"abc")
            stream=io.BytesIO()
            m.emit(stream,r,c,root)
            out=root/"out";out.mkdir()
            stream.seek(0)
            receipt=m.receive(stream.read,c,out)
            self.assertEqual(receipt["status"],"transport_integrity_verified")
            self.assertFalse(receipt["installation_authorized"])
            self.assertEqual((out/row["file"]).read_bytes(),b"abc")
            for n,payload in enumerate((stream.getvalue()[:-1]+b"x",stream.getvalue()[:-1],stream.getvalue()+b"x")):
                bad=root/str(n);bad.mkdir()
                with self.assertRaises(ValueError):
                    m.receive(io.BytesIO(payload).read,c,bad)

    def test_reject_paths_and_incomplete_required_set(self):
        c,r,row=self.fixture()
        row["file"]="../escape.deb"
        with self.assertRaises(ValueError):
            m.manifest(r,c)
        c,r,row=self.fixture()
        c["required_binaries"].append({"package":"other","architecture":"all"})
        with self.assertRaises(ValueError):
            m.manifest(r,c)
