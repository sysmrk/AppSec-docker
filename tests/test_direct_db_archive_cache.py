import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from appsecctl import trial_archive_cache as ac, backport_trial as trial, apt_provenance


class ArchiveCacheTests(unittest.TestCase):
    def test_repeated_cumulative_trial_downloads_only_missing_pins(self):
        payloads={"curl":b"curl package bytes","openssl":b"openssl package bytes"}
        pins={n:hashlib.sha256(v).hexdigest() for n,v in payloads.items()}
        updates={n:{"before":"1","after":"2"} for n in payloads}
        calls=[]
        def download(image,mirror,group,directory,**kwargs):
            calls.append((mirror,sorted(group)))
            result={}
            for n in group:
                filename=n+".deb"
                (directory/filename).write_bytes(payloads[n])
                result[filename]=pins[n]
            return result
        def manifest(directory,group,hashes,run,required):
            assert set(hashes)=={n+".deb" for n in group}
            for n in group:
                assert hashlib.sha256((directory/(n+".deb")).read_bytes()).hexdigest()==required[n]
            return {n:{"archive_filename":n+".deb"} for n in group}
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            with ac.session() as cache,patch.dict("os.environ",{"APPSEC_PACKAGE_REGION":"iran"}),patch.object(trial.job_watch,"checkpoint"),patch.object(trial.native_apt,"download",side_effect=download),patch.object(apt_provenance,"archive_manifest",side_effect=manifest):
                first=root/"first";first.mkdir()
                second=root/"second";second.mkdir()
                trial.download_pinned_groups("image",{"curl":updates["curl"]},first,release="bookworm",origins={"curl":"iut"},pins={"curl":pins["curl"]},authorized=["iut"])
                trial.download_pinned_groups("image",updates,second,release="bookworm",origins={n:"iut" for n in updates},pins=pins,authorized=["iut"])
                self.assertEqual(calls,[("iut",["curl"]),("iut",["openssl"])])
                self.assertEqual(cache.metrics()["archive_cache_hits"],1)
                self.assertEqual(cache.metrics()["archive_download_bytes_avoided"],len(payloads["curl"]))
                self.assertEqual(cache.metrics()["archive_download_count"],2)
                self.assertEqual((second/"curl.deb").read_bytes(),payloads["curl"])
                with self.assertRaises(RuntimeError):
                    trial.download_pinned_groups("image",updates,second,release="bookworm",origins={n:"iut" for n in updates},pins=pins,authorized=["arvan"])
                cache_dir=cache.root
            self.assertFalse(cache_dir.exists())
            self.assertIsNone(ac.CURRENT.get())

    def test_cache_key_binds_origin_release_image_version_and_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            src=root/"curl.deb";src.write_bytes(b"archive")
            out=root/"out";out.mkdir()
            cache=ac.Cache(root)
            pin=hashlib.sha256(b"archive").hexdigest()
            key=cache.key("image","bookworm","iut","curl",{"after":"2"},pin)
            cache.remember(key,src)
            for i,replacement in ((0,"other-image"),(1,"trixie"),(2,"arvan"),(3,"libcurl"),(4,"3"),(5,"a"*64)):
                changed=list(key);changed[i]=replacement
                self.assertIsNone(cache.restore(tuple(changed),out))
            self.assertEqual(cache.restore(key,out),("curl.deb",pin))

    def test_tampered_archive_fails_closed_and_size_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            src=root/"test.deb";src.write_bytes(b"123")
            out=root/"out";out.mkdir()
            key=ac.Cache.key("image","bookworm","iut","test",{"after":"2"},hashlib.sha256(b"123").hexdigest())
            small=ac.Cache(root,limit=2)
            small.remember(key,src)
            self.assertIsNone(small.restore(key,out))
            cache=ac.Cache(root,limit=3)
            cache.remember(key,src)
            cache.entries[key][0].write_bytes(b"456")
            with self.assertRaisesRegex(ValueError,"digest mismatch"):
                cache.restore(key,out)
            self.assertFalse((out/"test.deb").exists())

    def test_session_cleanup_on_exception(self):
        with self.assertRaises(ValueError):
            with ac.session() as cache:
                path=cache.root
                raise ValueError("test")
        self.assertFalse(path.exists())
        self.assertIsNone(ac.CURRENT.get())
