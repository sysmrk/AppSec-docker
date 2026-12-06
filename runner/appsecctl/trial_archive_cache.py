"""Ephemeral archive reuse; never broaden repository authorization or fix evidence."""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
from pathlib import Path
import shutil
import tempfile

MAX_BYTES=512*1024*1024
CURRENT=ContextVar("appsec_trial_archive_cache",default=None)


class Cache:
    def __init__(self,root,limit=MAX_BYTES):
        self.root=Path(root)
        self.limit=limit
        self.entries={}
        self.size=0
        self.hits=0
        self.saved_bytes=0
        self.downloads=0

    @staticmethod
    def key(image,release,mirror,name,update,pin):
        return (image,release,mirror,name,update["after"],pin)

    def restore(self,key,dest):
        entry=self.entries.get(key)
        if entry is None:
            return None
        path,filename,size=entry
        target=Path(dest)/filename
        if target.exists() or path.is_symlink() or not path.is_file() or path.stat().st_size!=size:
            raise ValueError("Invalid cached archive identity")
        shutil.copyfile(path,target)
        with target.open("rb") as stream:
            digest=hashlib.file_digest(stream,"sha256").hexdigest()
        if digest!=key[-1]:
            target.unlink(missing_ok=True)
            raise ValueError("Cached archive digest mismatch")
        self.hits+=1
        self.saved_bytes+=size
        return filename,digest

    def remember(self,key,path):
        path=Path(path)
        if key in self.entries:
            return
        size=path.stat().st_size
        self.downloads+=1
        if size<=0 or self.size+size>self.limit:
            return
        if path.is_symlink() or not path.is_file():
            raise ValueError("Invalid archive cache input")
        dest=self.root/str(len(self.entries))
        shutil.copyfile(path,dest)
        with dest.open("rb") as stream:
            if hashlib.file_digest(stream,"sha256").hexdigest()!=key[-1]:
                raise ValueError("Archive cache input digest mismatch")
        self.entries[key]=(dest,path.name,size)
        self.size+=size

    def metrics(self):
        return {"archive_cache_hits":self.hits,"archive_download_count":self.downloads,
                "archive_download_bytes_avoided":self.saved_bytes,"archive_cache_bytes":self.size,
                "archive_cache_limit_bytes":self.limit}


@contextmanager
def session():
    # Never persist caches across jobs, image identities, or trust policies.
    with tempfile.TemporaryDirectory(prefix="appsec-trial-archives-") as directory:
        cache=Cache(directory)
        token=CURRENT.set(cache)
        try:
            yield cache
        finally:
            CURRENT.reset(token)
