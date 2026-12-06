"""Verify an exact Debian source bundle offline before any extraction or build.

The operator must supply an independently trusted upload-signing keyring and
an expected signing fingerprint. No package installation or fix credit.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import tempfile

MAX_DSC = 1024 * 1024
MAX_FILE = 512 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~\-]{0,191}")
FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_~\-]{0,254}")
FPR = re.compile(r"(?:[A-F0-9]{40}|[A-F0-9]{64})")
SHA = re.compile(r"[a-f0-9]{64}")


def regular(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError("Unsupported file: " + path.name)
    return info.st_size


def fields(text):
    result = {}
    key = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith((" ", "\t")):
            if key is None:
                raise ValueError("Unexpected continuation")
            result[key].append(line.strip())
            continue
        match = re.fullmatch(r"([A-Za-z0-9-]+):\s*(.*)", line)
        if not match or match[1] in result:
            raise ValueError("Invalid or duplicate control field")
        key = match[1]
        result[key] = [match[2]] if match[2] else []
    return result


def manifest(text, source, version):
    if not NAME.fullmatch(source) or not VERSION.fullmatch(version):
        raise ValueError("Invalid expected source identity")
    data = fields(text)
    if data.get("Source") != [source] or data.get("Version") != [version]:
        raise ValueError("Signed source identity mismatch")
    if data.get("Format") != ["3.0 (quilt)"]:
        raise ValueError("Only Debian 3.0 quilt sources are supported")
    entries = {}
    total = 0
    prefix = source + "_" + version.split(":", 1)[-1].rsplit("-", 1)[0]
    for line in data.get("Checksums-Sha256", []):
        parts = line.split()
        if len(parts) != 3:
            raise ValueError("Invalid SHA256 entry")
        digest, length, name = parts
        if (not SHA.fullmatch(digest) or not re.fullmatch(r"[0-9]{1,10}", length)
                or not FILE.fullmatch(name) or not name.startswith(prefix)
                or name in entries or not name.endswith((".tar.gz",".tar.xz",".tar.bz2",".tar.zst",".asc"))):
            raise ValueError("Unsupported source archive entry")
        size = int(length)
        if not 0 < size <= MAX_FILE:
            raise ValueError("Archive size limit exceeded")
        total += size
        entries[name] = {"sha256":digest,"size":size}
    if (not 2 <= len(entries) <= 32 or total > MAX_TOTAL
            or not any(".orig.tar." in n for n in entries)
            or not any(".debian.tar." in n for n in entries)):
        raise ValueError("Missing or excessive source archives")
    return entries


def verify_signature(dsc, keyring, fingerprint, work):
    if not FPR.fullmatch(fingerprint):
        raise ValueError("Expected uppercase signing fingerprint")
    regular(keyring, 16 * 1024 * 1024)
    clear = work / "control"
    # Explicit keyring, empty private GnuPG home, no network/key retrieval.
    home = work / "gnupg"
    home.mkdir(mode=0o700)
    proc = subprocess.run(["gpgv","--homedir",str(home),"--keyring",str(keyring.absolute()),
                           "--status-fd","1","--output",str(clear),str(dsc.absolute())],
                          capture_output=True, timeout=30, check=True, text=True)
    signers = [line.split()[2] for line in proc.stdout.splitlines()
               if line.startswith("[GNUPG:] VALIDSIG ") and len(line.split()) >= 3]
    if signers != [fingerprint]:
        raise ValueError("Signature does not match pinned signer")
    regular(clear, MAX_DSC)
    return clear.read_text(encoding="utf-8")


def verify(dsc, keyring, fingerprint, source, version):
    dsc, keyring = Path(dsc), Path(keyring)
    regular(dsc, MAX_DSC)
    with tempfile.TemporaryDirectory(prefix="appsec-source-") as tmp:
        work = Path(tmp)
        copied = work / "source.dsc"
        with dsc.open("rb") as f:
            raw = f.read(MAX_DSC+1)
        if len(raw)>MAX_DSC:
            raise ValueError("DSC size limit exceeded")
        copied.write_bytes(raw)
        entries = manifest(verify_signature(copied,keyring,fingerprint,work),source,version)
        for name, entry in entries.items():
            path = dsc.parent / name
            if regular(path, MAX_FILE) != entry["size"]:
                raise ValueError("Archive size mismatch: " + name)
            digest = hashlib.sha256()
            size = 0
            with path.open("rb") as stream:
                for block in iter(lambda:stream.read(1024*1024), b""):
                    size += len(block)
                    if size > entry["size"]:
                        raise ValueError("Archive size changed: " + name)
                    digest.update(block)
            if size != entry["size"] or digest.hexdigest() != entry["sha256"]:
                raise ValueError("Archive SHA256 mismatch: " + name)
        return {"schema":"appsec.source-bundle-verification/v1","status":"signed_bundle_verified",
                "source":source,"version":version,"signing_fingerprint":fingerprint,
                "dsc_sha256":hashlib.sha256(raw).hexdigest(),"archives":entries,
                "archive_suite_membership_verified":False,"patch_content_verified":False,
                "binary_provenance_verified":False,"verified_fix_count":None,
                "publication_authorized":False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("dsc","keyring","fingerprint","source","version"):
        p.add_argument("--"+arg,required=True)
    a=p.parse_args()
    print(json.dumps(verify(a.dsc,a.keyring,a.fingerprint,a.source,a.version),indent=2))


if __name__=="__main__":
    main()
