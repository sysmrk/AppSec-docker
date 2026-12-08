#!/usr/bin/env python3
"""Explicitly provision Alpine 3.24 x86_64 trust from pinned official aports keys.

No network, target-image keys, trust bypass, or replacement of operator policy.
Source: https://github.com/alpinelinux/aports/tree/dcaaa10167bca1c72810868b3205f6a792034136/main/alpine-keys
"""
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
PINS={
    "4a6a0840": "2d4064cbe09ff958493ec86bcb925af9b7517825d1d9d8d00f2986201ad5952f986fea83d1e2c177e92130700bafa8c0bff61411b3cdb59a41e460ed719580a6",
    "5261cecb": "721134f289ab1e7dde9158359906017daee40983199fe55f28206c8cdc46b8fcf177a36f270ce374b0eba5dbe01f68cbb3e385ae78a54bb0a2ed1e83a4d820a5",
    "6165ee59": "8b9c2208c904c9f34d9d01d3d68b224208530e684265df214deb8c9e6b4b19633aa48a405e673249c9e93a8ee194a336e951cd82a4e27e5e66e85fdc5e0d495e"
}

def main():
    bundle=ROOT/"docs/v4/alpine-3.24-official-keys"
    target=ROOT/"fix-discovery-cache"
    dest=target/"alpine-3.24-keys"
    manifest=target/"alpine-3.24-keys.json"
    if target.is_symlink() or dest.exists() or dest.is_symlink() or manifest.exists() or manifest.is_symlink():
        raise SystemExit("Refusing to replace an existing policy or follow symlinks. Review existing files.")
    data={}
    for suffix,expected in PINS.items():
        name="alpine-devel@lists.alpinelinux.org-"+suffix+".rsa.pub"
        raw=(bundle/name).read_bytes()
        if hashlib.sha512(raw).hexdigest()!=expected:
            raise SystemExit("Pinned Alpine aports SHA512 mismatch: "+name)
        data[name]=raw
    target.mkdir(exist_ok=True)
    dest.mkdir(mode=0o755)
    try:
        for name,raw in data.items():
            with (dest/name).open("xb") as f:
                f.write(raw)
            (dest/name).chmod(0o644)
        with manifest.open("x",encoding="utf-8") as f:
            json.dump({"schema":"appsec.alpine-keys/v1","release":"3.24",
                       "keys":{n:hashlib.sha256(raw).hexdigest() for n,raw in data.items()}},f,indent=2)
            f.write("\n")
        manifest.chmod(0o644)
    except OSError:
        raise SystemExit("Provisioning incomplete; inspect files before retrying")
    print("Installed independently pinned Alpine 3.24 x86_64 key policy:",manifest)

if __name__=="__main__":
    main()
