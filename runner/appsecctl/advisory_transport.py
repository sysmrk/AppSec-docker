"""Bounded public HTTPS advisory transport, using the trusted runner image."""
import os
import re
import socket
import subprocess
from uuid import uuid4

from . import apt_optimization as apt

URLS=frozenset(("https://security-tracker.debian.org/tracker/data/json",
                "https://curl.se/docs/vuln.json",
                "https://nginx.org/en/security_advisories.html"))


def fetch(url,path,*,max_bytes,connect_timeout,max_time):
    cna_url=re.fullmatch(r"https://cveawg\.mitre\.org/api/cve/CVE-[0-9]{4}-[0-9]{4,12}",url)
    source_url=re.fullmatch(r"https://sources\.debian\.org/api/src/[a-z0-9][a-z0-9+.-]{0,127}/",url)
    if (url not in URLS and not cna_url and not source_url) or not 0<max_bytes<=128*1024*1024 or not 0<connect_timeout<=max_time<=120:
        raise ValueError("Unapproved advisory source or transfer limits")
    args=["curl","--disable","--fail","--silent","--show-error","--proto","=https",
          "--connect-timeout",str(connect_timeout),"--max-time",str(max_time),
          "--max-filesize",str(max_bytes)]
    network=apt.package_network()
    if network=="bridge":
        subprocess.run(args+["--output",str(path),url],check=True,timeout=max_time+5,
                       stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        return
    # Resolve this actual worker's immutable image, never a user-supplied target.
    # No socket, host files, credentials, or volumes are mounted in the helper.
    hostname=socket.gethostname()
    if not re.fullmatch(r"[a-f0-9]{12,64}",hostname):
        raise ValueError("Cannot establish trusted worker container identity")
    identity=apt.run(["docker","inspect","--type","container","--format",
                      "{{.Id}} {{.Image}}",hostname],30).strip().split()
    if len(identity)!=2 or not identity[0].startswith(hostname) or not re.fullmatch(r"sha256:[a-f0-9]{64}",identity[1]):
        raise ValueError("Cannot establish trusted worker image identity")
    name="appsec-advisory-"+uuid4().hex
    cmd=["docker","run","--rm","--pull=never","--name",name,"--network",network,
         "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true",
         "--user","65534:65534","--pids-limit","32","--memory","256m",
         "--entrypoint","curl",identity[1],*args[1:],url]
    try:
        with path.open("wb") as stream:
            subprocess.run(cmd,check=True,timeout=max_time+10,stdout=stream,stderr=subprocess.PIPE)
        if path.stat().st_size>max_bytes:
            raise ValueError("Advisory response exceeds size limit")
    finally:
        subprocess.run(["docker","rm","-f",name],check=False,timeout=15,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
