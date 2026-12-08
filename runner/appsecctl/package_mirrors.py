"""Distribution-preserving package mirror policy; not an egress firewall."""
import os
import subprocess

DEBIAN_IRAN = {
    "arvan": ("https://mirror.arvancloud.ir/debian", "https://mirror.arvancloud.ir/debian-security"),
    "mobinhost": ("https://mirror.mobinhost.com/debian", "https://mirror.mobinhost.com/debian-security"),
    "iut": ("https://repo.iut.ac.ir/repo/debian", "https://repo.iut.ac.ir/repo/debian-security"),
    "iranserver": ("https://mirror.iranserver.com/debian", "https://mirror.iranserver.com/debian-security"),
    # Debian-listed Iranian main archive; pair with the previously tested
    # domestic security endpoint, not an unverified Fama security URL.
    "famaserver-iut": ("https://mirror.famaserver.com/debian", "https://repo.iut.ac.ir/repo/debian-security"),
}
DEBIAN_GLOBAL = {
    "tuna": ("https://mirrors.tuna.tsinghua.edu.cn/debian", "https://mirrors.tuna.tsinghua.edu.cn/debian-security"),
    "debian": ("https://deb.debian.org/debian", "https://deb.debian.org/debian-security"),
}
DEBIAN = {**DEBIAN_IRAN, **DEBIAN_GLOBAL}
UBUNTU_IRAN = {
    "arvan": ("https://mirror.arvancloud.ir/ubuntu",)*2,
    "mobinhost": ("https://mirror.mobinhost.com/ubuntu",)*2,
    "iut": ("https://repo.iut.ac.ir/repo/ubuntu",)*2,
    "iranserver": ("https://mirror.iranserver.com/ubuntu",)*2,
}
UBUNTU_GLOBAL = {"ubuntu-official": ("https://archive.ubuntu.com/ubuntu", "https://security.ubuntu.com/ubuntu")}
ALPINE_IRAN = {
    "mobinhost": "https://mirror.mobinhost.com/alpine",
    "iut": "https://repo.iut.ac.ir/repo/alpine",
    "arvan": "https://mirror.arvancloud.ir/alpine",
}
ALPINE_GLOBAL = {"alpine-official":"https://dl-cdn.alpinelinux.org/alpine"}

def rpm_pair(base):
    return tuple(base+"/"+s+"/x86_64/os/" for s in ("BaseOS","AppStream"))

RPM_IRAN = {
    "rocky": {"iut":rpm_pair("https://repo.iut.ac.ir/repo/rocky-linux/9")},
    "almalinux": {
        "mobinhost":rpm_pair("https://mirror.mobinhost.com/almalinux/9"),
        "iut":rpm_pair("https://repo.iut.ac.ir/repo/almalinux/9"),
        "iranserver":rpm_pair("https://mirror.iranserver.com/almalinux/9"),
    },
}

def region():
    selected=os.getenv("APPSEC_PACKAGE_REGION","global").strip().lower()
    if selected not in ("global","iran"):
        raise ValueError("APPSEC_PACKAGE_REGION must be global or iran")
    return selected

def domestic():
    return region()=="iran"

def available_debian():
    return DEBIAN_IRAN if domestic() else DEBIAN

def effective_debian(selected):
    if not domestic():
        return list(selected)
    if any(n not in DEBIAN for n in selected):
        raise ValueError("Unknown package mirror setting")
    local=[n for n in selected if n in DEBIAN_IRAN]
    return local or (list(DEBIAN_IRAN) if selected else [])

def require_debian(name):
    if name not in available_debian():
        raise ValueError("Debian package mirror is not allowed in active region")

def ubuntu():
    return UBUNTU_IRAN if domestic() else UBUNTU_GLOBAL

def alpine():
    return ALPINE_IRAN if domestic() else ALPINE_GLOBAL

def rpm(kind,global_pair):
    if not domestic():
        return {"official":global_pair}
    if kind not in RPM_IRAN:
        raise ValueError("No verified domestic repository for "+kind+"; international package access blocked")
    return RPM_IRAN[kind]

def transport_error(exc):
    if isinstance(exc,subprocess.TimeoutExpired):
        return True
    if not isinstance(exc,subprocess.CalledProcessError):
        return False
    message=str(exc.stderr or "").lower()
    fatal=("signature","not signed","no_pubkey","expkeysig","badsig","certificate",
           "tls","ssl","expired","not valid","hash sum mismatch","checksum",
           "release file","clearsigned","unauthorized","forbidden","404","no such file",
           "not trusted","bad signature","gpg","verification")
    if any(x in message for x in fatal):
        return False
    return any(x in message for x in ("connection timed out","connection refused",
           "temporary failure resolving","could not resolve","network is unreachable",
           "could not connect","couldn't connect","operation timed out"))

class SignedIndexUnavailable(RuntimeError):
    """A backend positively identified missing initial signed index, not invalid trust."""


def try_ordered(catalog,operation):
    attempts=[]
    for name,endpoints in catalog.items():
        try:
            result=operation(name,endpoints)
        except SignedIndexUnavailable:
            attempts.append({"mirror":name,"status":"signed_index_unavailable"})
            continue
        except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as exc:
            if not transport_error(exc):
                raise
            attempts.append({"mirror":name,"status":"transport_unavailable"})
            continue
        attempts.append({"mirror":name,"status":"repository_checked"})
        return result,name,endpoints,attempts
    raise RuntimeError("All approved "+region()+" package repositories unavailable: "+", ".join(x["mirror"] for x in attempts))
