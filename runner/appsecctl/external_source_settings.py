"""Admin activation of host-approved policy; API cannot modify trust roots."""
import hashlib
import json
import os
from psycopg.types.json import Jsonb
from . import approved_binaries as ab, db

class Conflict(ValueError):
    pass

def host_policy(root=None):
    root=ab.ROOT if root is None else root
    path=root/"approved-binaries.json"
    try:
        data=ab.read_bounded(path,64*1024)
        rows=ab.validate(json.loads(data))
    except (ValueError,TypeError,OSError):
        return {"status":"not_configured_or_invalid","policy_sha256":None,"repositories":[]}
    items=[]
    for row in rows:
        key_ok=False
        advisory_ok=False
        try:
            key=ab.read_bounded(root/(row["id"]+".gpg"),1024*1024)
            key_ok=hashlib.sha256(key).hexdigest()==row["keyring_sha256"]
        except (OSError,ValueError):
            pass
        if "advisory_sha256" in row:
            try:
                claims=ab.advisories(ab.read_bounded(root/(row["id"]+".advisories.json"),1024*1024),row)
                advisory_ok=bool(claims)
            except (OSError,ValueError,TypeError):
                pass
        items.append({"id":row["id"],"url":row["url"],"suite":row["suite"],
                      "component":row["component"],"packages":row["packages"],"key_digest_matches":key_ok,
                      "advisory_digest_matches":advisory_ok})
    return {"status":"host_policy_available","policy_sha256":hashlib.sha256(data).hexdigest(),"repositories":items}

def state(conn,lock=False):
    row=conn.execute("SELECT generation,policy_sha256,selected FROM external_package_source_settings WHERE id=1"+(" FOR UPDATE" if lock else "")).fetchone()
    if not row or not isinstance(row["selected"],list):
        raise RuntimeError("External activation state unavailable")
    return {"generation":row["generation"],"policy_sha256":row["policy_sha256"],"selected":row["selected"]}

def effective(host,active):
    if not host["policy_sha256"] or host["policy_sha256"]!=active["policy_sha256"]:
        return []
    ready={r["id"] for r in host["repositories"] if r["key_digest_matches"]}
    return [i for i in active["selected"] if i in ready]

def status(conn,root=None):
    host=host_policy(root)
    active=state(conn)
    return {**host,"generation":active["generation"],"selected":effective(host,active),
            "activation_stale":bool(active["selected"] and host["policy_sha256"]!=active["policy_sha256"]),
            "fleet_enabled":os.getenv("APPSEC_V4_FLEET_TEST","false").lower()=="true",
            "trial_enabled":os.getenv("APPSEC_V4_EXTERNAL_TRIAL","false").lower()=="true",
            "publication_authorized":False}

def activate(conn,user,expected_generation,policy_sha256,selected,root=None):
    if user.get("role")!="admin":
        raise PermissionError("Administrator required")
    active=state(conn,lock=True)
    if expected_generation!=active["generation"]:
        raise Conflict("Activation changed; reload before saving")
    if not isinstance(selected,list) or len(selected)>4 or any(not isinstance(i,str) for i in selected) or len(set(selected))!=len(selected):
        raise ValueError("Choose unique host-approved repository IDs")
    host=host_policy(root)
    if selected:
        if not host["policy_sha256"] or host["policy_sha256"]!=policy_sha256:
            raise Conflict("Host policy changed; reload before activation")
        ready={r["id"] for r in host["repositories"] if r["key_digest_matches"]}
        if not set(selected)<=ready:
            raise ValueError("Repository not host-approved or key digest invalid")
    else:
        policy_sha256=None
    generation=active["generation"]+1
    conn.execute("UPDATE external_package_source_settings SET generation=%s,policy_sha256=%s,selected=%s,updated_at=now() WHERE id=1",
                 (generation,policy_sha256,Jsonb(selected)))
    db.insert_audit(conn,str(user["id"]),"package_sources.activation.updated",metadata={"generation":generation,
                    "policy_sha256":policy_sha256,"selected":selected,"previous_selected":active["selected"]})
    return {"generation":generation,"policy_sha256":policy_sha256,"selected":selected,"publication_authorized":False}

def snapshot(policy_digest):
    """Read one activation revision; changed host bytes never inherit approval."""
    with db.connect() as conn:
        row=state(conn)
    if row["policy_sha256"]!=policy_digest:
        return {"generation":row["generation"],"selected":[]}
    return {"generation":row["generation"],"selected":row["selected"]}

def require_current(policy_digest,generation,repository_id):
    row=snapshot(policy_digest)
    if row["generation"]!=generation or repository_id not in row["selected"]:
        raise ValueError("External source activation changed or revoked")
