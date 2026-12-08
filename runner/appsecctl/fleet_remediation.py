"""Opt-in local-only V4 UI pilot. No compiler, no package removal, no registry publication.

Vendor data is evidence, not authorization to install a newer distribution's
packages. Stable APT plans cover every installed package, not only reported fixes.
"""
from __future__ import annotations
import fcntl
import hashlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from uuid import uuid4

from . import db, fix_discovery, native_apt, scan_evidence, apt_optimization as apt
from . import job_watch
from .errors import safe_message
from psycopg.types.json import Jsonb

URL="https://security-tracker.debian.org/tracker/data/json"
MAX_BYTES=128*1024*1024
TTL=6*3600

def enabled():
    return os.getenv("APPSEC_V4_FLEET_TEST","false").lower()=="true"

def supports(report):
    info=(report.get("Metadata") or {}).get("OS") or {}
    return info.get("Family")=="debian" and str(info.get("Name","")).split(".")[0] in ("12","13")

def _read_snapshot(path, *, fresh=False):
    with path.open("rb") as stream:
        modified=os.fstat(stream.fileno()).st_mtime
        if fresh and not 0<=time.time()-modified<TTL:
            raise ValueError("Vendor snapshot outside cache age limit")
        data=stream.read(MAX_BYTES+1)
    if not data or len(data)>MAX_BYTES:
        raise ValueError("Vendor snapshot size invalid")
    parsed=json.loads(data)
    if not isinstance(parsed,dict) or not parsed or not any(
            isinstance(v,dict) and any(isinstance(c,dict) and isinstance(c.get("releases"),dict)
            for c in v.values()) for v in parsed.values()):
        raise ValueError("Vendor snapshot invalid")
    return parsed,hashlib.sha256(data).hexdigest(),datetime.fromtimestamp(modified,timezone.utc).isoformat()

def cached_snapshot(path,origin):
    try:
        data,digest,modified=_read_snapshot(path,fresh=True)
        return data,digest,{"snapshot_origin":origin,"snapshot_file_mtime":modified,
                            "snapshot_age_limit_hours":TTL//3600}
    except (OSError,ValueError):
        return None

def vendor_error(exc):
    # Fixed safe diagnostics; do not expose proxy credentials or arbitrary stderr.
    if isinstance(exc,subprocess.CalledProcessError):
        reason={5:"proxy DNS failure",6:"DNS failure",7:"connection failed",
                18:"incomplete transfer",22:"HTTP error",28:"transfer timeout",
                35:"TLS handshake failed",60:"TLS certificate verification failed",
                63:"snapshot exceeds size limit"}.get(exc.returncode,"curl failed")
        return f"curl exit {exc.returncode}: {reason}"
    if isinstance(exc,(TimeoutError,subprocess.TimeoutExpired)):
        return "snapshot operation timed out"
    return type(exc).__name__

def snapshot():
    # Host file mtime is not an authenticated upstream publication timestamp.
    supplied=cached_snapshot(Path("/vendor-snapshots/debian-tracker.json"),"operator_host_snapshot")
    if supplied:
        return supplied
    # Existing persistent worker volume; single-host refresh lock.
    root=Path("/optimization/v4-vendor")
    root.mkdir(mode=0o700,exist_ok=True)
    dest=root/"debian-tracker.json"
    with (root/"refresh.lock").open("a") as lock:
        deadline=time.monotonic()+100
        while True:
            job_watch.checkpoint()
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic()>=deadline:
                    raise TimeoutError("Vendor cache refresh busy")
                time.sleep(0.25)
        cached=cached_snapshot(dest,"worker_https_cache")
        if cached:
            return cached
        with tempfile.NamedTemporaryFile(dir=root,delete=False) as tmp:
            path=Path(tmp.name)
        try:
            from . import advisory_transport
            advisory_transport.fetch(URL,path,max_bytes=MAX_BYTES,connect_timeout=15,max_time=75)
            job_watch.checkpoint()
            parsed,digest,modified=_read_snapshot(path,fresh=True)
            path.replace(dest)
            return parsed,digest,{"snapshot_origin":"worker_https_download",
                                  "snapshot_file_mtime":modified,"snapshot_age_limit_hours":TTL//3600}
        finally:
            path.unlink(missing_ok=True)

def discover(report):
    job_watch.emit("fix_discovery")
    if not supports(report):
        info=(report.get("Metadata") or {}).get("OS") or {}
        if info.get("Family")=="alpine":
            from . import alpine_discovery
            return alpine_discovery.discover(report)
        return {"status":"unsupported","message":"Vendor discovery: Debian 12/13; Alpine APK preview; RPM and other families pending."}
    try:
        tracker,digest,provenance=snapshot()
        result=fix_discovery.audit(report,tracker)
        # Preserve each vendor finding in persisted metadata, not in the raw
        # scanner artifact; never fabricate or overwrite FixedVersion.
        return {"status":"completed","snapshot_sha256":digest,"snapshot_source":URL,**provenance,
                "summary":result["summary"],"findings":result["findings"],
                "message":"Vendor source evidence only; exact binary availability and compatibility require separate validation."}
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        from .workflow_control import StopRequested
        if isinstance(exc,StopRequested):
            raise
        return {"status":"unavailable","message":"Vendor evidence unavailable: "+vendor_error(exc)+
                ". No conclusion about missing fixes; signed repository checks remain independent."}

def _record_plan(scan_id,plan):
    with db.connect() as conn:
        conn.execute("UPDATE scan_runs SET raw_report=jsonb_set(raw_report,'{_appsec,fleet_plan}',%s,true) WHERE id=%s",
                     (Jsonb(plan),scan_id))

def patch(scan_id):
    # The caller is the existing authorized patch job. No mid-run prompts.
    from . import optimization
    from .cli import patched_image_ref,source_repository
    with db.connect() as conn:
        scan=db.get_scan(conn,scan_id)
        eligibility=scan_evidence.patch_eligibility(scan)
        if eligibility["code"]=="SCAN_EVIDENCE_INVALID":
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Verified original scan required")
        report=scan["raw_report"]
        from . import severity_scope
        if severity_scope.enabled() and not severity_scope.focused(report):
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Start a new HIGH/CRITICAL scan; historical all-severity scan cannot be patched in V5")
        if severity_scope.focused(report) and not eligibility["eligible"] and eligibility["code"]=="NO_FIXABLE_OS":
            raise scan_evidence.NoFixableOS(eligibility["message"])
        image=report["_appsec"]["image_id"]
        source=scan["image_ref"]
        if scan_evidence.local_image_id(source)!=image:
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Original image changed")
        mirrors=optimization.mirrors(conn)
        pipeline_id=scan["pipeline_id"]
        if pipeline_id is None:
            pipeline_id=db.create_pipeline(conn,str(scan["image_id"]),source)
            db.attach_scan_to_pipeline(conn,scan_id,pipeline_id)
        pipeline_id=str(pipeline_id)
    if not supports(report):
        from . import native_apk, native_ubuntu, native_rpm
        if severity_scope.focused(report):
            for backend,strategy in ((native_ubuntu,"fleet_native_ubuntu"),(native_apk,"fleet_native_apk"),(native_rpm,"fleet_native_rpm")):
                if backend.supports(report) and backend.enabled():
                    return _patch_other(scan_id,pipeline_id,source,image,report,backend,strategy)
            raise scan_evidence.NoFixableOS("Focused native remediation not enabled for this distribution; broad upgrades disabled")
        if native_apk.supports(report):
            return _patch_other(scan_id,pipeline_id,source,image,report,native_apk,"fleet_native_apk")
        if native_ubuntu.supports(report):
            return _patch_other(scan_id,pipeline_id,source,image,report,native_ubuntu,"fleet_native_ubuntu")
        if native_rpm.supports(report):
            return _patch_other(scan_id,pipeline_id,source,image,report,native_rpm,"fleet_native_rpm")
        _record_plan(scan_id,{"status":"unsupported","message":"V4 mutation supports Debian 12/13, opt-in Alpine 3.22/3.23/3.24, Ubuntu 24.04 and EL9 RPM pilots. No legacy mutation fallback."})
        raise scan_evidence.NoFixableOS("V4 fleet pilot: unsupported distribution; no candidate")
    if not mirrors:
        _record_plan(scan_id,{"status":"blocked","message":"Configure approved package mirrors before starting the next workflow."})
        raise RuntimeError("V4 fleet pilot requires an approved package mirror")
    job_watch.emit("fleet_plan")
    try:
        plan=native_apt.plan(image,report,mirrors,generic=True)
    except Exception as exc:
        from .workflow_control import StopRequested
        if isinstance(exc,StopRequested):
            raise
        _record_plan(scan_id,{"status":"blocked","message":safe_message(exc,"patch_build")})
        raise
    summary={"status":"planned" if plan["updates"] else "no_updates","mirror":plan["mirror"],
             "updates":plan["updates"],"installed_package_count":len(plan["inventory"]),
             "plan_sha256":plan["plan_sha256"],"message":("HIGH/CRITICAL package roots and required dependencies only; stable, updates, security and Backports; no removals." if severity_scope.focused(report) else "All installed packages checked using stable, updates and security repositories. Optional local Backports trial evaluated separately; no removals.")}
    if severity_scope.focused(report):
        summary.update(selection_scope=plan.get("selection_scope"),target_packages=plan.get("target_packages",[]))
    if plan.get("bulk_upgrade_status"):
        summary["bulk_upgrade_status"]=plan["bulk_upgrade_status"]
        summary["message"]="Bulk transaction blocked by preservation policy; individual exact signed version trials will continue."
    _record_plan(scan_id,summary)
    from . import binary_discovery
    try:
        summary["binary_discovery"]=binary_discovery.discover_all(image,report,plan)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        from .workflow_control import StopRequested
        if isinstance(exc,StopRequested):
            raise
        summary["binary_discovery"]={"status":"unavailable","message":safe_message(exc,"patch_build"),
                                     "automatic_selection_count":0,"publication_authorized":False}
    _record_plan(scan_id,summary)
    from . import approved_binaries
    summary["approved_binary_discovery"]=approved_binaries.discover(image,report,plan)
    _record_plan(scan_id,summary)
    from . import backport_trial, external_trial
    job_watch.emit("apt_upgrades",len(plan["updates"]))
    candidate=None
    if not plan["updates"]:
        with db.connect() as conn:
            authorized=optimization.mirrors(conn)
        candidate,trial=backport_trial.attempt(plan,report,summary["binary_discovery"],None,authorized)
        summary["backport_trial"]=trial
        if candidate is None:
            candidate,external=external_trial.attempt(plan,report,summary["approved_binary_discovery"],None,authorized)
            summary["external_trial"]=external
        if candidate:
            summary.update(status="planned",updates=candidate["updated_packages"],plan_sha256=candidate["approved_plan_sha256"])
        try:
            _record_plan(scan_id,summary)
        except BaseException:
            backport_trial.cleanup(candidate)
            raise
        if not candidate:
            job_watch.emit("fleet_no_updates")
            raise scan_evidence.NoFixableOS("No eligible verified local update; original evidence retained")
    patch_id=str(uuid4())
    output=source_repository(source)+":patched-"+patch_id[:12]
    try:
        with db.connect() as conn:
            db.insert_patch_started(conn,patch_id,pipeline_id,scan_id,source,patched_image_ref(source,patch_id))
            conn.execute("UPDATE patch_runs SET execution_evidence=%s WHERE id=%s",
                         (Jsonb({"strategy":"fleet_native_apt","package_repository":{"mirror":plan["mirror"]},
                                "native_plan":summary,"publication_authorized":False}),patch_id))
    except BaseException:
        backport_trial.cleanup(candidate)
        raise
    stable=None
    tagged=False
    try:
        job_watch.emit("fleet_build")
        # Recheck the plan against the current authorized mirror set.
        with db.connect() as conn:
            authorized=optimization.mirrors(conn)
        if candidate is None:
            stable=native_apt.build(plan,report,plan["plan_sha256"],authorized,generic=True)
            candidate,trial=backport_trial.attempt(plan,report,summary["binary_discovery"],stable,authorized)
            summary["backport_trial"]=trial
            if candidate is stable:
                candidate,external=external_trial.attempt(plan,report,summary["approved_binary_discovery"],stable,authorized)
                summary["external_trial"]=external
            if candidate is not stable:
                summary.update(updates={**plan["updates"],**candidate["updated_packages"]},plan_sha256=candidate["approved_plan_sha256"])
            _record_plan(scan_id,summary)
        job_watch.checkpoint()
        apt.run(["docker","tag",candidate["candidate_image_id"],output])
        tagged=True
        if scan_evidence.local_image_id(output)!=candidate["candidate_image_id"]:
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Native candidate tag mismatch")
        with db.connect() as conn:
            db.update_patch_success(conn,patch_id,None)
            conn.execute("UPDATE patch_runs SET local_image_id=%s,local_image_ref=%s,publication_status='prepared',execution_evidence=execution_evidence || %s WHERE id=%s",
                         (candidate["candidate_image_id"],output,Jsonb({"native_candidate":candidate,"native_plan":summary}),patch_id))
        return patch_id,output
    except BaseException as exc:
        with db.connect() as conn:
            db.update_patch_failed(conn,patch_id,safe_message(exc,"patch_build"))
        if tagged:
            subprocess.run(["docker","image","rm",output],check=False,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        raise
    finally:
        backport_trial.cleanup(candidate)
        if stable and stable is not candidate:
            backport_trial.cleanup(stable)


def _patch_other(scan_id,pipeline_id,source,image,report,backend,strategy):
    from . import backport_trial
    from .cli import patched_image_ref,source_repository
    candidate=None
    patch_id=None
    output=None
    tagged=False
    try:
        candidate,plan=backend.attempt(image,report)
        _record_plan(scan_id,plan)
        if not candidate:
            if plan["status"] in ("no_updates","rejected"):
                raise scan_evidence.NoFixableOS("No eligible verified local native update; original evidence retained")
            # The adapter already returns a sanitized diagnostic. Do not
            # hide its anchored error code behind a generic prefix.
            message=str(plan.get("message","required validation unavailable"))
            from .errors import classify
            code=classify(message,"patch_build")["code"]
            raise RuntimeError(message if message.startswith(code+":") else "Native trial blocked: "+message)
        patch_id=str(uuid4())
        output=source_repository(source)+":patched-"+patch_id[:12]
        with db.connect() as conn:
            db.insert_patch_started(conn,patch_id,pipeline_id,scan_id,source,patched_image_ref(source,patch_id))
            conn.execute("UPDATE patch_runs SET execution_evidence=%s WHERE id=%s",
                         (Jsonb({"strategy":strategy,"native_plan":plan,"publication_authorized":False}),patch_id))
        job_watch.checkpoint()
        apt.run(["docker","tag",candidate["candidate_image_id"],output])
        tagged=True
        if scan_evidence.local_image_id(output)!=candidate["candidate_image_id"]:
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Native candidate tag mismatch")
        with db.connect() as conn:
            db.update_patch_success(conn,patch_id,None)
            conn.execute("UPDATE patch_runs SET local_image_id=%s,local_image_ref=%s,publication_status='prepared',execution_evidence=execution_evidence || %s WHERE id=%s",
                         (candidate["candidate_image_id"],output,Jsonb({"native_candidate":candidate}),patch_id))
        return patch_id,output
    except BaseException as exc:
        if patch_id:
            with db.connect() as conn:
                db.update_patch_failed(conn,patch_id,safe_message(exc,"patch_build"))
        if tagged:
            subprocess.run(["docker","image","rm",output],check=False,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        raise
    finally:
        backport_trial.cleanup(candidate)
