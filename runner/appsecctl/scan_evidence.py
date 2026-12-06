"""Evidence validation for full Trivy scans and Copa-specific inputs."""
from __future__ import annotations

import copy
import hashlib
import json
import tarfile
import os
import re
import subprocess


def local_image_id(reference: str) -> str:
    result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", reference],
                            check=True, capture_output=True, text=True, timeout=30)
    identifier = result.stdout.strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", identifier):
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Docker did not return a valid image ID")
    return identifier


def archive_platform(image_id):
    """Select the inspected platform before exporting an immutable local image."""
    result = subprocess.run(["docker", "image", "inspect", image_id],
                            check=True, capture_output=True, text=True, timeout=30)
    images = json.loads(result.stdout)
    if len(images) != 1 or images[0].get("Id") != image_id:
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Image inspection changed")
    info = images[0]
    platform = "/".join(x for x in (info.get("Os"), info.get("Architecture"), info.get("Variant")) if x)
    if not re.fullmatch(r"[a-z0-9]+/[a-z0-9]+(?:/[a-z0-9]+)?", platform):
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Unknown image platform")
    return platform, info


def archive_identity(archive, image_id, info):
    """Bind the saved single-platform config digest to the inspected image.

    Docker's containerd store may expose a manifest/index ID instead of the
    config digest Trivy uses for archive scans. Never overwrite scanner IDs.
    Require the exported config bytes, platform and rootfs DiffIDs to match
    the immutable image inspection. The archive is local docker-save output;
    no extraction or untrusted paths are executed.
    """
    def read_member(tar, name):
        member = tar.getmember(name)
        if not member.isfile() or not 0 < member.size <= 16 * 1024 * 1024:
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Invalid archive metadata")
        with tar.extractfile(member) as stream:
            return stream.read()
    with tarfile.open(archive, "r:*") as tar:
        manifest = json.loads(read_member(tar, "manifest.json"))
        if not isinstance(manifest, list) or len(manifest) != 1:
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Expected exactly one saved platform")
        config_bytes = read_member(tar, manifest[0]["Config"])
    config_id = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
    config = json.loads(config_bytes)
    layers = (info.get("RootFS") or {}).get("Layers")
    if (info.get("Id") != image_id or not isinstance(layers, list)
            or (config.get("rootfs") or {}).get("diff_ids") != layers
            or config.get("os") != info.get("Os")
            or config.get("architecture") != info.get("Architecture")):
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Archive config differs from inspected image")
    # When Docker supplies a descriptor, its digest must agree with the
    # manifest-style ID. On classic stores the config digest equals the ID.
    descriptor = info.get("Descriptor") or {}
    if config_id != image_id and descriptor.get("digest") != image_id:
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Cannot bind manifest ID to saved config")
    return {"schema": "appsec.archive-identity/v1", "docker_image_id": image_id,
            "config_image_id": config_id, "rootfs_layers": layers,
            "platform": config["os"] + "/" + config["architecture"]}


def validate_report(report: dict, expected_id: str) -> None:
    if not isinstance(report, dict) or report.get("ArtifactType") != "container_image":
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Report is not a container image scan")
    metadata = report.get("Metadata") or {}
    if metadata.get("ImageID") != expected_id:
        proof = (report.get("_appsec") or {}).get("archive_identity") or {}
        if not (proof.get("schema") == "appsec.archive-identity/v1"
                and proof.get("docker_image_id") == expected_id
                and proof.get("config_image_id") == metadata.get("ImageID")
                and re.fullmatch(r"sha256:[a-f0-9]{64}", str(proof.get("config_image_id")))
                and isinstance(proof.get("rootfs_layers"), list)
                and metadata.get("DiffIDs") == proof["rootfs_layers"]):
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Trivy ImageID differs from Docker image ID; no matching archive proof")
    results = report.get("Results")
    if not isinstance(results, list) or not results:
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Trivy returned no scan targets; zero CVEs cannot be verified")
    if not any(r.get("Class") == "os-pkgs" and isinstance(r.get("Packages"), list) and r["Packages"]
               for r in results if isinstance(r, dict)):
        raise RuntimeError("SCAN_EVIDENCE_INVALID: OS package inventory missing or empty; zero CVEs cannot be verified")
    for result in results:
        if not isinstance(result, dict) or not result.get("Target") or not result.get("Class"):
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Malformed scan target")
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        if not isinstance(vulnerabilities, list) or any(
            not isinstance(v, dict) or not v.get("VulnerabilityID") or not v.get("PkgName")
            for v in vulnerabilities
        ):
            raise RuntimeError("SCAN_EVIDENCE_INVALID: Malformed vulnerability results")


def stable_target(target: str) -> str:
    # Trivy OS target is normally "registry/image:tag (debian 13.x)".
    # Compare by distro family, not tag or OS minor version. Application
    # dependency paths remain distinct.
    match = re.search(r"\s+\(([A-Za-z][A-Za-z0-9_-]*)\s+[^()]+\)$", target)
    return "os:" + match.group(1).lower() if match else target


class NoFixableOS(RuntimeError):
    """Valid scan, but no OS finding has a known fix."""


def has_fix(v: dict) -> bool:
    return isinstance(v.get("FixedVersion"), str) and bool(v["FixedVersion"].strip())


def patch_eligibility(scan: dict | None) -> dict:
    """Derive eligibility from the full saved report, not the display severity filter."""
    result = {"eligible": False, "code": "SCAN_EVIDENCE_INVALID",
              "message": "A verified original image scan is required.",
              "os_fixable": None, "os_no_known_fix": None,
              "application_fixable": None, "application_no_known_fix": None}
    if not scan or scan.get("status") != "success":
        return result
    report = scan.get("raw_report") or {}
    evidence = report.get("_appsec") or {}
    if not evidence.get("verified") or not evidence.get("image_id"):
        return result
    try:
        validate_report(report, evidence["image_id"])
    except (RuntimeError, TypeError, AttributeError):
        return result
    from . import severity_scope
    try:
        severity_scope.validate(report)
    except RuntimeError:
        return result
    counts = dict(os_fixable=0, os_no_known_fix=0, application_fixable=0, application_no_known_fix=0)
    for target in report["Results"]:
        prefix = {"os-pkgs": "os", "lang-pkgs": "application"}.get(target.get("Class"))
        if prefix:
            for v in target.get("Vulnerabilities") or []:
                counts[prefix + ("_fixable" if has_fix(v) else "_no_known_fix")] += 1
    native = (os.getenv("APPSEC_V5_NATIVE_TEST", "false").strip().lower() == "true"
              and os.getenv("APPSEC_V4_FLEET_TEST", "false").strip().lower() == "true")
    info = (report.get("Metadata") or {}).get("OS") or {}
    debian_native=info.get("Family")=="debian" and str(info.get("Name","")).split(".")[0] in ("12","13")
    ubuntu_native=info.get("Family")=="ubuntu" and ".".join(str(info.get("Name","")).split(".")[:2])=="24.04" and os.getenv("APPSEC_V4_UBUNTU_TRIAL","false").lower()=="true"
    other_native=False
    if severity_scope.focused(report):
        from . import native_apk, native_rpm
        other_native=(native_apk.enabled() and native_apk.supports(report)) or (native_rpm.enabled() and native_rpm.supports(report))
    if severity_scope.focused(report) and not (debian_native or ubuntu_native or other_native):
        return {**result,**counts,"eligible":False,"code":"NO_FIXABLE_OS",
                "message":"HIGH/CRITICAL scan supported; focused native remediation for this distribution is not yet available."}
    if severity_scope.focused(report) and not (counts["os_fixable"]+counts["os_no_known_fix"]):
        return {**result,**counts,"eligible":False,"code":"NO_FIXABLE_OS",
                "message":"No HIGH/CRITICAL OS findings; package remediation is not required in this scope."}
    if native and (debian_native or (severity_scope.focused(report) and (ubuntu_native or other_native))):
        return {**result, **counts, "eligible": True, "code": "NATIVE_REPOSITORY_CHECK_AVAILABLE",
                "message": "Native package engine checks approved repositories regardless of Trivy FixedVersion; an update is not guaranteed."}
    eligible = counts["os_fixable"] > 0
    return {**result, **counts, "eligible": eligible,
            "code": "PATCH_CANDIDATES_AVAILABLE" if eligible else "NO_FIXABLE_OS",
            "message": ("Trivy reports fixed versions for installed OS packages. The selected backend checks repository availability and compatibility."
                        if eligible else "No OS findings have a scanner-reported FixedVersion. Targeted Copa is unavailable; independent fix discovery may identify additional leads.")}


def original_patch_eligibility(conn, pipeline_id) -> dict:
    scan = conn.execute("""
        SELECT status, raw_report FROM scan_runs
        WHERE pipeline_id=%s AND phase='original'
        ORDER BY started_at DESC LIMIT 1
    """, (pipeline_id,)).fetchone() if pipeline_id else None
    return patch_eligibility(scan)


def copa_strategy(eligibility, *, automatic=False):
    if eligibility["code"]=="SCAN_EVIDENCE_INVALID":
        raise RuntimeError("SCAN_EVIDENCE_INVALID: verified scan required")
    return "comprehensive" if automatic and not eligibility["eligible"] else "targeted"


def copa_report(report: dict) -> dict:
    output = copy.deepcopy(report)
    output.pop("_appsec", None)
    output["Results"] = []
    for target in report.get("Results", []):
        if target.get("Class") == "os-pkgs":
            item = copy.deepcopy(target)
            item["Vulnerabilities"] = [v for v in item.get("Vulnerabilities") or [] if has_fix(v)]
            output["Results"].append(item)
    if not any(t["Vulnerabilities"] for t in output["Results"]):
        raise NoFixableOS("NO_FIXABLE_OS: No scanner-reported FixedVersion for targeted Copa")
    return output


def validate_pair(original: dict, patched: dict) -> None:
    a = (original.get("raw_report") or {}).get("_appsec") or {}
    b = (patched.get("raw_report") or {}).get("_appsec") or {}
    if (original.get("status") != "success" or patched.get("status") != "success"
            or not a.get("verified") or not b.get("verified")
            or not a.get("image_id") or not b.get("image_id")
            or a["image_id"] == b["image_id"] or not a.get("scope") or a["scope"] != b.get("scope")):
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Before/after scans are not independently verified and comparable")
    from . import severity_scope
    for scan, evidence in ((original, a), (patched, b)):
        validate_report(scan["raw_report"], evidence["image_id"])
        severity_scope.validate(scan["raw_report"])



def push_digest(output: str) -> str:
    matches = re.findall(r"\bdigest:\s*(sha256:[a-f0-9]{64})\b", output)
    if not matches:
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Push returned no registry manifest digest; publication requires review")
    return matches[-1]

def publication_db_fresh(conn,pipeline_id):
    rows=conn.execute("""SELECT DISTINCT ON (phase) phase,raw_report->'_appsec'->'trivy_db' AS evidence
                         FROM scan_runs WHERE pipeline_id=%s AND status='success' AND phase IN ('original','patched')
                         ORDER BY phase,started_at DESC""",(pipeline_id,)).fetchall()
    return {r["phase"] for r in rows if (r["evidence"] or {}).get("fresh") is True}=={"original","patched"}
