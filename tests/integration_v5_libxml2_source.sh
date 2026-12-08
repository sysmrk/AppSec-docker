#!/usr/bin/env bash
set -euo pipefail
repo=$(pwd)
work=$(mktemp -d)
cleanup() {
  if test -d "$work/fixture"; then
    sudo chown -R "$(id -u):$(id -g)" "$work/fixture"
  fi
  rm -rf "$work"
}
trap cleanup EXIT
chmod 755 "$work"
mkdir "$work/fixture"
docker build --platform linux/amd64 -t appsec-ci-libxml2-builder - <<'DOCKER'
FROM debian:12-slim
RUN set -eux; sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources; \
    apt-get update; apt-get install -y --no-install-recommends ca-certificates python3 dpkg-dev gpgv gnupg debian-keyring git xz-utils build-essential debhelper fakeroot binutils; \
    rm -rf /var/lib/apt/lists/*
DOCKER
builder=$(docker image inspect --format '{{.Id}}' appsec-ci-libxml2-builder)
docker run --rm --pull=never --name appsec-ci-libxml2-acquire \
    --mount "type=bind,src=$work/fixture,dst=/fixture" \
    --mount "type=bind,src=$repo,dst=/repo,readonly" \
    --entrypoint /bin/bash "$builder" /repo/tests/acquire_v5_libxml2_fixture.sh
sudo chown -R "$(id -u):$(id -g)" "$work/fixture"
fixture="$work/fixture"
mkdir "$work/target"
cp "$fixture/baseline/"*.deb "$work/target/"
printf '<root><child>appsec</child></root>\n' > "$work/target/fixture.xml"
# Prepare standard runtime dependencies separately; the historical
# target installation and remediation transaction remain offline.
docker build --platform linux/amd64 -t appsec-ci-libxml2-runtime - <<'DOCKER'
FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends libicu72 libreadline8 liblzma5 zlib1g && rm -rf /var/lib/apt/lists/*
DOCKER
cat > "$work/target/Dockerfile" <<'DOCKER'
FROM appsec-ci-libxml2-runtime
RUN --mount=type=bind,source=.,target=/fixture,readonly dpkg -i /fixture/*.deb && test -z "$(dpkg --audit)"
COPY fixture.xml /appsec-ci-fixture.xml
DOCKER
docker build --platform linux/amd64 --network none -t appsec-ci-libxml2-target "$work/target"
target=$(docker image inspect --format '{{.Id}}' appsec-ci-libxml2-target)
python3 - "$fixture" "$target" <<'PY'
import hashlib,json,pathlib,subprocess,sys
root=pathlib.Path(sys.argv[1])
contract={"schema":"appsec.source-build-target/v1","target_image_id":sys.argv[2],"distribution":"debian",
          "release":"12","architecture":"amd64","source":"libxml2","source_version":"2.9.14+dfsg-1.3~deb12u2",
          "required_binaries":[{"package":"libxml2","architecture":"amd64"},{"package":"libxml2-utils","architecture":"amd64"}]}
(root/"contract.json").write_text(json.dumps(contract))
rows=[]
for p in sorted((root/"baseline").glob("*.deb")):
    name=subprocess.check_output(["dpkg-deb","-f",str(p),"Package"],text=True).strip()
    version=subprocess.check_output(["dpkg-deb","-f",str(p),"Version"],text=True).strip()
    arch=subprocess.check_output(["dpkg-deb","-f",str(p),"Architecture"],text=True).strip()
    assert version=="2.9.14+dfsg-1.3~deb12u2" and arch=="amd64"
    rows.append({"package":name,"architecture":arch,"version":version,"file":p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()})
assert {p["package"] for p in rows}=={"libxml2","libxml2-utils"}
(root/"baseline"/"baseline.json").write_text(json.dumps({"target_contract":contract,"binaries":rows}))
expected={"exit_code":0,"stdout_sha256":hashlib.sha256(b"").hexdigest()}
(root/"probes.json").write_text(json.dumps({"schema":"appsec.runtime-probes/v1","probes":[
    {"name":"xml-parse","argv":["/usr/bin/xmllint","--noout","/appsec-ci-fixture.xml"],"timeout_seconds":15,"baseline":expected,"candidate":expected}]}))
PY
scanner=$(docker image inspect --format '{{.Id}}' aquasec/trivy:latest)
python3 "$repo/scripts/source-lab-run.py" --allow-lab-run \
  --target-contract "$fixture/contract.json" --cve CVE-2025-49794 \
  --builder-base "$builder" --builder-mirror debian --inspector-image "$builder" --scanner "$scanner" \
  --db-cache "$APPSEC_CI_DB_CACHE" --reader "$APPSEC_CI_DB_READER" \
  --prepared-original-dsc "$fixture/old/libxml2_2.9.14+dfsg-1.3~deb12u2.dsc" --original-keyring "$fixture/old/keyring.gpg" \
  --original-fingerprint "$(cat "$fixture/old/fingerprint")" \
  --prepared-reference-dsc "$fixture/fixed/libxml2_2.9.14+dfsg-1.3~deb12u4.dsc" --reference-keyring "$fixture/fixed/keyring.gpg" \
  --reference-fingerprint "$(cat "$fixture/fixed/fingerprint")" --reference-version 2.9.14+dfsg-1.3~deb12u4 \
  --prepared-baseline "$fixture/baseline" --probes "$fixture/probes.json" --output "$work/run" > "$work/summary.json" || {
    cat "$work/summary.json"
    if test -d "$work/run/workflow"; then
      for file in "$work/run/workflow/"*.json; do
        case "$file" in */original.json|*/candidate.json|*/direct-db-review.json|*/scan-comparison.json) ;; *) cat "$file";; esac
      done
    fi
    exit 1
  }
python3 - "$work/run" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]); r=json.loads((p/"run-summary.json").read_text())
assert r["status"]=="lab_evidence_complete",r
assert r["stages"]["acquisition"]=="operator_prepared_inputs"
assert r["stages"]["patch_discovery"]==r["stages"]["builder_preparation"]==r["stages"]["source_workflow"]=="completed"
builder=json.loads((p/"builder-preparation.json").read_text())
assert builder["status"]=="builder_prepared" and builder["offline_build_dependency_check"]
assert builder["mirror"]=="debian" and builder["apt_authenticated_dependencies"]
assert not builder["source_packaging_code_executed"] and builder["verified_fix_count"] is None
assert builder["builder_image_id"]==r["builder_image_id"] and builder["builder_tag"]==r["builder_tag"]
print("PASS exact DSC automatic builder",builder["builder_image_id"],len(builder["installed_packages"]),"installed packages")
assert r["verified_fix_count"] is None and not r["publication_authorized"]
print("PASS unified source lab run",json.dumps(r))
PY
python3 - "$work/run/workflow" "$work/run" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]); f=pathlib.Path(sys.argv[2])
def load(name): return json.loads((p/name).read_text())
summary=load("workflow-summary.json")
receipt=load("candidate-receipt.json")
build=load("build-export.json")
assert summary["status"]=="lab_evidence_complete" and summary["verified_fix_count"] is None
assert receipt["inventory"]["upgraded_count"]==2 and receipt["inventory"]["removed_count"]==0
assert receipt["inventory"]["added_count"]==0
assert load("runtime.json")["status"]=="configured_probes_passed"
elf=load("installed-elf-review.json")
assert elf["status"]=="checked_elf_bytes_match",elf
assert elf["baseline"]["files_verified"]>=2 and elf["candidate"]["files_verified"]>=2
assert not elf["full_installed_payload_verified"] and elf["verified_fix_count"] is None
print("Real installed ELF byte verification:",json.dumps(elf))
discovery=json.loads((f/"discovery"/"discovery.json").read_text())
assert discovery["status"]=="candidate_patches_discovered"
assert discovery["association_origin"]=="signed_reference_quilt_filename"
assert not discovery["semantic_fix_verified"] and not discovery["build_authorized"]
patch=json.loads((f/"discovery"/"patches"/"patches.json").read_text())[0]
assert build["build_report"]["patches"]==[{"patch":patch["file"],"sha256":patch["sha256"],"status":"applied_to_disposable_source"}]
def hits(name):
    return [(v["PkgName"],v["InstalledVersion"],v["Severity"]) for t in load(name)["Results"]
            for v in t.get("Vulnerabilities") or [] if v["VulnerabilityID"]=="CVE-2025-49794" and v["PkgName"] in ("libxml2-utils","libxml2")]
before,after=hits("original.json"),hits("candidate.json")
assert before,"Historical CVE not observed in initial HIGH/CRITICAL scanner scope"
assert all(v=="2.9.14+dfsg-1.3~deb12u2" for _,v,_ in before)
assert all(v=="2.9.14+dfsg-1.3~deb12u2+appsec1" for _,v,_ in after)
evidence=load("source-advisory-evidence.json")
assert evidence["status"]=="reference_evidence_observed"
assert {r["package"] for r in evidence["rows"]}=={"libxml2","libxml2-utils"}
assert patch["file"]=="CVE-2025-49794_CVE-2025-49796.patch",patch
assert all(r["reference_patch_bytes_matched"] and r["checked_installed_elf_bytes_match"] and not r["verified_fixed"] for r in evidence["rows"])
assert evidence["mapped_remaining_occurrences"]==len(after)
assert evidence["verified_fix_count"] is None and not evidence["publication_authorized"]
print("Real reference patch evidence:",json.dumps(evidence))
print("Real CVE observation:",json.dumps({"CVE":"CVE-2025-49794","before":before,"after":after,
    "before_counts":summary["initial_counts"],"after_counts":summary["final_counts"],
    "verified_fix_count":None,"note":"Official patch applied; no independent semantic fix verdict"}))
PY
