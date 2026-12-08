#!/usr/bin/env bash
set -euo pipefail
root=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --passphrase '' --quick-generate-key 'AppSec Synthetic CI <ci@example.invalid>' rsa2048 sign 0
fingerprint=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1=="fpr" {print $10; exit}')
gpg --batch --export "$fingerprint" > "$work/keyring.gpg"
mkdir -p "$work/bundle" "$work/patches" "$work/lab-1.0/debian"
printf 'old\n' > "$work/lab-1.0/example.txt"
tar -C "$work" --exclude=lab-1.0/debian -czf "$work/bundle/lab_1.0.orig.tar.gz" lab-1.0
printf '3.0 (quilt)\n' > "$work/lab-1.0/debian-format"
mkdir -p "$work/lab-1.0/debian/source"
mv "$work/lab-1.0/debian-format" "$work/lab-1.0/debian/source/format"
cat > "$work/lab-1.0/debian/changelog" <<'EOF'
lab (1.0-1) unstable; urgency=medium

  * Synthetic fixture.

 -- AppSec Synthetic CI <ci@example.invalid>  Sun, 06 Dec 2026 00:00:00 +0000
EOF
cat > "$work/lab-1.0/debian/control" <<'EOF'
Source: lab
Section: misc
Priority: optional
Maintainer: AppSec Synthetic CI <ci@example.invalid>
Standards-Version: 4.7.0
Build-Depends: debhelper-compat (= 13)

Package: lab
Architecture: all
Description: synthetic test fixture

Package: lab-common
Architecture: all
Description: synthetic second binary
EOF
printf '#!/usr/bin/make -f\n%%:\n\tdh $@\n' > "$work/lab-1.0/debian/rules"
printf 'example.txt usr/share/lab/\n' > "$work/lab-1.0/debian/lab.install"
printf 'example.txt usr/share/lab-common/\n' > "$work/lab-1.0/debian/lab-common.install"
chmod +x "$work/lab-1.0/debian/rules"
mv "$work/bundle/lab_1.0.orig.tar.gz" "$work/"
(cd "$work" && dpkg-source -b lab-1.0)
gpg --batch --yes --local-user "$fingerprint" --clearsign --output "$work/bundle/lab_1.0-1.dsc" "$work/lab_1.0-1.dsc"
cp "$work/lab_1.0.orig.tar.gz" "$work"/lab_1.0-1.debian.tar.* "$work/bundle/"
cat > "$work/patches/fix.patch" <<'EOF'
diff --git a/example.txt b/example.txt
--- a/example.txt
+++ b/example.txt
@@ -1 +1 @@
-old
+new
EOF
python3 - "$work/patches" <<'PY'
import hashlib,json,sys,pathlib
d=pathlib.Path(sys.argv[1]); p=d/'fix.patch'
(d/'patches.json').write_text(json.dumps([{'file':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}]))
PY
chmod a+r "$work/keyring.gpg" "$work/bundle/"* "$work/patches/"*
image=$(docker image inspect --format '{{.Id}}' appsec-ci-source-trial)
python3 "$root/scripts/source-patch-trial.py" --image "$image" --dsc "$work/bundle/lab_1.0-1.dsc" --keyring "$work/keyring.gpg" --fingerprint "$fingerprint" --source lab --version 1.0-1 --patches "$work/patches" > "$work/result.json"
python3 - "$work/result.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r['status']=='all_patches_applied'
assert r['patches'][0]['status']=='applied_to_disposable_source'
assert r['verified_fix_count'] is None and not r['publication_authorized']
print('PASS signed synthetic source extraction and isolated patch application')
PY
# Create independently packaged synthetic baseline with the original version.
mkdir -p "$work/baseline"
for package in lab lab-common; do
  mkdir -p "$work/original-$package/DEBIAN" "$work/original-$package/usr/share/$package"
  printf 'Package: %s\nVersion: 1.0-1\nArchitecture: all\nSource: lab\nMaintainer: CI <ci@example.invalid>\nDescription: synthetic baseline\n' "$package" > "$work/original-$package/DEBIAN/control"
  printf 'old\n' > "$work/original-$package/usr/share/$package/example.txt"
  dpkg-deb --build "$work/original-$package" "$work/baseline/${package}_1.0-1_all.deb"
done
# Use a real installed baseline as target; builder remains a different image.
mkdir -p "$work/target-build"
cp "$work/baseline/"*.deb "$work/target-build/"
mkdir -p "$work/consumer/DEBIAN"
printf 'Package: lab-consumer\nVersion: 1.0-1\nArchitecture: all\nMaintainer: CI <ci@example.invalid>\nDepends: lab-common (>= 1.0-1)\nDescription: synthetic reverse dependency\n' > "$work/consumer/DEBIAN/control"
dpkg-deb --build "$work/consumer" "$work/target-build/lab-consumer.deb"
cat > "$work/target-build/Dockerfile" <<'EOF'
FROM appsec-ci-source-trial
COPY *.deb /tmp/
RUN dpkg -i /tmp/*.deb && rm /tmp/*.deb
EOF
docker build --network none -t appsec-ci-source-target "$work/target-build"
target=$(docker image inspect --format '{{.Id}}' appsec-ci-source-target)
arch=$(docker run --rm --pull=never --network none "$target" dpkg --print-architecture)
python3 - "$work/contract.json" "$target" "$arch" <<'PY'
import json,sys
json.dump({"schema":"appsec.source-build-target/v1","target_image_id":sys.argv[2],"distribution":"debian",
"release":"13","architecture":sys.argv[3],"source":"lab","source_version":"1.0-1",
"required_binaries":[{"package":"lab","architecture":"all"},{"package":"lab-common","architecture":"all"}]},open(sys.argv[1],"w"))
PY
python3 "$root/scripts/source-patch-trial.py" --build --target-contract "$work/contract.json" --image "$image" --dsc "$work/bundle/lab_1.0-1.dsc" --keyring "$work/keyring.gpg" --fingerprint "$fingerprint" --source lab --version 1.0-1 --patches "$work/patches" > "$work/build.json"
python3 - "$work/build.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r['status']=='disposable_build_completed',r
assert r['build']['status']=='built' and r['build']['local_version']=='1.0-1+appsec1'
assert any(p['package']=='lab' and p['version']=='1.0-1+appsec1' for p in r['build']['binaries'])
assert r['build']['required_output_coverage']['matched_count']==2
assert r['build']['required_output_coverage']['status']=='complete'
assert not r['build']['binary_exported'] and r['verified_fix_count'] is None
print('PASS disposable Debian binary package compilation')
PY
python3 "$root/scripts/source-patch-trial.py" --build --export-dir "$work/quarantine" --target-contract "$work/contract.json" --image "$image" --dsc "$work/bundle/lab_1.0-1.dsc" --keyring "$work/keyring.gpg" --fingerprint "$fingerprint" --source lab --version 1.0-1 --patches "$work/patches" > "$work/export.json"
python3 - "$work/quarantine" <<'PY'
import hashlib,json,sys,pathlib
root=pathlib.Path(sys.argv[1])
r=json.loads((root/'manifest.json').read_text())
assert r['status']=='transport_integrity_verified'
assert len(r['exported_binaries'])==2 and not r['installation_authorized']
assert len(list(root.glob('*.deb')))==2
for b in r['exported_binaries']:
    p=root/b['file']
    assert hashlib.sha256(p.read_bytes()).hexdigest()==b['sha256']
print('PASS binary export and host-side SHA256 validation')
PY
python3 - "$work/baseline" "$work/contract.json" <<'PY'
import hashlib,json,sys,pathlib
root=pathlib.Path(sys.argv[1])
rows=[{"package":p.name.split("_")[0],"architecture":"all","version":"1.0-1",
       "file":p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(root.glob("*.deb"))]
(root/"baseline.json").write_text(json.dumps({"target_contract":json.load(open(sys.argv[2])),"binaries":rows}))
PY
# Quarantine is private; stage a read-only copy in the dedicated synthetic CI fixture.
cp -r "$work/quarantine" "$work/inspect-input"
chmod 755 "$work/inspect-input"
chmod 644 "$work/inspect-input/"*
python3 "$root/scripts/source-binary-inspect.py" --image "$image" --quarantine "$work/inspect-input" --baseline "$work/baseline" --target-contract "$work/contract.json" > "$work/inspection.json"
python3 - "$work/inspection.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["status"]=="preflight_no_checked_regression",r
assert r["binary_metadata_independently_verified"] and len(r["packages"])==2
assert not r["abi_compatibility_proven"] and not r["installation_authorized"]
print("PASS independent binary metadata and non-ELF payload preflight")
PY
python3 "$root/scripts/source-dependency-preflight.py" --quarantine "$work/inspect-input" --inspection "$work/inspection.json" --target-contract "$work/contract.json" > "$work/dependencies.json"
python3 - "$work/dependencies.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["status"]=="exact_upgrade_simulated",r
assert len(r["upgrades"])==2 and r["removed_packages"]==0 and r["added_packages"]==0
assert not r["actual_installation_performed"] and not r["installation_authorized"]
print("PASS exact offline source binary upgrade simulation")
PY
python3 "$root/scripts/source-candidate.py" --allow-lab-install --quarantine "$work/inspect-input" --inspection "$work/inspection.json" --target-contract "$work/contract.json" > "$work/candidate.json"
candidate=$(python3 - "$work/candidate.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["status"]=="candidate_prepared",r
assert r["inventory"]["upgraded_count"]==2
assert r["inventory"]["added_count"]==r["inventory"]["removed_count"]==0
assert r["runtime_config_preserved"] and not r["publication_authorized"]
assert r["verified_fix_count"] is None
print(r["candidate_image_id"])
PY
)
test "$(docker run --rm --pull=never --network none --entrypoint cat "$candidate" /usr/share/lab/example.txt)" = new
test "$(docker run --rm --pull=never --network none --entrypoint cat "$candidate" /usr/share/lab-common/example.txt)" = new
test "$(docker run --rm --pull=never --network none --entrypoint cat "$target" /usr/share/lab/example.txt)" = old
test "$(docker run --rm --pull=never --network none --entrypoint dpkg-query "$candidate" -W -f='${Version}' lab-consumer)" = 1.0-1
echo 'PASS offline source candidate installation and unchanged original image'
python3 - "$work/probes.json" <<'PY'
import hashlib,json,sys
def expected(s):
    return {"exit_code":0,"stdout_sha256":hashlib.sha256(s.encode()).hexdigest()}
json.dump({"schema":"appsec.runtime-probes/v1","probes":[
 {"name":"lab-payload","argv":["/bin/cat","/usr/share/lab/example.txt"],"timeout_seconds":15,
 "baseline":expected("old\n"),"candidate":expected("new\n")},
 {"name":"lab-common-payload","argv":["/bin/cat","/usr/share/lab-common/example.txt"],"timeout_seconds":15,
 "baseline":expected("old\n"),"candidate":expected("new\n")}
]},open(sys.argv[1],"w"))
PY
python3 "$root/scripts/source-runtime-review.py" --allow-lab-runtime --candidate-receipt "$work/candidate.json" --probes "$work/probes.json" > "$work/runtime.json"
python3 - "$work/runtime.json" "$work/probes.json" "$work/bad-probes.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["status"]=="configured_probes_passed" and not r["publication_authorized"],r
assert not r["full_application_compatibility_proven"]
p=json.load(open(sys.argv[2]))
p["probes"][0]["candidate"]["stdout_sha256"]="0"*64
json.dump(p,open(sys.argv[3],"w"))
PY
if python3 "$root/scripts/source-runtime-review.py" --allow-lab-runtime --candidate-receipt "$work/candidate.json" --probes "$work/bad-probes.json" > "$work/bad-runtime.json"; then
  echo 'Incorrect expected output passed' >&2
  exit 1
fi
python3 - "$work/bad-runtime.json" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))["status"]=="candidate_failed"
print("PASS paired runtime probe and negative candidate output test")
PY
# Run the complete lab workflow against the real frozen Trivy DB when CI
# supplies the preloaded scanner, cache and reader. Synthetic CVE-free source,
# not a claim about a real patched advisory.
if test -n "${APPSEC_CI_SCANNER:-}"; then
  python3 "$root/scripts/source-workflow.py" --allow-lab-workflow \
    --builder-image "$image" --inspector-image "$image" --scanner "$APPSEC_CI_SCANNER" \
    --db-cache "$APPSEC_CI_DB_CACHE" --reader "$APPSEC_CI_DB_READER" \
    --dsc "$work/bundle/lab_1.0-1.dsc" --keyring "$work/keyring.gpg" --fingerprint "$fingerprint" \
    --patches "$work/patches" --baseline "$work/baseline" --target-contract "$work/contract.json" \
    --probes "$work/probes.json" --output "$work/full-workflow" > "$work/workflow.json" || {
      test ! -f "$work/workflow.json" || cat "$work/workflow.json"
      exit 1
    }
  python3 - "$work/full-workflow" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1])
receipt=json.loads((p/"candidate-receipt.json").read_text())
scan=json.loads((p/"candidate.json").read_text())
assert receipt["schema"]=="appsec.source-candidate/v1"
assert scan["ArtifactType"]=="container_image"
assert scan["_appsec"]["image_id"]==receipt["candidate_image_id"]
elf=json.loads((p/"installed-elf-review.json").read_text())
assert elf["status"]=="partial_or_no_elf_payload" and elf["verified_fix_count"] is None
print("PASS distinct candidate installation receipt and verified rescan")
PY
  python3 - "$work/workflow.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["status"]=="lab_evidence_complete",r
assert r["stages"]["initial_scan"]==r["stages"]["final_scan"]=="completed"
assert r["stages"]["runtime"]=="completed"
assert r["stages"]["direct_db_review"] in ("completed","not_applicable_no_scoped_os_findings")
assert r["verified_fix_count"] is None and not r["publication_authorized"]
assert r["initial_counts"]["total"]==r["initial_counts"]["HIGH"]+r["initial_counts"]["CRITICAL"]
assert r["final_counts"]["total"]==r["final_counts"]["HIGH"]+r["final_counts"]["CRITICAL"]
print("PASS complete offline source remediation lab with real paired Trivy scans")
PY
fi
# Mixed binary versions: same source, independently versioned baseline.
# This synthetic test checks a binNMU-like version and the complete
# source/installation workflow; it is not a real util-linux build.
if test -n "${APPSEC_CI_SCANNER:-}"; then
  mkdir "$work/mixed-baseline" "$work/mixed-target"
  cp "$work/baseline/lab_1.0-1_all.deb" "$work/mixed-baseline/"
  sed -i 's/^Version: 1.0-1$/Version: 1.0-1+b1/;s/^Source: lab$/Source: lab (1.0-1)/' "$work/original-lab-common/DEBIAN/control"
  dpkg-deb --build "$work/original-lab-common" "$work/mixed-baseline/lab-common_1.0-1+b1_all.deb"
  cp "$work/mixed-baseline/"*.deb "$work/mixed-target/"
  cp "$work/target-build/Dockerfile" "$work/mixed-target/"
  docker build --network none -t appsec-ci-source-mixed-target "$work/mixed-target"
  mixed=$(docker image inspect --format '{{.Id}}' appsec-ci-source-mixed-target)
  python3 - "$work" "$mixed" <<'PY'
import hashlib,json,pathlib,subprocess,sys
root=pathlib.Path(sys.argv[1])
c=json.loads((root/"contract.json").read_text())
c["schema"]="appsec.source-build-target/v2"
c["target_image_id"]=sys.argv[2]
versions={"lab":"1.0-1","lab-common":"1.0-1+b1"}
for r in c["required_binaries"]:
    r["binary_version"]=versions[r["package"]]
(root/"mixed-contract.json").write_text(json.dumps(c))
rows=[]
for p in sorted((root/"mixed-baseline").glob("*.deb")):
    name=subprocess.check_output(["dpkg-deb","-f",str(p),"Package"],text=True).strip()
    rows.append({"package":name,"architecture":"all","version":versions[name],"file":p.name,
                 "sha256":hashlib.sha256(p.read_bytes()).hexdigest()})
(root/"mixed-baseline"/"baseline.json").write_text(json.dumps({"target_contract":c,"binaries":rows}))
PY
  python3 "$root/scripts/source-workflow.py" --allow-lab-workflow \
    --builder-image "$image" --inspector-image "$image" --scanner "$APPSEC_CI_SCANNER" \
    --db-cache "$APPSEC_CI_DB_CACHE" --reader "$APPSEC_CI_DB_READER" \
    --dsc "$work/bundle/lab_1.0-1.dsc" --keyring "$work/keyring.gpg" --fingerprint "$fingerprint" \
    --patches "$work/patches" --baseline "$work/mixed-baseline" --target-contract "$work/mixed-contract.json" \
    --probes "$work/probes.json" --output "$work/mixed-workflow" > "$work/mixed-summary.json" || {
      cat "$work/mixed-summary.json"
      exit 1
    }
  python3 - "$work/mixed-workflow" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
r=json.loads((p/"workflow-summary.json").read_text())
assert r["status"]=="lab_evidence_complete",r
receipt=json.loads((p/"candidate-receipt.json").read_text())
assert receipt["inventory"]["upgraded_count"]==2
assert receipt["inventory"]["added_count"]==receipt["inventory"]["removed_count"]==0
assert {x["package"]:x["before"] for x in receipt["inventory"]["upgrades"]}=={"lab":"1.0-1","lab-common":"1.0-1+b1"}
assert all(x["after"]=="1.0-1+zzappsec1" for x in receipt["inventory"]["upgrades"])
assert r["verified_fix_count"] is None and not r["publication_authorized"]
print("PASS mixed binary version complete source workflow",json.dumps(receipt["inventory"]))
PY
fi
# A real reverse dependency with an exact old-version pin must block APT.
sed -i 's/>= 1.0-1/= 1.0-1/' "$work/consumer/DEBIAN/control"
dpkg-deb --build "$work/consumer" "$work/target-build/lab-consumer.deb"
docker build --network none -t appsec-ci-source-target-blocked "$work/target-build"
blocked=$(docker image inspect --format '{{.Id}}' appsec-ci-source-target-blocked)
# Synthetic-only fixture rebinding to the separately built negative target.
python3 - "$work" "$blocked" <<'PY'
import json,sys,pathlib
root=pathlib.Path(sys.argv[1]); image=sys.argv[2]
contract=json.loads((root/"contract.json").read_text())
contract["target_image_id"]=image
(root/"blocked-contract.json").write_text(json.dumps(contract))
receipt_path=root/"inspect-input"/"manifest.json"
receipt=json.loads(receipt_path.read_text())
receipt["target_contract"]=contract
receipt["build_report"]["build"]["target_image_id"]=image
receipt_path.write_text(json.dumps(receipt))
inspection=json.loads((root/"inspection.json").read_text())
inspection["target_image_id"]=image
(root/"blocked-inspection.json").write_text(json.dumps(inspection))
PY
if python3 "$root/scripts/source-dependency-preflight.py" --quarantine "$work/inspect-input" --inspection "$work/blocked-inspection.json" --target-contract "$work/blocked-contract.json" > "$work/blocked.json"; then
  echo 'Pinned reverse dependency unexpectedly permitted' >&2
  exit 1
fi
python3 - "$work/blocked.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["status"]=="review_required" and not r["installation_authorized"]
assert r["reason"]=="Target command failed: /usr/bin/apt-get",r
print("PASS reverse dependency pin blocks upgrade")
PY
if python3 "$root/scripts/source-candidate.py" --allow-lab-install --quarantine "$work/inspect-input" --inspection "$work/blocked-inspection.json" --target-contract "$work/blocked-contract.json" > "$work/blocked-candidate.json"; then
  echo 'Pinned reverse dependency unexpectedly installed' >&2
  exit 1
fi
printf '\n#tampered\n' >> "$work/patches/fix.patch"
if python3 "$root/scripts/source-patch-trial.py" --image "$image" --dsc "$work/bundle/lab_1.0-1.dsc" --keyring "$work/keyring.gpg" --fingerprint "$fingerprint" --source lab --version 1.0-1 --patches "$work/patches"; then
  echo 'Tampered patch unexpectedly passed' >&2
  exit 1
fi
