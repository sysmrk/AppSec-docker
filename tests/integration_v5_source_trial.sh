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
EOF
printf '#!/usr/bin/make -f\n%%:\n\tdh $@\n' > "$work/lab-1.0/debian/rules"
printf 'example.txt usr/share/lab/\n' > "$work/lab-1.0/debian/install"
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
python3 "$root/scripts/source-patch-trial.py" --build --image "$image" --dsc "$work/bundle/lab_1.0-1.dsc" --keyring "$work/keyring.gpg" --fingerprint "$fingerprint" --source lab --version 1.0-1 --patches "$work/patches" > "$work/build.json"
python3 - "$work/build.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r['status']=='disposable_build_completed',r
assert r['build']['status']=='built' and r['build']['local_version']=='1.0-1+appsec1'
assert any(p['package']=='lab' and p['version']=='1.0-1+appsec1' for p in r['build']['binaries'])
assert not r['build']['binary_exported'] and r['verified_fix_count'] is None
print('PASS disposable Debian binary package compilation')
PY
printf '\n#tampered\n' >> "$work/patches/fix.patch"
if python3 "$root/scripts/source-patch-trial.py" --image "$image" --dsc "$work/bundle/lab_1.0-1.dsc" --keyring "$work/keyring.gpg" --fingerprint "$fingerprint" --source lab --version 1.0-1 --patches "$work/patches"; then
  echo 'Tampered patch unexpectedly passed' >&2
  exit 1
fi
