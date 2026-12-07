#!/usr/bin/env bash
# Historical fixture preparation only, never a production mirror fallback.
set -euo pipefail
export LC_ALL=C
root=/fixture
mkdir -p "$root/old" "$root/fixed" "$root/baseline" "$root/patches" /tmp/snapshot-lists/partial
cat > /tmp/expat-snapshot.list <<'EOF'
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian/20240801T000000Z/ bookworm main
deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian/20240801T000000Z/ bookworm main
deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian-security/20240920T000000Z/ bookworm-security main
EOF
# Permit expired timestamps only for this historical signed test index.
apt_snapshot() {
  apt-get -o Dir::Etc::sourcelist=/tmp/expat-snapshot.list -o Dir::Etc::sourceparts=/dev/null \
    -o Dir::State::lists=/tmp/snapshot-lists -o Acquire::Check-Valid-Until=false \
    -o Acquire::Retries=3 -o Acquire::https::Timeout=60 "$@"
}
apt_snapshot update
# Print authenticated index versions before selecting the exact historical source.
apt_snapshot indextargets --format '$(SITE) $(RELEASE) $(IDENTIFIER)'
apt-cache -o Dir::State::lists=/tmp/snapshot-lists -o Dir::Etc::sourcelist=/tmp/expat-snapshot.list -o Dir::Etc::sourceparts=/dev/null showsrc expat | grep -E '^(Package|Version|Directory):'
(cd "$root/old"; apt_snapshot source --download-only --only-source expat=2.5.0-1)
(cd "$root/fixed"; apt_snapshot source --download-only --only-source expat=2.5.0-1+deb12u1)
(cd "$root/baseline"; apt_snapshot download expat=2.5.0-1 libexpat1=2.5.0-1)
for side in old fixed; do
  version=2.5.0-1
  if test "$side" = fixed; then version=2.5.0-1+deb12u1; fi
  dsc="$root/$side/expat_$version.dsc"
  home=$(mktemp -d)
  gpgv --homedir "$home" --keyring /usr/share/keyrings/debian-keyring.gpg --status-fd 1 "$dsc" > "$root/$side/signature.status"
  fingerprint=$(awk '$1=="[GNUPG:]" && $2=="VALIDSIG" {print $3}' "$root/$side/signature.status")
  [[ "$fingerprint" =~ ^[A-F0-9]{40}$ ]]
  gpg --batch --homedir "$home" --no-default-keyring --keyring /usr/share/keyrings/debian-keyring.gpg \
    --export "$fingerprint" > "$root/$side/keyring.gpg"
  test -s "$root/$side/keyring.gpg"
  printf '%s\n' "$fingerprint" > "$root/$side/fingerprint"
  rm -rf "$home"
  python3 /repo/scripts/verify-source-bundle.py --dsc "$dsc" --keyring "$root/$side/keyring.gpg" \
    --fingerprint "$fingerprint" --source expat --version "$version" > "$root/$side/bundle-verification.json"
done
dpkg-source --no-check --no-copy -x "$root/fixed/expat_2.5.0-1+deb12u1.dsc" /tmp/fixed-expat
test -f /tmp/fixed-expat/debian/patches/CVE-2024-45490.patch
cp /tmp/fixed-expat/debian/patches/CVE-2024-45490.patch "$root/patches/"
python3 - "$root/patches" <<'PY'
import hashlib,json,pathlib,sys
p=pathlib.Path(sys.argv[1])/"CVE-2024-45490.patch"
(p.parent/"patches.json").write_text(json.dumps([{"file":p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}]))
PY
chmod a+r "$root"/old/* "$root"/fixed/* "$root"/baseline/* "$root"/patches/*
