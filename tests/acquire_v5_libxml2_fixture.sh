#!/usr/bin/env bash
# Historical fixture preparation only, never a production mirror fallback.
set -euo pipefail
export LC_ALL=C
root=/fixture
mkdir -p "$root/old" "$root/fixed" "$root/baseline" "$root/patches" /tmp/snapshot-lists/partial
cat > /tmp/libxml2-snapshot.list <<'EOF'
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian-security/20250715T000000Z/ bookworm-security main
deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian-security/20250715T000000Z/ bookworm-security main
deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian-security/20250905T000000Z/ bookworm-security main
EOF
# Permit expired timestamps only for this historical signed test index.
apt_snapshot() {
  apt-get -o Dir::Etc::sourcelist=/tmp/libxml2-snapshot.list -o Dir::Etc::sourceparts=/dev/null \
    -o Dir::State::lists=/tmp/snapshot-lists -o Acquire::Check-Valid-Until=false \
    -o Acquire::Retries=3 -o Acquire::https::Timeout=60 "$@"
}
apt_snapshot update
# Print authenticated index versions before selecting the exact historical source.
apt_snapshot indextargets --format '$(SITE) $(RELEASE) $(IDENTIFIER)'
apt-cache -o Dir::State::lists=/tmp/snapshot-lists -o Dir::Etc::sourcelist=/tmp/libxml2-snapshot.list -o Dir::Etc::sourceparts=/dev/null showsrc libxml2 | grep -E '^(Package|Version|Directory):'
(cd "$root/old"; apt_snapshot source --download-only --only-source libxml2=2.9.14+dfsg-1.3~deb12u2)
(cd "$root/fixed"; apt_snapshot source --download-only --only-source libxml2=2.9.14+dfsg-1.3~deb12u4)
(cd "$root/baseline"; apt_snapshot download libxml2=2.9.14+dfsg-1.3~deb12u2 libxml2-utils=2.9.14+dfsg-1.3~deb12u2)
for side in old fixed; do
  version=2.9.14+dfsg-1.3~deb12u2
  if test "$side" = fixed; then version=2.9.14+dfsg-1.3~deb12u4; fi
  dsc="$root/$side/libxml2_$version.dsc"
  home=$(mktemp -d)
  # Security uploads may be signed by Debian Maintainers or official
  # role keys rather than the Debian Developer keyring.
  # Use only locally installed Debian keyring packages; no keyserver lookup.
  keyrings=()
  for keyring in /usr/share/keyrings/debian-keyring.gpg /usr/share/keyrings/debian-maintainers.gpg /usr/share/keyrings/debian-role-keys.gpg; do
    if test -f "$keyring"; then keyrings+=(--keyring "$keyring"); fi
  done
  test "${#keyrings[@]}" -gt 0
  gpgv --homedir "$home" "${keyrings[@]}" --status-fd 1 "$dsc" > "$root/$side/signature.status"
  fingerprint=$(awk '$1=="[GNUPG:]" && $2=="VALIDSIG" {print $3}' "$root/$side/signature.status")
  [[ "$fingerprint" =~ ^[A-F0-9]{40}$ ]]
  gpg --batch --homedir "$home" --no-default-keyring "${keyrings[@]}" \
    --export "$fingerprint" > "$root/$side/keyring.gpg"
  test -s "$root/$side/keyring.gpg"
  printf '%s\n' "$fingerprint" > "$root/$side/fingerprint"
  rm -rf "$home"
  python3 /repo/scripts/verify-source-bundle.py --dsc "$dsc" --keyring "$root/$side/keyring.gpg" \
    --fingerprint "$fingerprint" --source libxml2 --version "$version" > "$root/$side/bundle-verification.json"
done
# Patch selection and extraction now use the isolated discovery command.
chmod a+r "$root"/old/* "$root"/fixed/* "$root"/baseline/*
