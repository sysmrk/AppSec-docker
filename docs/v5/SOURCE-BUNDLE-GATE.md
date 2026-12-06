# Offline source bundle gate

Use scripts/verify-source-bundle.py to authenticate a Debian 3.0 (quilt)
source upload before source extraction or build. Obtain the exact .dsc and
all referenced archives from an approved source, and independently authenticate
the uploader keyring and exact signing fingerprint. Do not trust a key
downloaded from the same unauthenticated location as a source bundle.

Example (util-linux from the WSL report):

    python3 scripts/verify-source-bundle.py \
      --dsc /trusted/source/util-linux_2.41.5-0+deb13u1.dsc \
      --keyring /trusted/keys/uploader.gpg \
      --fingerprint PINNED_SIGNING_FINGERPRINT \
      --source util-linux --version 2.41.5-0+deb13u1

Requires gpgv. The gate validates a signed DSC, exact source identity,
size and SHA256 of each archive, and rejects unexpected paths and symlinks.
A signing subkey fingerprint must be pinned if that subkey signed the DSC.
The fixture tests mock signature validation; a real signed-bundle test is
still required. This is an offline lab helper, not a Worker integration.
A valid uploader signature is not signed APT suite membership; independently
verify the Sources index and InRelease. Recheck hashes before extracting
in a sandbox (inputs must not be concurrently writable). No source archives
are extracted or code executed here. No patch, build, or binary provenance
is verified, and no scanner findings are changed.
