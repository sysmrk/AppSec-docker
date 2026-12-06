# Source comparison acceptance gate

The December 6 WSL curl case has four residual occurrences. This lab helper
compares files, not package version strings. It deliberately cannot authorize
a VEX statement or modify scan counts.

Official inputs:
- https://packages.debian.org/source/trixie-backports/curl (exact source version
  8.21.0-2~bpo13+1, upstream archive, detached upstream signature and Debian
  packaging archive)
- https://sources.debian.org/patches/curl/8.21.0-2~bpo13%2B1/
- https://curl.se/docs/CVE-2026-12064.html
- https://curl.se/docs/CVE-2026-8458.html

In an isolated trusted lab, authenticate the upstream release and Debian
Sources index, verify exact source archive checksums, unpack with dpkg-source
and confirm the quilt series was applied. Do not execute maintainer scripts
or build scripts during comparison. Authenticate the fix commits and confirm
their ancestry in the reference release. Generate a JSON array of reviewed
relative paths (for example from git diff-tree on each verified fix commit).
Include every security-relevant changed file, not only a matching hunk.
Then run:

    python3 scripts/source-file-comparison.py --upstream /path/to/upstream \
      --distribution /path/to/debian-source --paths /path/to/affected-files.json

Different files may still contain equivalent fixes; inspect manually.
Identical files do not prove that the compiled binary came from those
sources, or that a different part of the distribution patch set did not
alter applicability. The helper does not validate archive signatures,
commit ancestry, completeness of the input path list, or build provenance.
The actual Debian/upstream file comparison has not yet been performed.

CVE-2026-12064 touches src/config2setopts.c plus documentation and tests;
CVE-2026-8458 changes multiple lib/ authentication and connection files.
Use exact commit diffs from upstream, not this abbreviated description.
No package mutation or automatic scanner suppression is enabled.
