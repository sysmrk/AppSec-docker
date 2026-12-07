# Paired source candidate runtime probes

The local lab helper source-runtime-review.py requires a prepared candidate
receipt, an explicit operator-approved JSON probe manifest, and
--allow-lab-runtime. It never guesses an application by image name or
automatically runs the original entrypoint. Probes specify name, absolute
executable and argv, timeout_seconds, baseline and candidate expected
exit_code (zero) and stdout_sha256. Empty suites are rejected. Both images
are checked separately in restricted networkless read-only containers,
using the default configured user. Output is bounded and only hashes and
lengths are reported. Run on a dedicated lab VM; image code is still executed.

A failed baseline is not a candidate regression verdict. A failed
candidate is not accepted. Passing explicitly configured probes does not
prove full service behavior, network/API/DB interactions, ABI or CVE fixes.
Service-oriented tests requiring network, data or writes require separate
explicitly approved isolated profiles; not implemented. No automatic
Worker or publication integration.
