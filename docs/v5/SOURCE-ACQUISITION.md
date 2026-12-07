# Exact source input acquisition (lab only)

Use scripts/source-acquire.py --help on the dedicated lab host with the
target contract exported from source-worklist. Explicitly specify the
trusted preloaded Debian acquisition image ID, newer reference source
version, both independently trusted keyrings and upload signer fingerprints,
ordered --mirror options, a new --output directory and --allow-lab-acquisition.

For the domestic environment set APPSEC_PACKAGE_REGION=iran and
APPSEC_PACKAGE_NETWORK=appsec-mtu-test. Pass the configured allowed mirror
order explicitly. No global mirror fallback in iran mode. APT reads only
the selected Debian release's main, updates, security and backports
indices, with signatures, Valid-Until, TLS and package hash validation.
Downloads exact original/reference source bundles and all baseline sibling
binary pins. Source DSC signatures and manifest hashes are additionally
verified against independently supplied upload keys. Baseline archive
metadata is checked without installation. A missing exact version or
transport failure may advance to the next authorized mirror. Signature,
integrity and other errors stop. No historical snapshot or other release
fallback. All successful inputs are staged privately; incomplete output
is not published to the requested directory.

No build, target image execution, patch selection, CVE credit or Worker
automation. APT authenticates index downloads but this helper does not
retain independent signed index proofs for each archive. Disk consumption
during download/copy is not strictly capped; final inputs have bounded
size checks. Run on a disposable lab host with disk quotas. APT sources
and developer keyring availability depend on the actual mirrors and
operator trust configuration. Output directories are private; stage
read-only copies for UID 65534 before the source workflow. The live
Iranian mirrors have not been tested here. Unit tests cover policy and
fallback; real source acquisition through this helper still needs a
live test. Explicit reference version and CVE-to-patch selection remain
operator inputs.
