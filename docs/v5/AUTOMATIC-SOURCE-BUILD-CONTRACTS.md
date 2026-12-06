# Automatically derived source build research contracts

On a successful V5 direct DB comparison, the Worker derives contracts for
residual Debian source packages from the final full package inventory that
has just matched native dpkg identities. The immutable local candidate
image ID and platform are checked with Docker inspect. The report includes
all installed binary siblings of the same source/version, even those
without a vulnerability. Mixed source revisions and unsupported binary
architectures are blocked. No application name is used.

The current source-build pilot only supports Debian 12/13 linux/amd64.
Other OS and language dependency adapters need separate implementations.
The JSON contracts are persisted in the direct DB review; HTML summarizes
them. They can be used as operator inputs to the offline lab helper.
Automatic worker execution, authenticated source/patch acquisition, binary
export, installation, ABI tests and actual fix verification are not enabled.
No publication permission or changes to scanner counts.
