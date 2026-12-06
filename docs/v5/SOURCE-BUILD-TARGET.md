# Image-independent source build target contract

AppSec targets arbitrary container images, not NGINX. Application name is not
a source-build routing parameter. Existing native binary remediation adapters
are separate from source build support. This lab source builder supports
Debian 12 and 13 only, with a matching native builder architecture.

--build now requires --target-contract with schema
appsec.source-build-target/v1, immutable target_image_id, distribution,
release, architecture, source, source_version and required_binaries
(list of installed binary package/architecture pairs belonging to the source).
The operator must derive this list from the full target inventory, not just
vulnerable binaries. The current helper does not authenticate this operator
input or inspect the target image itself. A mismatched builder release or
architecture blocks the build. Missing required binary outputs block success;
extra outputs are listed and never automatically authorized for installation.
This is not dependency closure, ABI validation or independent provenance.
The CI fixture builds two binary packages from one source package.
No artifacts are exported or installed. Ubuntu, RPM, APK and application
dependency source builds require separate adapters and validation. Unsupported
images must not be mutated using Debian rules.
