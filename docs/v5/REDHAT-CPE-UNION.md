# Red Hat CPE union correction

The Trivy v0.77.0 detector passes normalized content sets and NVR+arch
to trivy-db's Red Hat OVAL reader. The reader unions all mapped indices;
an absent key contributes an empty list. It fails only when the union
is empty (or a database read fails).

References:
- https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/detector/ospkg/redhat/redhat.go
- https://github.com/aquasecurity/trivy-db/blob/main/pkg/vulnsrc/redhat-oval/redhat-oval.go
- https://github.com/aquasecurity/trivy-db/blob/main/pkg/db/redhat_cpe.go

The AppSec adapter previously required every key to map, blocking partial
unions. It now records mapped indices and missing keys separately, allowing
only nonempty identical unions with identical missing keys and matching
context origin for before/after scanner applicability evidence. This is
more conservative than the scanner for changed context. All missing keys
and changed unmapped keys remain unresolved; no independent vendor or
publication credit. The real UBI integration assertion remains intact,
with diagnostics for mapping coverage and threshold matches.
