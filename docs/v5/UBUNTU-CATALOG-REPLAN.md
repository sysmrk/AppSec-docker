# Bounded Ubuntu automatic catalog replan

The December 7 CI observed libzstd1 change from 1.5.5+dfsg2-2build1.1
to 1.5.5+dfsg2-2ubuntu0.1 between plan and download. The downloader
correctly refused the changed transaction (exit 24).

Automatic Ubuntu trials now permit exactly one fresh plan after the
specific downloader re-simulation rejection. The fresh plan is derived
from the same immutable image and original scan with current authorized
mirrors and unchanged HIGH/CRITICAL root selection. Every new plan
undergoes the existing exact download and offline installation checks.
Other failures and repeated drift remain blocked. Explicit exact builds
remain strict; their approved plan is never silently changed. Successful
attempt evidence records plan hashes, mirror and outcome separately.
