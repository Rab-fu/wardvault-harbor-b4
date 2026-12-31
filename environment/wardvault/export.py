"""Baseline export helper (intentionally vulnerable).

Defects in baseline:
- Uses naive os.path.join and string prefix check (vulnerable to ../, dangling
  symlinks, and TOCTOU symlink swaps).
- Exports unredacted patient records containing sensitive columns.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def safe_write_export(
    export_root: str | Path,
    relative_path: str,
    payload: dict[str, Any],
) -> Path:
    root = Path(export_root)
    root.mkdir(parents=True, exist_ok=True)
    # BUG (baseline): naive join + no symlink/O_NOFOLLOW/dir_fd confinement!
    target = os.path.join(str(root), relative_path)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(target, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    return Path(target)
