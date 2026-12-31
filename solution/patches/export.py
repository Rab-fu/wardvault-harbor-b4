"""Hardened TOCTOU-safe export writer anchored via dir_fd + O_NOFOLLOW."""

from __future__ import annotations

import errno
import json
import os
import stat
from pathlib import Path
from typing import Any

from .models import WardVaultError


def _open_root_fd(export_root: Path) -> int:
    export_root.mkdir(parents=True, exist_ok=True)
    # Refuse if export_root itself is a symlink
    st = os.lstat(str(export_root))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise WardVaultError("PATH_ESCAPE", "export_root must be a real non-symlink directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        return os.open(str(export_root), flags)
    except OSError as exc:
        raise WardVaultError("PATH_ESCAPE", f"Cannot safely open export_root: {exc}") from exc


def _validate_relative_parts(relative_path: str) -> list[str]:
    if not isinstance(relative_path, str) or not relative_path:
        raise WardVaultError("PATH_ESCAPE", "Empty export path")
    if "\x00" in relative_path:
        raise WardVaultError("PATH_ESCAPE", "NUL byte in export path")
    if relative_path.startswith("/") or relative_path.startswith("\\"):
        raise WardVaultError("PATH_ESCAPE", "Absolute export path is forbidden")
    if relative_path.endswith("/") or relative_path.endswith("\\"):
        raise WardVaultError("PATH_ESCAPE", "Export path must name a file, not a directory")
    normalized = relative_path.replace("\\", "/")
    parts = normalized.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise WardVaultError("PATH_ESCAPE", f"Unsafe path component: {part!r}")
    return parts


def safe_write_export(
    export_root: str | Path,
    relative_path: str,
    payload: dict[str, Any],
) -> Path:
    parts = _validate_relative_parts(relative_path)
    root = Path(export_root)
    cur_fd = _open_root_fd(root)
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise WardVaultError("PATH_ESCAPE", f"Cannot create directory {seg!r}: {exc}") from exc
                try:
                    next_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                except OSError as exc:
                    raise WardVaultError("PATH_ESCAPE", f"Unsafe directory component {seg!r}: {exc}") from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES):
                    raise WardVaultError("PATH_ESCAPE", f"Symlink or non-directory component rejected: {seg!r}") from exc
                raise WardVaultError("PATH_ESCAPE", f"Unsafe directory traversal at {seg!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = next_fd

        leaf = parts[-1]
        # Explicitly inspect existing leaf (including dangling symlink!) via lstat relative to cur_fd
        try:
            st = os.lstat(leaf, dir_fd=cur_fd)
            if stat.S_ISLNK(st.st_mode):
                raise WardVaultError("PATH_ESCAPE", f"Symlink/dangling symlink target rejected: {leaf!r}")
            if not stat.S_ISREG(st.st_mode):
                raise WardVaultError("PATH_ESCAPE", f"Non-regular target rejected: {leaf!r}")
        except FileNotFoundError:
            pass

        # Write atomically via O_CREAT|O_EXCL|O_NOFOLLOW strictly inside cur_fd (TOCTOU-immune!)
        data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        try:
            out_fd = os.open(
                leaf,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=cur_fd,
            )
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EEXIST, errno.EISDIR):
                # Re-check if target is symlink or already exists
                try:
                    st2 = os.lstat(leaf, dir_fd=cur_fd)
                    if stat.S_ISLNK(st2.st_mode):
                        raise WardVaultError("PATH_ESCAPE", f"Refusing symlink target: {leaf!r}") from exc
                except FileNotFoundError:
                    pass
                raise WardVaultError("PATH_ESCAPE", f"Refusing unsafe or existing target {leaf!r}: {exc}") from exc
            raise WardVaultError("PATH_ESCAPE", f"Safe export open failed for {leaf!r}: {exc}") from exc

        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(out_fd, view[written:])
            os.fsync(out_fd)
        finally:
            os.close(out_fd)
        os.fsync(cur_fd)
        return root.joinpath(*parts)
    finally:
        os.close(cur_fd)
