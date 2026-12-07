"""Resolve immutable commit contents without checking out or executing the reviewed repository."""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path, PureWindowsPath


def source_root(repo: Path, intake: dict | None) -> Path:
    snapshot = (intake or {}).get("source_snapshot")
    if snapshot:
        path = Path(snapshot).resolve()
        if not path.is_dir():
            raise ValueError("review snapshot is unavailable; run Stage 0 again")
        return path
    return repo.resolve()


def resolve_commit(repo: Path, ref: str) -> str:
    res = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "--end-of-options",
                          ref + "^{commit}"], capture_output=True, timeout=30)
    if res.returncode:
        raise ValueError(f"cannot resolve Git commit {ref!r}")
    return res.stdout.decode("ascii").strip()


def snapshot_commit(repo: Path, commit: str, work: Path) -> Path:
    work.mkdir(parents=True, exist_ok=True)
    snapshot = Path(tempfile.mkdtemp(prefix=".source-" + commit[:12] + "-", dir=work)).resolve()
    listing = subprocess.run(["git", "-C", str(repo), "ls-tree", "-rz", commit],
                             capture_output=True, check=True, timeout=60).stdout
    # Copy regular blobs only. No checkout filters, hooks, symbolic links or submodules.
    with subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        assert proc.stdin and proc.stdout
        try:
            for entry in listing.split(b"\0"):
                if not entry:
                    continue
                meta, raw_name = entry.split(b"\t", 1)
                mode, kind, oid = meta.split()
                if kind != b"blob" or mode not in (b"100644", b"100755"):
                    continue
                name = os.fsdecode(raw_name)
                parts = name.split("/")
                if (PureWindowsPath(name).drive or "\\" in name or
                        any(p in ("", ".", "..") or p.lower() == ".git" for p in parts)):
                    raise ValueError(f"unsupported path in Git tree: {name!r}")
                dest = (snapshot / name).resolve()
                if not dest.is_relative_to(snapshot):
                    raise ValueError(f"invalid Git tree path: {name!r}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                proc.stdin.write(oid + b"\n")
                proc.stdin.flush()
                received, typ, size = proc.stdout.readline().split()
                if (received, typ) != (oid, b"blob"):
                    raise ValueError("unexpected Git object response")
                remaining = int(size)
                with dest.open("xb") as f:
                    while remaining:
                        block = proc.stdout.read(min(remaining, 1024 * 1024))
                        if not block:
                            raise ValueError("truncated Git object")
                        f.write(block)
                        remaining -= len(block)
                if proc.stdout.read(1) != b"\n":
                    raise ValueError("invalid Git object boundary")
        finally:
            proc.stdin.close()
            proc.stdout.close()
        if proc.wait() != 0:
            raise ValueError("could not read Git tree")
    return snapshot
