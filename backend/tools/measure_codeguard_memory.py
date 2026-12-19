"""Measure peak memory of one worst-case Code Guard analysis: scanner parent + parser child
(chat.md #98). Linux only (getrusage ru_maxrss is in KiB there).

    cd backend && python -m tools.measure_codeguard_memory

Imports the whole scanner app, as uvicorn would, then analyses a synthetic tarball at the
compressed cap (MAX_TARBALL) of incompressible text files (so every file is read, scanned for
secrets and dropped), and a second one at the expanded cap (MAX_EXPANDED) of highly compressible
text. Prints peak RSS of the parent and of the child, in MiB, as JSON."""
import base64
import gzip
import io
import json
import os
import resource
import tarfile

import scanner.main  # noqa: F401  the real scanner process imports all of this
from scanner import codeguard as cg

SHA = "0123456789abcdef0123456789abcdef01234567"


def tarball(make_file, budget_compressed: int | None, budget_expanded: int | None) -> bytes:
    raw = io.BytesIO()
    gz = gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=6)
    expanded = 0
    with tarfile.open(fileobj=gz, mode="w|") as tar:
        i = 0
        while True:
            data = make_file(i)
            if budget_expanded and expanded + len(data) + 1024 > budget_expanded:
                break
            if budget_compressed and raw.tell() + len(data) > budget_compressed:
                break
            info = tarfile.TarInfo(f"octo-demo-{SHA[:7]}/src/f{i}.py")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
            expanded += len(data) + 512
            i += 1
    gz.close()
    return raw.getvalue()


def random_text(i: int) -> bytes:  # ~1 MiB of base64 lines: compresses only ~25%
    return b"\n".join(base64.b64encode(os.urandom(750)) for _ in range(1000))[: cg.MAX_FILE]


def repetitive_text(i: int) -> bytes:
    return (b"x = 'hello world'  # ordinary code line\n" * 25_000)[: cg.MAX_FILE]


def main() -> dict:
    out = {}
    for name, maker, comp, exp in (("incompressible_at_tarball_cap", random_text, cg.MAX_TARBALL - 64 * 1024, None),
                                   ("compressible_at_expanded_cap", repetitive_text, None, cg.MAX_EXPANDED)):
        tar = tarball(maker, comp, exp)
        result = cg.analyse_isolated(tar, SHA)
        out[name] = {"tarball_mib": round(len(tar) / 2**20, 1), "complete": result.get("complete"),
                     "reason": result.get("reason")}
        del tar, result
    out["parent_peak_mib"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
    out["child_peak_mib"] = round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 1)
    return out


if __name__ == "__main__":
    print(json.dumps(main()))
