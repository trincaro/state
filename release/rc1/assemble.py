"""Assemble the explicit preview inventory; never export the repository."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tomllib

SOURCE = "00b5bb8210791aaca137108a3abc576193a5d6f2"
PREFIX = "trincaro-state-0.1.0-rc.1"
ROOT = Path(__file__).resolve().parent
OUT = Path(sys.argv[1])


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def git(*args):
    return subprocess.check_output(["git", *args])


OUT.mkdir(mode=0o700)
paths = (ROOT / "paths").read_text().splitlines()
if len(paths) != 88 or paths != sorted(set(paths)):
    raise ValueError("inventory")
sbom = json.loads((ROOT / "components.json").read_text())
files = {}
with tarfile.open(fileobj=(stream := io.BytesIO()), mode="w", format=tarfile.GNU_FORMAT) as tar:
    for name in paths:
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or path.as_posix() != name:
            raise ValueError(name)
        if not git("ls-tree", SOURCE, "--", name).startswith(b"100644 blob "):
            raise ValueError("not a regular source file: " + name)
        data = git("show", SOURCE + ":" + name)
        info = tarfile.TarInfo(PREFIX + "/" + name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
        files[name] = sha(data)
        if name in {"LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "DEPENDENCIES.tsv",
                    "RELEASE.md", "SECURITY.md", "OPERATIONS.md", "VERIFY.md"}:
            (OUT / name).write_bytes(data)

lock = tomllib.loads(git("show", SOURCE + ":Cargo.lock").decode())["package"]
if lock != [{k: p[k] for k in ("name", "version", "source", "checksum", "dependencies") if k in p}
            for p in sbom["lock"]]:
    raise ValueError("component inventory differs from lock")
blob = subprocess.check_output(["gzip", "-n", "-9"], input=stream.getvalue())
archive = PREFIX + ".tar.gz"
(OUT / archive).write_bytes(blob)
sbom.update(files=files, revision=SOURCE, sha256=sha(blob), artifact=archive)
write("SBOM.json", sbom)
write("PROVENANCE.json", dict(source=SOURCE,
      repository="https://github.com/trincaro/state",
      tag="v0.1.0-rc.1", archive=archive, sha256=sha(blob), lock=files["Cargo.lock"],
      sbom=sha((OUT / "SBOM.json").read_bytes()),
      recipe="release/rc1/assemble.py; sorted regular Git blobs, GNU tar epoch 0, gzip -n -9",
      target="Linux x86_64 embedded Rust source, not a binary build",
      profiles=["authority-redb", "JSON-only"]))
manifest = "".join(f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(OUT.iterdir()))
(OUT / "SHA256SUMS").write_text(manifest)
print(sha(manifest.encode()))
