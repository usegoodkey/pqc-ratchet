"""Inventory the exact GitHub Pages deployment tar, not a source-directory copy."""
import argparse
import hashlib
import io
import json
import re
import stat
import tarfile
import uuid
import zipfile
from pathlib import Path

LIMIT = 100 * 1024 * 1024
IMAGE = "ghcr.io/actions/jekyll-build-pages@sha256:6791ebfd912185ed59bfb5fb102664fa872496b79f87ff8b9cfba292a7345041"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def name_of(raw):
    name = raw.removeprefix("./")
    if name == ".":
        return name
    if any(x in ("", ".", "..") for x in name.split("/")) or "\\" in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError("Invalid Pages member path")
    return name


def inventory(data):
    if not data or len(data) > LIMIT:
        raise ValueError("Invalid Pages tar size")
    files, seen = {}, set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            name = name_of(member.name)
            if name in seen:
                raise ValueError("Duplicate tar member")
            seen.add(name)
            if member.isdir():
                continue
            if (name == "." or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.issparse()
                    or member.size > LIMIT or member.size < 0):
                raise ValueError("Unsupported tar member")
            contents = archive.extractfile(member).read()
            if len(contents) != member.size:
                raise ValueError("Truncated tar file")
            files[name] = {"sha256": sha(contents), "size": len(contents)}
        if any(data[archive.offset:]):
            raise ValueError("Nonzero bytes after end of tar")
    for name in ("index.html", "check.sh", "assets/css/style.css"):
        if name not in files or not files[name]["size"]:
            raise ValueError("Missing expected Pages output: " + name)
    for name in files:
        if any("/".join(name.split("/")[:i]) in files for i in range(1, len(name.split("/")))):
            raise ValueError("File used as a directory")
    return files


def unpack_zip(path, expected):
    if not re.fullmatch("[a-f0-9]{64}", expected) or path.stat().st_size > LIMIT:
        raise ValueError("Invalid native ZIP size or hash")
    blob = path.read_bytes()
    if sha(blob) != expected:
        raise ValueError("Native artifact ZIP digest mismatch")
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        entries = archive.infolist()
        if (len(entries) != 1 or entries[0].filename != "artifact.tar"
                or entries[0].is_dir() or entries[0].file_size > LIMIT
                or stat.S_IFMT(entries[0].external_attr >> 16) not in (0, stat.S_IFREG)):
            raise ValueError("Unexpected Pages artifact ZIP members")
        return archive.read(entries[0])


def record(data, docs, source, output):
    if not re.fullmatch("[a-f0-9]{40}", source):
        raise ValueError("Invalid source SHA")
    files = inventory(data)
    materials = {f"docs/{name}": sha((docs / name).read_bytes())
                 for name in ("index.html", "check.sh", "CNAME")}
    for name in ("index.html", "check.sh"):
        if files[name]["sha256"] != materials[f"docs/{name}"]:
            raise ValueError("Packaged demo differs from reviewed source")
    if (docs / "CNAME").read_text().strip() != "pqc-ratchet.peculiarventures.com":
        raise ValueError("Unexpected custom domain")
    digest = sha(data)
    output.mkdir(exist_ok=False)
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/usegoodkey/pqc-ratchet/pages/sha256:" + digest)),
        "metadata": {"lifecycles": [{"phase": "post-build"}], "component": {
            "type": "application", "name": "pqc-ratchet-pages", "bom-ref": "artifact.tar",
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "components": [{"type": "file", "name": n, "hashes": [{"alg": "SHA-256", "content": v["sha256"]}]}
                           for n, v in sorted(files.items())]}},
        "compositions": [{"aggregate": "incomplete", "assemblies": ["artifact.tar"]}],
    }
    build = {"schema": "goodkey-pages-build-record-v1", "source": source,
             "subject": {"name": "artifact.tar", "sha256": digest},
             "builder_image": IMAGE, "source_files": materials, "files": files,
             "scope": "Exact deployed file inventory. Embedded third-party composition of the checked-in demo and builder image is not asserted complete."}
    for name, obj in (("pages-payload.cdx.json", bom), ("pages-build-record.json", build)):
        (output / name).write_text(json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--zip-digest")
    parser.add_argument("--docs", type=Path, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = unpack_zip(args.archive, args.zip_digest) if args.zip_digest else args.archive.read_bytes()
    record(data, args.docs, args.source, args.output)
