#!/usr/bin/env python3
"""Build and package the YeeBox Go relay server for Debian/Linux.

Outputs under dist/server/<version>/:
  yeebox-server-linux-<arch>                       raw Linux binary
  yeebox-server-<version>-linux-<arch>.tar.gz      deployable package archive
  yeebox-server-<version>-linux-<arch>.tar.gz.sha256
  SHA256SUMS
  manifest.json

Each archive contains the binary, the managed-mode systemd unit and config
templates for link.pubapp.dev (Web management console enabled by default at
https://link.pubapp.dev/boss through Nginx, username + password login), the
Nginx site template, the optional inline-mode templates, the Certbot deploy
hook and the deployment guide (deploy/LINK-PUBAPP.md).
"""
import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "server")
SUPPORTED_ARCHES = ("amd64", "arm64")
ELF_MACHINE = {"amd64": 62, "arm64": 183}

# (path inside archive, source path relative to repo root, mode)
PACKAGE_TEXT_FILES = (
    ("yeebox.service", "deploy/yeebox.service", 0o644),
    ("config.example.json", "deploy/config.link.pubapp.dev.example.json", 0o644),
    ("admin-config.example.json", "deploy/admin-config.link.pubapp.dev.example.json", 0o644),
    ("config.inline.example.json", "deploy/config.example.json", 0o644),
    ("yeebox-inline.service", "deploy/yeebox-inline.service", 0o644),
    ("nginx-link.pubapp.dev.conf", "deploy/nginx-link.pubapp.dev.conf", 0o644),
    ("scripts/yeebox-cert-deploy.sh", "deploy/yeebox-cert-deploy.sh", 0o755),
    ("yeebox-connect", "tools/yeebox-connect.py", 0o755),
    ("DEPLOY.md", "deploy/LINK-PUBAPP.md", 0o644),
)

VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")


def run(cmd, cwd=None, env=None, capture=False):
    res = subprocess.run(
        cmd, cwd=cwd, env=env, text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )
    if res.returncode != 0:
        out = (res.stdout or "") + (res.stderr or "")
        raise SystemExit(f"command failed ({res.returncode}): {' '.join(cmd)}\n{out}")
    return (res.stdout or "") if capture else ""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_text(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)


def source_meta():
    commit = None
    dirty = None
    try:
        commit = run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture=True).strip() or None
        st = run(["git", "status", "--porcelain"], cwd=ROOT, capture=True)
        dirty = bool(st.strip())
    except Exception:
        pass
    return commit, dirty


def go_version():
    return run(["go", "version"], cwd=SERVER, capture=True).strip()


def check_linux_elf(path, arch):
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        raise SystemExit(f"not an ELF binary: {path}")
    if head[4] != 2:
        raise SystemExit(f"not a 64-bit ELF binary: {path}")
    machine = struct.unpack_from("<H", head, 18)[0]
    if machine != ELF_MACHINE[arch]:
        raise SystemExit(f"ELF machine {machine} does not match {arch}: {path}")


def check_go_build_info(binary, arch):
    info = run(["go", "version", "-m", binary], cwd=SERVER, capture=True)
    settings = {}
    for line in info.splitlines():
        m = re.match(r"^\s+build\s+(\S+)=(.*)$", line)
        if m:
            settings[m.group(1)] = m.group(2).strip()
    want = {"GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0"}
    for key, value in want.items():
        if settings.get(key) != value:
            raise SystemExit(
                f"unexpected build setting {key}={settings.get(key)!r} (want {value!r}) in {binary}"
            )


def package_archive(arch, version, binary_path, out_dir):
    for _, rel, _ in PACKAGE_TEXT_FILES:
        src = os.path.join(ROOT, rel)
        if not os.path.isfile(src):
            raise SystemExit(f"missing package source file: {src}")
        if rel.endswith((".sh", ".service", ".json", ".md", ".conf")):
            with open(src, "rb") as f:
                data = f.read()
            if b"\r\n" in data:
                raise SystemExit(f"text file has CRLF line endings, expected LF: {src}")

    top = f"yeebox-server-{version}-linux-{arch}"
    archive_name = f"{top}.tar.gz"
    archive_path = os.path.join(out_dir, archive_name)

    with open(binary_path, "rb") as f:
        binary_bytes = f.read()

    entries = [("yeebox-server", binary_bytes, 0o755)]
    entries.append(("VERSION", (version + "\n").encode("utf-8"), 0o644))
    for name, rel, mode in PACKAGE_TEXT_FILES:
        with open(os.path.join(ROOT, rel), "rb") as f:
            entries.append((name, f.read(), mode))

    raw_tmp = archive_path + ".tmp"
    with open(raw_tmp, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
                for name, data, mode in entries:
                    ti = tarfile.TarInfo(name=f"{top}/{name}")
                    ti.size = len(data)
                    ti.mode = mode
                    ti.mtime = 0
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = "root"
                    ti.gname = "root"
                    tar.addfile(ti, io.BytesIO(data))
    os.replace(raw_tmp, archive_path)
    return archive_path, [name for name, _, _ in entries]


def main():
    ap = argparse.ArgumentParser(description="Build and package yeebox-server for Linux")
    ap.add_argument("--version", default="1.0.0")
    ap.add_argument("--arch", default=",".join(SUPPORTED_ARCHES),
                    help="comma-separated Linux architectures: amd64,arm64 (default: both)")
    ap.add_argument("--skip-tests", action="store_true", help="skip go vet/go test before building")
    args = ap.parse_args()

    if not VERSION_RE.match(args.version):
        raise SystemExit(f"invalid version: {args.version!r} (expected MAJOR.MINOR.PATCH)")
    arches = [a.strip() for a in args.arch.split(",") if a.strip()]
    if not arches:
        raise SystemExit("no architectures selected")
    for arch in arches:
        if arch not in SUPPORTED_ARCHES:
            raise SystemExit(f"unsupported architecture: {arch} (supported: {', '.join(SUPPORTED_ARCHES)})")
    if len(set(arches)) != len(arches):
        raise SystemExit("duplicate architecture in --arch")

    if not args.skip_tests:
        print("==> go vet ./...")
        run(["go", "vet", "./..."], cwd=SERVER)
        print("==> go test ./...")
        run(["go", "test", "./..."], cwd=SERVER)

    out_dir = os.path.join(ROOT, "dist", "server", args.version)
    os.makedirs(out_dir, exist_ok=True)

    commit, dirty = source_meta()
    built_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    gov = go_version()
    manifest = {
        "schemaVersion": 1,
        "component": "yeebox-server",
        "version": args.version,
        "protocolVersion": "YB/1",
        "deploymentTarget": "Debian GNU/Linux 12 (bookworm), systemd",
        "deploymentMode": "managed-web-console",
        "adminAuth": "password-only",
        "accessDomain": "link.pubapp.dev",
        "managementEntry": "https://link.pubapp.dev/boss",
        "managementProxy": "nginx",
        "sourceCommit": commit,
        "sourceDirty": dirty,
        "builtAt": built_at,
        "goVersion": gov,
        "architectures": {},
    }

    checksum_lines = []
    for arch in arches:
        print(f"==> building linux/{arch}")
        bin_name = f"yeebox-server-linux-{arch}"
        bin_path = os.path.join(out_dir, bin_name)
        env = os.environ.copy()
        env.update({"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": arch})
        run([
            "go", "build", "-trimpath",
            "-ldflags", f"-s -w -X main.Version={args.version}",
            "-o", bin_path, "./cmd/yeebox-server",
        ], cwd=SERVER, env=env)
        try:
            os.chmod(bin_path, 0o755)
        except OSError:
            pass
        check_linux_elf(bin_path, arch)
        check_go_build_info(bin_path, arch)

        archive_path, archive_files = package_archive(arch, args.version, bin_path, out_dir)
        archive_name = os.path.basename(archive_path)
        archive_sha = sha256_file(archive_path)
        binary_sha = sha256_file(bin_path)
        write_text(archive_path + ".sha256", f"{archive_sha}  {archive_name}\n")

        checksum_lines.append(f"{binary_sha}  {bin_name}")
        checksum_lines.append(f"{archive_sha}  {archive_name}")
        manifest["architectures"][arch] = {
            "binary": bin_name,
            "binaryBytes": os.path.getsize(bin_path),
            "binarySha256": binary_sha,
            "archive": archive_name,
            "archiveBytes": os.path.getsize(archive_path),
            "archiveSha256": archive_sha,
            "archiveFiles": archive_files,
            "archiveTopDir": f"yeebox-server-{args.version}-linux-{arch}",
        }
        print(f"    binary : {bin_path} ({os.path.getsize(bin_path)} bytes, sha256={binary_sha})")
        print(f"    archive: {archive_path} ({os.path.getsize(archive_path)} bytes, sha256={archive_sha})")

    write_text(os.path.join(out_dir, "SHA256SUMS"), "\n".join(sorted(checksum_lines)) + "\n")
    write_text(
        os.path.join(out_dir, "manifest.json"),
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
    )

    # Self-check archive digests and tar members against the manifest.
    for arch, meta in manifest["architectures"].items():
        archive_path = os.path.join(out_dir, meta["archive"])
        if sha256_file(archive_path) != meta["archiveSha256"]:
            raise SystemExit(f"archive digest self-check failed: {archive_path}")
        with tarfile.open(archive_path, "r:gz") as tar:
            names = [m.name for m in tar.getmembers()]
        expected = [f"{meta['archiveTopDir']}/{n}" for n in meta["archiveFiles"]]
        if names != expected:
            raise SystemExit(f"archive member self-check failed: {archive_path}: {names}")

    print(f"packaged yeebox-server {args.version} for {', '.join(arches)}")
    print(f"  output: {out_dir}")
    print(f"  manifest: {os.path.join(out_dir, 'manifest.json')}")


if __name__ == "__main__":
    main()
