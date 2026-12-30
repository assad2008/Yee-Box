#!/usr/bin/env python3
"""Package signed YeeBox firmware artifacts for one board profile.

Run after tools/build.ps1 (or idf.py build) has produced build-<board>/.
Outputs:
  dist/<board>/<version>/factory/   serial installation files + manifest
  dist/<board>/<version>/ota/       yeebox-<board>-<version>.bin (+ .sha256)
  dist/version-manifest.json        aggregate version/sha256/board manifest

The factory directory is self-contained: flasher_args.json, flash_args,
flash_project_args and README.txt are rewritten from the board build parameters
using the packaged filenames, then verified by verify_package().
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOARDS = {
    "s3-n16r8": {
        "target": "esp32s3",
        "chip": "esp32s3",
        "project": "yb-s3-n16r8-p1",
        "layout": "s3-n16r8-p1",
        "slot_bytes": 0x400000,
        "bootloader_offset": 0x0,
        "partition_table_offset": 0x8000,
        "app_offset": 0x10000,
        "otadata_offset": 0x810000,
        "min_chip_revision": None,
        "chip_revision_note": "any supported ESP32-S3 revision",
    },
    "esp32-4m": {
        "target": "esp32",
        "chip": "esp32",
        "project": "yb-esp32-4m-p1",
        "layout": "esp32-4m-p1",
        "slot_bytes": 0x1B0000,
        "bootloader_offset": 0x1000,
        "partition_table_offset": 0x8000,
        "app_offset": 0x10000,
        "otadata_offset": 0x370000,
        "min_chip_revision": "3.0",
        "chip_revision_note": "ESP32 rev3.0 (Rev3) or newer required",
    },
}

PACKAGED_NAMES = {
    "bootloader": "bootloader.bin",
    "app": "app.bin",
    "partition-table": "partition-table.bin",
    "otadata": "ota_data_initial.bin",
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def find_idf_python():
    env_path = os.environ.get("IDF_PYTHON_ENV_PATH")
    if env_path:
        p = os.path.join(env_path, "Scripts", "python.exe")
        if os.path.exists(p):
            return p
        p = os.path.join(env_path, "bin", "python")
        if os.path.exists(p):
            return p
    return sys.executable


def run(cmd):
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise SystemExit(f"command failed: {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res.stdout


def expected_layout(info):
    app = info["app_offset"]
    slot = info["slot_bytes"]
    ota = info["otadata_offset"]
    return {
        "nvs": (0x9000, 0x6000),
        "phy_init": (0xF000, 0x1000),
        "ota_0": (app, slot),
        "ota_1": (app + slot, slot),
        "otadata": (ota, 0x2000),
        "yb_cfg": (ota + 0x2000, 0x80000),
    }


def offsets_for_board(info):
    return {
        "bootloader": (info["bootloader_offset"], PACKAGED_NAMES["bootloader"]),
        "app": (info["app_offset"], PACKAGED_NAMES["app"]),
        "partition-table": (info["partition_table_offset"], PACKAGED_NAMES["partition-table"]),
        "otadata": (info["otadata_offset"], PACKAGED_NAMES["otadata"]),
    }


def parse_build_flasher_args(build, board):
    src = os.path.join(build, "flasher_args.json")
    if not os.path.exists(src):
        raise SystemExit(f"missing build flasher args: {src} (build {board} first)")
    with open(src, encoding="utf-8") as f:
        raw = json.load(f)
    info = BOARDS[board]
    extra = raw.get("extra_esptool_args")
    if not isinstance(extra, dict):
        raise SystemExit(f"build flasher_args.json has no extra_esptool_args: {src}")
    if extra.get("chip") != info["target"]:
        raise SystemExit(
            f"build flasher_args chip {extra.get('chip')!r} does not match {board} target {info['target']!r}"
        )
    write_args = raw.get("write_flash_args")
    if not isinstance(write_args, list) or not all(isinstance(x, str) for x in write_args):
        raise SystemExit(f"build flasher_args.json has invalid write_flash_args: {src}")
    settings = raw.get("flash_settings")
    if not isinstance(settings, dict):
        settings = {}
        for i in range(0, len(write_args) - 1, 2):
            if write_args[i].startswith("--"):
                settings[write_args[i][2:]] = write_args[i + 1]
    build_files = raw.get("flash_files")
    if isinstance(build_files, dict):
        boot_entry = raw.get("bootloader")
        if not isinstance(boot_entry, dict) or "offset" not in boot_entry:
            raise SystemExit(f"build flasher_args.json missing bootloader offset: {src}")
        build_boot = int(str(boot_entry["offset"]), 0)
        if build_boot != info["bootloader_offset"]:
            raise SystemExit(
                f"{board} bootloader offset mismatch: build=0x{build_boot:x} expected=0x{info['bootloader_offset']:x}"
            )
    return {
        "write_flash_args": list(write_args),
        "flash_settings": dict(settings),
        "extra_esptool_args": dict(extra),
    }


def build_flasher_args(info, build_args):
    offsets = offsets_for_board(info)
    flash_files = {}
    sections = {}
    for key in sorted(offsets, key=lambda k: offsets[k][0]):
        off, name = offsets[key]
        flash_files[hex(off)] = name
        sections[key] = {"offset": hex(off), "file": name, "encrypted": "false"}
    return {
        "write_flash_args": build_args["write_flash_args"],
        "flash_settings": build_args["flash_settings"],
        "flash_files": flash_files,
        "bootloader": sections["bootloader"],
        "app": sections["app"],
        "partition-table": sections["partition-table"],
        "otadata": sections["otadata"],
        "extra_esptool_args": build_args["extra_esptool_args"],
    }


def flash_args_text(info, flasher_args):
    lines = [" ".join(flasher_args["write_flash_args"]).strip()]
    files = flasher_args["flash_files"]
    for off_s in sorted(files, key=lambda x: int(x, 0)):
        lines.append(f"{off_s} {files[off_s]}")
    return "\n".join(lines) + "\n"


def write_readme(info, board, version, flasher_args):
    offsets = offsets_for_board(info)
    flags = " ".join(flasher_args["write_flash_args"])
    chip = info["chip"]
    lines = [
        f"YeeBox {board} {version} serial installation",
        f"Project: {info['project']}  Layout: {info['layout']}  Target chip: {chip}",
        f"Chip requirement: {info['chip_revision_note']}",
        f"Flash settings: {flags}",
        "",
        "Packaged flash files (relative to this README; no build tree required):",
    ]
    for key in ("bootloader", "partition-table", "app", "otadata"):
        off, name = offsets[key]
        lines.append(f"  0x{off:x}  {name}  ({key})")
    lines += [
        "",
        "Install from this directory:",
        f"  python -m esptool --chip {chip} -p <PORT> -b 460800 --before default_reset "
        f"--after hard_reset write_flash {flags} \\",
    ]
    pairs = [f"0x{offsets[key][0]:x} {offsets[key][1]}" for key in
             ("bootloader", "partition-table", "app", "otadata")]
    lines.append("    " + " \\\n    ".join(pairs))
    lines += [
        "  # or simply: python -m esptool --chip " + chip +
        " -p <PORT> -b 460800 write_flash @flash_project_args",
        "",
        "Notes:",
        "1. Back up the old flash and NVS before replacing the partition layout.",
        "2. Flash bootloader.bin, partition-table.bin, app.bin and ota_data_initial.bin",
        "   using the offsets above (identical to flasher_args.json / flash_args).",
        "3. For per-device identity, run tools/provision_device.py for this board MAC and",
        "   flash the generated factory-nvs.bin to 0x9000 (fresh install only).",
        "4. The app image is RSA-3072 signed; verify manifest.json SHA-256 digests and",
        "   use only the matching board profile.",
    ]
    if info["min_chip_revision"]:
        lines.append("5. Classic ESP32 must be chip revision v3.0 (Rev3) or newer.")
    lines.append("")
    return "\n".join(lines)


def parse_partition_bin(path):
    with open(path, "rb") as f:
        data = f.read()
    entries = {}
    for i in range(0, len(data) - 31, 32):
        magic, ptype, subtype, offset, size, label, flags = struct.unpack(
            "<HBBII16sI", data[i:i + 32]
        )
        if magic != 0x50AA:
            # Reached padded area (or MD5 entry with a different layout).
            if magic == 0xEBEB:
                continue
            break
        name = label.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        entries[name] = (offset, size, ptype, subtype)
    return entries


def parse_flash_args_text(path):
    with open(path, encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    if not lines:
        raise ValueError(f"empty flash args file: {path}")
    flags = lines[0].split()
    files = {}
    for ln in lines[1:]:
        parts = ln.split()
        if len(parts) != 2:
            raise ValueError(f"bad flash args line in {path}: {ln!r}")
        off = int(parts[0], 0)
        if off in files:
            raise ValueError(f"duplicate flash offset 0x{off:x} in {path}")
        files[off] = parts[1]
    return flags, files


def verify_package(ver_dir, board, version):
    info = BOARDS[board]
    errors = []
    manifest_path = os.path.join(ver_dir, "manifest.json")
    if not os.path.exists(manifest_path):
        raise SystemExit(f"missing package manifest: {manifest_path}")
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    if manifest.get("boardId") != board or manifest.get("version") != version:
        errors.append("manifest boardId/version mismatch")
    if manifest.get("target") != info["target"] or manifest.get("projectName") != info["project"]:
        errors.append("manifest target/projectName mismatch")
    if manifest.get("layoutId") != info["layout"] or manifest.get("slotBytes") != info["slot_bytes"]:
        errors.append("manifest layout/slotBytes mismatch")

    fw = os.path.join(ver_dir, "factory", "firmware")
    ota_dir = os.path.join(ver_dir, "ota")
    required = list(PACKAGED_NAMES.values()) + ["flasher_args.json", "flash_args", "flash_project_args"]
    for name in required:
        if not os.path.isfile(os.path.join(fw, name)):
            errors.append(f"missing factory firmware file: {name}")
    readme = os.path.join(ver_dir, "factory", "README.txt")
    if not os.path.isfile(readme) or os.path.getsize(readme) == 0:
        errors.append("missing factory README.txt")
    if errors:
        raise SystemExit(f"package self-check failed for {board} {version}:\n  - " + "\n  - ".join(errors))

    expected = offsets_for_board(info)
    expected_by_off = {off: name for off, name in expected.values()}
    flasher = os.path.join(fw, "flasher_args.json")
    try:
        with open(flasher, encoding="utf-8") as f:
            fa = json.load(f)
    except Exception as exc:
        raise SystemExit(f"invalid flasher_args.json: {exc}")
    if fa.get("flash_files") != {hex(off): name for off, name in sorted(expected_by_off.items())}:
        errors.append(f"flasher_args.json flash_files mismatch: {fa.get('flash_files')}")
    for key, (off, name) in expected.items():
        sec = fa.get(key)
        if not isinstance(sec, dict) or sec.get("file") != name or int(str(sec.get("offset")), 0) != off:
            errors.append(f"flasher_args.json {key} entry mismatch")
    for off_s, name in (fa.get("flash_files") or {}).items():
        try:
            off = int(str(off_s), 0)
        except ValueError:
            errors.append(f"invalid flasher_args.json offset: {off_s}")
            continue
        if off not in expected_by_off:
            errors.append(f"unexpected flash offset in flasher_args.json: {off_s}")
        if name != expected_by_off.get(off):
            errors.append(f"unexpected filename for {off_s}: {name}")
        if not os.path.isfile(os.path.join(fw, name)):
            errors.append(f"referenced flash file missing: {name}")

    write_flags = fa.get("write_flash_args") or []
    for fname in ("flash_args", "flash_project_args"):
        path = os.path.join(fw, fname)
        try:
            flags, files = parse_flash_args_text(path)
        except Exception as exc:
            errors.append(f"{fname}: {exc}")
            continue
        if flags != write_flags:
            errors.append(f"{fname} flags differ from flasher_args.json")
        if files != expected_by_off:
            errors.append(f"{fname} offset/file map mismatch: {files}")
        for _, name in files.items():
            if not os.path.isfile(os.path.join(fw, name)):
                errors.append(f"{fname} references missing file: {name}")

    # Verify board partition CSV and the packaged binary partition table.
    parts_csv = os.path.join(ROOT, "boards", board, "partitions.csv")
    layout = expected_layout(info)
    csv_entries = {}
    if os.path.isfile(parts_csv):
        with open(parts_csv, encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or line.lower().startswith("name,"):
                    continue
                cols = [c.strip() for c in line.split(",")]
                if len(cols) < 5:
                    continue
                try:
                    csv_entries[cols[0]] = (int(cols[3], 0), int(cols[4], 0))
                except ValueError:
                    continue
        if csv_entries != layout:
            errors.append(f"partitions.csv layout mismatch: {csv_entries}")
    else:
        errors.append("missing board partitions.csv")
    try:
        bin_entries = parse_partition_bin(os.path.join(fw, PACKAGED_NAMES["partition-table"]))
        bin_layout = {k: (v[0], v[1]) for k, v in bin_entries.items()}
        if bin_layout != layout:
            errors.append(f"partition-table.bin layout mismatch: {bin_layout}")
    except Exception as exc:
        errors.append(f"partition-table.bin parse failed: {exc}")

    # Image sizes and digests.
    app_path = os.path.join(fw, PACKAGED_NAMES["app"])
    boot_path = os.path.join(fw, PACKAGED_NAMES["bootloader"])
    otadata_path = os.path.join(fw, PACKAGED_NAMES["otadata"])
    part_path = os.path.join(fw, PACKAGED_NAMES["partition-table"])
    app_size = os.path.getsize(app_path)
    if app_size <= 0 or app_size > info["slot_bytes"]:
        errors.append(f"app.bin size {app_size} outside 1..{info['slot_bytes']}")
    for p in (boot_path, part_path, otadata_path):
        if os.path.getsize(p) <= 0:
            errors.append(f"empty image: {os.path.basename(p)}")
    if os.path.getsize(otadata_path) != 0x2000:
        errors.append(f"ota_data_initial.bin size {os.path.getsize(otadata_path)} != 0x2000")

    ota_file = os.path.join(ver_dir, manifest.get("ota", {}).get("file", ""))
    if not os.path.isfile(ota_file):
        errors.append(f"missing OTA file: {ota_file}")
    else:
        if os.path.getsize(ota_file) != app_size:
            errors.append("OTA file size differs from app.bin")
        ota_sha = sha256_file(ota_file)
        app_sha = sha256_file(app_path)
        if ota_sha != app_sha:
            errors.append("OTA file digest differs from app.bin")
        if ota_sha != manifest.get("ota", {}).get("sha256"):
            errors.append("manifest OTA sha256 mismatch")
        if manifest.get("ota", {}).get("bytes") != app_size:
            errors.append("manifest OTA bytes mismatch")
        sha_file = ota_file + ".sha256"
        if not os.path.isfile(sha_file):
            errors.append("missing OTA .sha256 sidecar")
        else:
            with open(sha_file, encoding="utf-8") as f:
                side = f.read().strip().split()
            if len(side) < 2 or side[0] != ota_sha or side[1] != os.path.basename(ota_file):
                errors.append("OTA .sha256 sidecar mismatch")

    manifest_files = manifest.get("factory", {}).get("files", {})
    for name, digest in manifest_files.items():
        path = os.path.join(fw, name)
        if not os.path.isfile(path):
            errors.append(f"manifest references missing file: {name}")
        elif sha256_file(path) != digest:
            errors.append(f"manifest digest mismatch: {name}")
    for name in os.listdir(fw):
        if name not in manifest_files:
            errors.append(f"unhashed firmware file not in manifest: {name}")
    if manifest.get("factory", {}).get("readme") != "factory/README.txt":
        errors.append("manifest factory.readme mismatch")
    if manifest.get("factory", {}).get("readmeSha256") != sha256_file(readme):
        errors.append("manifest README digest mismatch")

    if errors:
        raise SystemExit(f"package self-check failed for {board} {version}:\n  - " + "\n  - ".join(errors))
    return manifest


def source_meta():
    commit = None
    dirty = None
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True
        ).stdout.strip() or None
        st = subprocess.run(
            ["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True
        )
        if st.returncode == 0:
            dirty = bool(st.stdout.strip())
    except Exception:
        pass
    return commit, dirty


def update_version_manifest(dist_root):
    entries = []
    if os.path.isdir(dist_root):
        for board in sorted(os.listdir(dist_root)):
            bdir = os.path.join(dist_root, board)
            if not os.path.isdir(bdir):
                continue
            for ver in sorted(os.listdir(bdir)):
                mpath = os.path.join(bdir, ver, "manifest.json")
                if not os.path.isfile(mpath):
                    continue
                try:
                    with open(mpath, encoding="utf-8") as f:
                        m = json.load(f)
                except Exception:
                    continue
                entries.append({
                    "boardId": m.get("boardId"),
                    "version": m.get("version"),
                    "target": m.get("target"),
                    "projectName": m.get("projectName"),
                    "layoutId": m.get("layoutId"),
                    "slotBytes": m.get("slotBytes"),
                    "bootloaderOffset": m.get("bootloaderOffset"),
                    "minChipRevision": m.get("minChipRevision"),
                    "otaFile": m.get("ota", {}).get("file"),
                    "bytes": m.get("ota", {}).get("bytes"),
                    "sha256": m.get("ota", {}).get("sha256"),
                    "sourceCommit": m.get("sourceCommit"),
                    "sourceDirty": m.get("sourceDirty"),
                    "builtAt": m.get("builtAt"),
                    "manifest": f"{board}/{ver}/manifest.json",
                })
    entries.sort(key=lambda e: (str(e.get("boardId")), _version_tuple(e.get("version"))))
    data = {
        "schemaVersion": 1,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entries": entries,
    }
    out = os.path.join(dist_root, "version-manifest.json")
    os.makedirs(dist_root, exist_ok=True)
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, out)


def _version_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except Exception:
        return (0, 0, 0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--board", required=True, choices=sorted(BOARDS))
    ap.add_argument("--version", required=True)
    ap.add_argument("--build-dir", default=None)
    ap.add_argument("--key", default=None, help="signing key used for verification")
    ap.add_argument("--notes", default="")
    ap.add_argument("--verify-only", action="store_true",
                    help="verify an already packaged dist/<board>/<version> without rebuilding")
    args = ap.parse_args()

    info = BOARDS[args.board]
    parts = args.version.split(".")
    if len(parts) != 3 or not all(p.isdigit() and 0 <= int(p) <= 65535 for p in parts):
        raise SystemExit("version must be MAJOR.MINOR.PATCH with components 0..65535")

    ver_dir = os.path.join(ROOT, "dist", args.board, args.version)
    if args.verify_only:
        verify_package(ver_dir, args.board, args.version)
        print(f"verified {args.board} {args.version}: {ver_dir}")
        return

    build = args.build_dir or os.path.join(ROOT, f"build-{args.board}")
    key = args.key or os.path.join(ROOT, "keys", f"{args.board}-signing-key.pem")
    idf_path = os.environ.get("IDF_PATH")
    if not idf_path:
        raise SystemExit("IDF_PATH is not set; activate ESP-IDF first")
    espsecure = os.path.join(idf_path, "components", "esptool_py", "esptool", "espsecure.py")
    idf_python = find_idf_python()

    app_bin = os.path.join(build, f"{info['project']}.bin")
    bootloader = os.path.join(build, "bootloader", "bootloader.bin")
    partition = os.path.join(build, "partition_table", "partition-table.bin")
    otadata = os.path.join(build, "ota_data_initial.bin")
    for p in (app_bin, bootloader, partition, otadata):
        if not os.path.exists(p):
            raise SystemExit(f"missing build artifact: {p} (build {args.board} first)")
    if not os.path.exists(key):
        raise SystemExit(f"signing key not found: {key}")
    build_args = parse_build_flasher_args(build, args.board)

    size = os.path.getsize(app_bin)
    if size > info["slot_bytes"]:
        raise SystemExit(
            f"application image {size} exceeds slot capacity {info['slot_bytes']} for {args.board}"
        )

    # Verify the signature appended by the ESP-IDF build.
    out = run([
        idf_python, espsecure, "verify_signature", "--version", "2",
        "--keyfile", key, app_bin,
    ])
    if "Signature verification successful" not in out and "success" not in out.lower():
        raise SystemExit(f"signature verification failed: {out}")

    # Verify the embedded application descriptor (project name and version).
    desc_check = subprocess.run(
        [idf_python, os.path.join(idf_path, "components", "esptool_py", "esptool", "esptool.py"),
         "image_info", "--version", "2", app_bin],
        capture_output=True, text=True,
    )
    info_text = desc_check.stdout + desc_check.stderr
    if desc_check.returncode != 0:
        raise SystemExit(f"esptool image_info failed: {info_text}")
    if info["project"] not in info_text:
        raise SystemExit(f"image project name does not match {info['project']}:\n{info_text}")
    if args.version not in info_text:
        raise SystemExit(f"image version does not match {args.version}:\n{info_text}")

    factory_dir = os.path.join(ver_dir, "factory")
    ota_dir = os.path.join(ver_dir, "ota")
    if os.path.exists(ver_dir):
        shutil.rmtree(ver_dir)
    os.makedirs(factory_dir)
    os.makedirs(ota_dir)

    ota_name = f"yeebox-{args.board}-{args.version}.bin"
    ota_bin = os.path.join(ota_dir, ota_name)
    shutil.copyfile(app_bin, ota_bin)
    ota_sha = sha256_file(ota_bin)
    with open(ota_bin + ".sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{ota_sha}  {ota_name}\n")

    firmware_dir = os.path.join(factory_dir, "firmware")
    os.makedirs(firmware_dir)
    shutil.copyfile(app_bin, os.path.join(firmware_dir, PACKAGED_NAMES["app"]))
    shutil.copyfile(bootloader, os.path.join(firmware_dir, PACKAGED_NAMES["bootloader"]))
    shutil.copyfile(partition, os.path.join(firmware_dir, PACKAGED_NAMES["partition-table"]))
    shutil.copyfile(otadata, os.path.join(firmware_dir, PACKAGED_NAMES["otadata"]))

    flasher_args = build_flasher_args(info, build_args)
    with open(os.path.join(firmware_dir, "flasher_args.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(flasher_args, f, ensure_ascii=False, indent=4)
        f.write("\n")
    args_text = flash_args_text(info, flasher_args)
    for name in ("flash_args", "flash_project_args"):
        with open(os.path.join(firmware_dir, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(args_text)
    with open(os.path.join(factory_dir, "README.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(write_readme(info, args.board, args.version, flasher_args))

    commit, dirty = source_meta()
    built_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    factory_files = {}
    for name in sorted(os.listdir(firmware_dir)):
        factory_files[name] = sha256_file(os.path.join(firmware_dir, name))
    readme_sha = sha256_file(os.path.join(factory_dir, "README.txt"))
    manifest = {
        "boardId": args.board,
        "target": info["target"],
        "chip": info["chip"],
        "projectName": info["project"],
        "layoutId": info["layout"],
        "version": args.version,
        "slotBytes": info["slot_bytes"],
        "bootloaderOffset": info["bootloader_offset"],
        "partitionTableOffset": info["partition_table_offset"],
        "appOffset": info["app_offset"],
        "otadataOffset": info["otadata_offset"],
        "minChipRevision": info["min_chip_revision"],
        "chipRevisionNote": info["chip_revision_note"],
        "flashSettings": flasher_args["flash_settings"],
        "sourceCommit": commit,
        "sourceDirty": dirty,
        "builtAt": built_at,
        "ota": {
            "file": f"ota/{ota_name}",
            "bytes": size,
            "sha256": ota_sha,
        },
        "factory": {
            "dir": "factory/firmware",
            "readme": "factory/README.txt",
            "readmeSha256": readme_sha,
            "files": factory_files,
        },
        "notes": args.notes,
    }
    for target in (os.path.join(ver_dir, "manifest.json"), os.path.join(ota_dir, "manifest.json")):
        with open(target, "w", encoding="utf-8", newline="\n") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2)
            f.write("\n")

    verify_package(ver_dir, args.board, args.version)
    update_version_manifest(os.path.join(ROOT, "dist"))
    print(f"packaged {args.board} {args.version}: app={size} bytes sha256={ota_sha}")
    print(f"  {ver_dir}")


if __name__ == "__main__":
    main()
