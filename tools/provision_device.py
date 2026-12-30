#!/usr/bin/env python3
"""Generate per-device management certificate, private key, factory admin
baseline and a flashable NVS image for the `nvs` partition (offset 0x9000).

The generated identity lives in namespace `yb_factory`.  Factory reset wipes
the user configuration partition `yb_cfg` and restores the admin account from
this baseline while keeping the management certificate/key.

Requires Python `cryptography` (present in the ESP-IDF Python environment) and
ESP-IDF's nvs_partition_gen.py for building the binary image.
"""
import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_PASSWORD = "admin123654!"
PBKDF2_ITERATIONS = 10000
NVS_PARTITION_SIZE = 0x6000
AP_ADDRESSES = ["192.168.4.1", "192.168.50.1", "172.20.4.1"]


def norm_mac(mac: str) -> str:
    hexs = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    if len(hexs) != 12:
        raise SystemExit(f"invalid MAC address: {mac}")
    return hexs


def make_certificate(mac_hex: str, days: int = 3650):
    suffix = mac_hex[-6:]
    hostname = f"yeebox-{suffix}.local"
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "YeeBox"),
        x509.NameAttribute(NameOID.COMMON_NAME, hostname),
    ])
    alt_names = [x509.DNSName(hostname)] + [x509.IPAddress(ipaddress.ip_address(a)) for a in AP_ADDRESSES]
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    der = cert.public_bytes(serialization.Encoding.DER)
    fingerprint = hashlib.sha256(der).hexdigest()
    return hostname, cert_pem, key_pem, fingerprint


def make_admin_baseline(password: str = DEFAULT_PASSWORD):
    salt = secrets.token_bytes(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    digest = kdf.derive(password.encode("utf-8"))
    return {
        "version": 1,
        "iterations": PBKDF2_ITERATIONS,
        "salt": salt.hex(),
        "hash": digest.hex(),
    }


def find_nvs_gen(idf_path: str):
    candidate = os.path.join(
        idf_path, "components", "nvs_flash", "nvs_partition_generator", "nvs_partition_gen.py"
    )
    if os.path.exists(candidate):
        return candidate
    raise SystemExit("nvs_partition_gen.py not found under IDF_PATH")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mac", required=True, help="device Wi-Fi station MAC (e.g. 1c:29:04:4e:a7:60)")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--password", default=DEFAULT_PASSWORD, help="factory default admin password")
    ap.add_argument("--idf-path", default=os.environ.get("IDF_PATH", ""))
    ap.add_argument("--port", default="", help="optional serial port to read MAC with esptool")
    args = ap.parse_args()

    mac_hex = norm_mac(args.mac)
    if args.port and not args.mac:
        raise SystemExit("provide --mac")
    idf_path = args.idf_path
    if not idf_path:
        raise SystemExit("IDF_PATH is not set; activate ESP-IDF first")

    hostname, cert_pem, key_pem, fingerprint = make_certificate(mac_hex)
    baseline = make_admin_baseline(args.password)

    os.makedirs(args.out, exist_ok=True)
    # Write CSV + PEMs into a temp dir, then build the NVS image.
    with tempfile.TemporaryDirectory() as tmp:
        cert_path = os.path.join(tmp, "cert.pem")
        key_path = os.path.join(tmp, "key.pem")
        with open(cert_path, "w", encoding="ascii", newline="\n") as f:
            f.write(cert_pem)
        with open(key_path, "w", encoding="ascii", newline="\n") as f:
            f.write(key_pem)
        csv_path = os.path.join(tmp, "factory.csv")
        with open(csv_path, "w", encoding="utf-8", newline="\n") as f:
            f.write("key,type,encoding,value\n")
            f.write("yb_factory,namespace,,\n")
            f.write(f"cert_pem,file,string,{cert_path}\n")
            f.write(f"key_pem,file,string,{key_path}\n")
            f.write(f"cert_sha,data,string,{fingerprint}\n")
            f.write(f"hostname,data,string,{hostname}\n")
            f.write(f"adm_ver,data,u32,{baseline['version']}\n")
            f.write(f"adm_iter,data,u32,{baseline['iterations']}\n")
            f.write(f"adm_salt,data,string,{baseline['salt']}\n")
            f.write(f"adm_hash,data,string,{baseline['hash']}\n")
        out_bin = os.path.join(args.out, "factory-nvs.bin")
        nvs_gen = find_nvs_gen(idf_path)
        cmd = [sys.executable, nvs_gen, "generate", csv_path, out_bin, hex(NVS_PARTITION_SIZE)]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0 or not os.path.exists(out_bin):
            raise SystemExit(f"nvs_partition_gen failed:\n{res.stdout}\n{res.stderr}")

    identity = {
        "mac": mac_hex,
        "hostname": hostname,
        "certSha256": fingerprint,
        "factoryNvsImage": "factory-nvs.bin",
        "factoryNvsOffset": "0x9000",
        "factoryNvsSize": NVS_PARTITION_SIZE,
        "adminDefaultPassword": args.password,
    }
    with open(os.path.join(args.out, "identity.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(identity, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.chmod(os.path.join(args.out, "identity.json"), 0o600)
    print(f"device {mac_hex}: certificate CN={hostname} sha256={fingerprint}")
    print(f"wrote {out_bin}")
    print(f"wrote {os.path.join(args.out, 'identity.json')}")
    print("flash with: esptool.py write_flash 0x9000 factory-nvs.bin")


if __name__ == "__main__":
    main()
