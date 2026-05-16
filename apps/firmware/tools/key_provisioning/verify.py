#!/usr/bin/env python3
"""
Re-verify a provisioned batch from its manifest.

Run this before a production flash session, or any time you want to audit
that the .hex files on disk still match their declared keys and hashes.
"""
import argparse
import csv
import hashlib
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:
    sys.exit("Missing dependency: pip install -r requirements.txt")

try:
    from intelhex import IntelHex
except ImportError:
    sys.exit("Missing dependency: pip install -r requirements.txt")


SENTINEL = b"OFFLINEFINDINGPUBLICKEYHERE!"
KEY_LEN = 28
CURVE = ec.SECP224R1()


def verify_row(row, base_dir):
    tag_id = row["tag_id"]
    pub_expected = bytes.fromhex(row["public_key_hex"])
    priv_bytes = bytes.fromhex(row["private_key_hex"])
    offset = int(row["patch_offset"], 16)
    hex_path = base_dir / row["firmware_path"]
    expected_sha = row["firmware_sha256"]

    priv_int = int.from_bytes(priv_bytes, "big")
    pub_rederived = (
        ec.derive_private_key(priv_int, CURVE)
        .public_key()
        .public_numbers()
        .x.to_bytes(KEY_LEN, "big")
    )
    if pub_rederived != pub_expected:
        return False, f"{tag_id}: pub re-derivation mismatch"

    if not hex_path.exists():
        return False, f"{tag_id}: firmware missing at {hex_path}"

    ih = IntelHex()
    try:
        ih.loadhex(str(hex_path))
    except Exception as e:
        return False, f"{tag_id}: .hex parse error: {e}"

    actual_sha = hashlib.sha256(ih.tobinstr()).hexdigest()
    if actual_sha != expected_sha:
        return False, f"{tag_id}: SHA256 changed (expected {expected_sha[:12]}..., got {actual_sha[:12]}...)"

    actual_bytes = bytes(ih.tobinstr(start=offset, end=offset + KEY_LEN - 1))
    if actual_bytes != pub_expected:
        return False, f"{tag_id}: bytes at offset don't match expected pub"

    if SENTINEL in ih.tobinstr():
        return False, f"{tag_id}: sentinel still present in firmware"

    return True, f"{tag_id}: OK"


def main():
    parser = argparse.ArgumentParser(description="Re-verify a provisioned batch.")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    manifest_path = Path(args.manifest).resolve()
    base_dir = manifest_path.parent

    seen_pubs = set()
    seen_privs = set()
    ok_count = 0
    fail_count = 0

    with manifest_path.open() as f:
        for row in csv.DictReader(f):
            ok, msg = verify_row(row, base_dir)
            if ok:
                ok_count += 1
                if args.verbose:
                    print(f"[ok  ] {msg}")
            else:
                fail_count += 1
                print(f"[FAIL] {msg}")

            if row["public_key_hex"] in seen_pubs:
                fail_count += 1
                print(f"[FAIL] {row['tag_id']}: duplicate public key in manifest")
            seen_pubs.add(row["public_key_hex"])
            if row["private_key_hex"] in seen_privs:
                fail_count += 1
                print(f"[FAIL] {row['tag_id']}: duplicate private key in manifest")
            seen_privs.add(row["private_key_hex"])

    print(f"\n{ok_count} ok, {fail_count} failed")
    sys.exit(0 if fail_count == 0 else 1)


if __name__ == "__main__":
    main()
