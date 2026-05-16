#!/usr/bin/env python3
"""
OpenHaystack tag provisioning.

Generates N P-224 key pairs, patches each one into a copy of full_dfu.hex,
runs all verification checks, and writes per-tag artifacts plus a manifest.
"""
import argparse
import base64
import copy
import csv
import hashlib
import json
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


def find_sentinel(ih):
    """Verification #1 — sentinel must occur exactly once in the template."""
    occurrences = []
    for start, end in ih.segments():
        segment = ih.tobinstr(start=start, end=end - 1)
        offset = 0
        while True:
            idx = segment.find(SENTINEL, offset)
            if idx == -1:
                break
            occurrences.append(start + idx)
            offset = idx + 1
    if not occurrences:
        raise RuntimeError(
            f"Sentinel {SENTINEL!r} not found in template. "
            "Compile firmware with the default public_key value."
        )
    if len(occurrences) > 1:
        addrs = ", ".join(f"0x{a:X}" for a in occurrences)
        raise RuntimeError(f"Sentinel found {len(occurrences)} times at {addrs}.")
    return occurrences[0]


def generate_keypair():
    """Generate one P-224 keypair. Includes verifications #2 and #10."""
    priv = ec.generate_private_key(CURVE)
    priv_value = priv.private_numbers().private_value
    pub_x = priv.public_key().public_numbers().x

    # #10 — `cryptography` only emits points on the curve, but assert range
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001
    if not (0 < pub_x < p):
        raise RuntimeError("Generated pub.x out of field range")

    priv_bytes = priv_value.to_bytes(KEY_LEN, "big")
    pub_bytes = pub_x.to_bytes(KEY_LEN, "big")

    # #2 — re-derive pub from priv and compare
    rederived = ec.derive_private_key(priv_value, CURVE).public_key().public_numbers().x
    if rederived != pub_x:
        raise RuntimeError("Re-derivation mismatch (RNG or library bug)")

    return priv_bytes, pub_bytes


def patch_hex(template, address, new_bytes):
    """Return a new IntelHex with `new_bytes` written at `address`."""
    patched = copy.deepcopy(template)
    for i, b in enumerate(new_bytes):
        patched[address + i] = b
    return patched


def verify_patch(patched, address, expected, template_size):
    """Verifications #4 (readback), #5 (sentinel gone), #6 (size unchanged)."""
    readback = bytes(patched.tobinstr(start=address, end=address + KEY_LEN - 1))
    if readback != expected:
        raise RuntimeError(f"Readback mismatch: {readback.hex()} != {expected.hex()}")
    if SENTINEL in patched.tobinstr():
        raise RuntimeError("Sentinel still present after patch")
    new_size = patched.maxaddr() - patched.minaddr() + 1
    if new_size != template_size:
        raise RuntimeError(f"Size drift: {new_size} != {template_size}")


def write_hex_and_verify(patched, path):
    """Verification #7 — .hex round-trip parse must equal the in-memory data."""
    patched.write_hex_file(str(path))
    reloaded = IntelHex()
    reloaded.loadhex(str(path))
    if reloaded.tobinstr() != patched.tobinstr():
        raise RuntimeError("Round-trip mismatch on written .hex")
    return hashlib.sha256(reloaded.tobinstr()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description="Provision OpenHaystack tags.")
    parser.add_argument("--template", required=True, help="Path to full_dfu.hex")
    parser.add_argument("--count", type=int, required=True, help="Number of tags")
    parser.add_argument("--out", default="./out", help="Output directory")
    parser.add_argument("--start", type=int, default=1, help="First tag index")
    parser.add_argument("--dry-run", action="store_true",
                        help="Verification #9 — run all checks without writing files")
    args = parser.parse_args()

    template_path = Path(args.template).resolve()
    if not template_path.exists():
        sys.exit(f"Template not found: {template_path}")

    template = IntelHex()
    template.loadhex(str(template_path))
    template_size = template.maxaddr() - template.minaddr() + 1

    print(f"[info] Template: {template_path}")
    print(f"[info] Span:     0x{template.minaddr():X} - 0x{template.maxaddr():X} ({template_size} bytes)")

    address = find_sentinel(template)
    print(f"[ok  ] #1 Sentinel found exactly once at 0x{address:X}")

    out_dir = Path(args.out).resolve()
    keys_dir = out_dir / "keys"
    fw_dir = out_dir / "firmware"
    manifest_path = out_dir / "manifest.csv"
    if not args.dry_run:
        keys_dir.mkdir(parents=True, exist_ok=True)
        fw_dir.mkdir(parents=True, exist_ok=True)

    seen_pubs = set()
    seen_privs = set()
    rows = []

    for i in range(args.start, args.start + args.count):
        tag_id = f"tag_{i:04d}"
        priv_bytes, pub_bytes = generate_keypair()

        # #3 — uniqueness across batch
        if pub_bytes in seen_pubs or priv_bytes in seen_privs:
            raise RuntimeError(f"Duplicate key at {tag_id} (RNG anomaly)")
        seen_pubs.add(pub_bytes)
        seen_privs.add(priv_bytes)

        patched = patch_hex(template, address, pub_bytes)
        verify_patch(patched, address, pub_bytes, template_size)

        hashed_adv = base64.b64encode(hashlib.sha256(pub_bytes).digest()).decode("ascii")

        if args.dry_run:
            print(f"[dry ] {tag_id} pub={pub_bytes.hex()[:16]}... ok")
            continue

        hex_path = fw_dir / f"{tag_id}.hex"
        fw_sha = write_hex_and_verify(patched, hex_path)

        key_data = {
            "tag_id": tag_id,
            "private_key_hex": priv_bytes.hex(),
            "public_key_hex": pub_bytes.hex(),
            "private_key_b64": base64.b64encode(priv_bytes).decode("ascii"),
            "advertisement_key_b64": base64.b64encode(pub_bytes).decode("ascii"),
            "hashed_adv_b64": hashed_adv,
        }
        (keys_dir / f"{tag_id}.json").write_text(json.dumps(key_data, indent=2))

        rows.append({
            "tag_id": tag_id,
            "public_key_hex": pub_bytes.hex(),
            "private_key_hex": priv_bytes.hex(),
            "hashed_adv_b64": hashed_adv,
            "firmware_path": str(hex_path.relative_to(out_dir)),
            "firmware_sha256": fw_sha,
            "patch_offset": f"0x{address:X}",
        })
        print(f"[ok  ] {tag_id}  pub={pub_bytes.hex()[:16]}...  sha={fw_sha[:12]}...")

    print(f"[ok  ] #2 All {args.count} keypairs internally consistent")
    print(f"[ok  ] #3 All {args.count} keypairs unique (no collisions)")

    if not args.dry_run:
        with manifest_path.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        print(f"[ok  ] #8 Manifest written: {manifest_path}")

    print(f"\nDone. {args.count} tags provisioned.")
    if args.dry_run:
        print("(dry-run — no files written)")
    else:
        print(f"Output: {out_dir}")


if __name__ == "__main__":
    main()
