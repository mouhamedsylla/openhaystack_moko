# Key Provisioning

Batch generation of OpenHaystack P-224 key pairs and patching them into
copies of `full_dfu.hex`, ready to flash with `nrfjprog`.

## Install

```
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Prerequisite — build the template firmware once

Build the firmware **with the sentinel intact** in `main.c`:

```c
static char public_key[28] = "OFFLINEFINDINGPUBLICKEYHERE!";
```

Then assemble the full image:

```
cd apps/firmware/dfu_images
./build_and_flash.sh   # or just up to mergehex; we only need full_dfu.hex
```

You should now have `full_dfu.hex` in `dfu_images/`.

## Generate

```
# Dry-run on 10 tags — no files written, just checks pass
python provision.py \
    --template ../../dfu_images/full_dfu.hex \
    --count 10 \
    --dry-run

# Real run for 1000 tags
python provision.py \
    --template ../../dfu_images/full_dfu.hex \
    --count 1000 \
    --out ./out
```

Output layout:

```
out/
├── manifest.csv               # tag_id, pub, priv, sha256, offset, hex path
├── keys/
│   ├── tag_0001.json          # priv + pub in hex and base64, hashed_adv
│   └── ...
└── firmware/
    ├── tag_0001.hex           # flash this with nrfjprog
    └── ...
```

## Re-verify a batch

```
python verify.py --manifest out/manifest.csv [--verbose]
```

Re-derives every public key from its private, re-loads every `.hex`,
re-computes its SHA-256, re-checks the patched bytes at the recorded
offset, and confirms the sentinel is gone. Exits non-zero on any failure.

## Flash one tag

```
nrfjprog -f nrf52 --recover
nrfjprog -f nrf52 --program out/firmware/tag_0001.hex --reset
```

**Label the physical tag immediately** with its `tag_id` — without that
label you can't tie a recovered position back to the correct private key.

## Verifications performed

`provision.py`:

1. Sentinel present exactly once in the template
2. Each generated keypair: pub re-derives from priv
3. No duplicate pub or priv across the batch
4. After patch: bytes at offset read back as the intended pub
5. After patch: sentinel no longer present
6. After patch: total addressable size unchanged
7. Written `.hex` round-trips: reload → bytes match in-memory
8. `manifest.csv` written with full traceability
9. `--dry-run` runs 1–7 without writing any file
10. Public key in field range (point validity)

`verify.py` re-runs 1, 2, 4, 5, 7, 8 against an existing manifest.

## Security notes

- `manifest.csv` and `keys/` contain **all private keys** — anyone with
  these can locate every tag for life. Store encrypted, back up off-line.
- The template `full_dfu.hex` is **not** sensitive; the private DFU
  signing key (`dfu_images/private.key`) is — keep it separate.
- Re-running `provision.py` on the same `--out` will overwrite previous
  output without warning. Use `--start` to continue an existing batch.
