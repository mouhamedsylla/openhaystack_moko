# Firmware tools

Utilities that surround the firmware build but are not part of the
firmware itself. Today this contains one subdirectory:

| Subdirectory | Purpose |
|---|---|
| [`key_provisioning/`](key_provisioning/) | Generate Find My key pairs, patch them into `full_dfu.hex`, verify the result, and produce a manifest of all tags. |

---

## When you need this

The firmware is compiled **once** with a placeholder string
`"OFFLINEFINDINGPUBLICKEYHERE!"` in `main.c`. That placeholder reserves
28 bytes inside the compiled binary where each tag's unique Find My
public key must live.

For a single test tag you can edit `main.c` and recompile. For any
serious production run (tens to thousands of tags) you want to:

1. compile **one** `full_dfu.hex` template,
2. generate N P-224 key pairs,
3. patch the placeholder of a copy of the template with each key,
4. flash each copy to its physical tag,
5. keep a mapping of which private key belongs to which physical tag
   so that you can later locate it.

`key_provisioning/` automates steps 2, 3, and 5, and validates each
step before moving on.

---

## How to use it

### 1. Build a template

Compile the firmware **without modifying** the default `public_key`
value in [`apps/firmware/src/main.c`](../src/main.c):

```c
static char public_key[28] = "OFFLINEFINDINGPUBLICKEYHERE!";
```

Then build and merge as described in
[`apps/firmware/README.md`](../README.md). You only need the final
`full_dfu.hex`:

```
cd apps/firmware/dfu_images
./build_and_flash.sh    # stop after mergehex if you don't want to flash
ls full_dfu.hex
```

### 2. Install the provisioning environment

```
cd apps/firmware/tools/key_provisioning
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Validate the pipeline on a few tags first (dry-run)

```
python provision.py \
    --template ../../dfu_images/full_dfu.hex \
    --count 5 \
    --dry-run
```

`--dry-run` runs every verification but writes nothing. If anything is
wrong with the template (placeholder missing, present twice, file
unreadable…), this will tell you before you waste time on 1000 tags.

### 4. Real production run

```
python provision.py \
    --template ../../dfu_images/full_dfu.hex \
    --count 1000 \
    --out ./out
```

This creates:

```
out/
├── manifest.csv            ← one row per tag (pub, priv, sha256, path, offset)
├── keys/
│   └── tag_0001.json …     ← private + public key (hex and base64), hashed_adv
└── firmware/
    └── tag_0001.hex …      ← flashable image, one per tag
```

### 5. Re-verify before flashing

Right before a flashing session — especially if the `out/` directory has
been moved, copied between machines, or sat on disk for a while —
re-audit every entry:

```
python verify.py --manifest out/manifest.csv
```

Exits with code 0 if every tag is still consistent, non-zero otherwise.

### 6. Flash each tag

```
nrfjprog -f nrf52 --recover
nrfjprog -f nrf52 --program out/firmware/tag_0001.hex --reset
```

**Label the physical tag with its `tag_id`** before disconnecting it.
Without the label, you cannot tie a recovered position back to the
correct private key in the manifest.

---

## Verifications, in detail

Each check answers a specific failure mode that has bitten OpenHaystack
production runs in the past. They are listed in the order they run.

### #1 — Sentinel occurs exactly once in the template

Reads the entire flash image and counts occurrences of the byte string
`"OFFLINEFINDINGPUBLICKEYHERE!"`.

- **0 occurrences** → you used the wrong template (or already patched
  it). Fails immediately.
- **2+ occurrences** → patching is ambiguous: which copy is the real
  `public_key[28]` variable? Could be a leftover in `.rodata`, a debug
  string, or even a coincidence in the SoftDevice. Fails to avoid a
  half-patched firmware.

### #2 — Each keypair is self-consistent (pub re-derives from priv)

After generating a random private scalar, re-runs the public-key
derivation `pub = priv · G` and compares with what the library returned
the first time. Catches:

- A library bug in scalar multiplication
- Memory corruption between calls
- An RNG that returns the same value twice (would derive the same pub
  but also collide in #3)

### #3 — All keypairs in the batch are unique

Tracks every private and public key in `set()`s and raises on any
collision. For P-224 keys, the probability of accidental collision is
~1/2^112 — astronomically low — so any duplicate means a broken RNG
(seeded with a constant, etc.) and the run must abort.

### #4 — Patched bytes read back as expected

After writing 28 bytes to the IntelHex object at the recorded offset,
reads those 28 bytes back from the same offset and compares. Catches:

- Off-by-one errors in the patch offset
- IntelHex addressing bugs (e.g. extended-address record misread)
- Memory aliasing between the template and the patched copy

### #5 — Sentinel no longer present after patch

Re-scans the entire patched image for the sentinel string. Should
always return zero matches. If it doesn't:

- the template actually had multiple copies (#1 would have caught that
  on a clean template, but a corrupted template could fool both)
- the patch wrote to the wrong address and the original is intact

### #6 — Patched size equals template size

`maxaddr - minaddr + 1` of the patched image must equal that of the
template. Patching 28 bytes in place cannot change the size, so any
drift means something has gone catastrophically wrong (corrupt segment,
extra record appended, etc.).

### #7 — Round-trip parse of the written `.hex`

Writes the patched IntelHex to disk, immediately re-parses the file
from disk, and compares the re-parsed bytes with the in-memory bytes.
Confirms that:

- The `.hex` is syntactically valid Intel HEX
- Every line checksum is correct
- `nrfjprog` will be able to load it without complaint

### #8 — Manifest with full traceability

Every tag gets a row in `manifest.csv`:

| Column | Why |
|---|---|
| `tag_id` | Matches the physical label on the device |
| `public_key_hex` | What the tag broadcasts (and what Apple sees) |
| `private_key_hex` | What you need to decrypt locations later |
| `hashed_adv_b64` | The index used by Apple's servers (= the lookup key for the locator client) |
| `firmware_path` | Which `.hex` was produced for this tag |
| `firmware_sha256` | Fingerprint of the exact firmware that was flashed |
| `patch_offset` | Where in flash memory the key lives |

This file is the single source of truth for the entire batch. **Back it
up off-line and encrypted** — it contains all the private keys.

### #9 — Dry-run mode

`--dry-run` exercises every other check on the in-memory pipeline
without writing a single file. Use it to:

- Validate the template before committing to a long run
- Validate a code change to `provision.py` itself
- Estimate the time a full run will take (key generation is the
  dominant cost; file I/O adds maybe 30%)

### #10 — Public key is in field range

Asserts that the X coordinate of the generated public key is in
`(0, p)` where `p` is the P-224 field prime. `cryptography` only emits
points on the curve, but this check is a cheap, explicit sanity guard
against any future change of library or curve parameter that would
silently break Find My compatibility.

---

## `verify.py` — re-running checks after the fact

`provision.py` validates as it generates. `verify.py` validates an
existing `out/` directory against its manifest, useful when:

- you moved the `out/` directory to another machine
- it's been a while since generation and you want a fresh audit
- you suspect a `.hex` file may have been edited

For each row in the manifest it re-runs #2, #4, #5, #7, plus:

- the file exists at the recorded path
- the SHA-256 of the loaded `.hex` still matches the manifest
- no duplicate `tag_id`, pub, or priv anywhere in the manifest

Exit code is 0 if and only if every row passes.

---

## Important — what this does NOT do

- **It does not flash anything.** Flashing is `nrfjprog --program …`,
  done by hand or by a separate orchestration script that reads the
  manifest. Keeping flashing separate means a corrupt manifest can
  never brick a tag.
- **It does not sign anything.** The DFU signing key
  (`dfu_images/private.key`) is unrelated to Find My keys and is baked
  into the bootloader long before this tool runs.
- **It does not query Apple.** Once flashed, the tags advertise; to
  retrieve their positions you need a separate locator client
  ([biemster/FindMy](https://github.com/biemster/FindMy) or
  [macless-haystack](https://github.com/dchristl/macless-haystack))
  pointed at the `keys/` or `manifest.csv` you produced here.
