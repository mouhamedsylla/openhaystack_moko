#!/usr/bin/env python3

from intelhex import IntelHex
from pathlib import Path
import sys
import binascii

PLACEHOLDER = b"OFFLINEFINDINGPUBLICKEYHERE!"


def hexdump(data, start_offset=0):
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]

        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)

        print(f"{start_offset+i:08X}  {hex_part:<48}  {ascii_part}")


def scan_firmware(hex_file):

    path = Path(hex_file)

    if not path.exists():
        print(f"[ERROR] File not found: {hex_file}")
        return

    print("========================================")
    print(f"Scanning firmware : {path.name}")
    print("========================================")

    # Parse Intel HEX
    ih = IntelHex(hex_file)

    start = ih.minaddr()
    end = ih.maxaddr()

    firmware = ih.tobinarray(start=start, end=end)

    firmware_bytes = bytes(firmware)

    # SEARCH PLACEHOLDER
    idx = firmware_bytes.find(PLACEHOLDER)

    if idx != -1:

        absolute_addr = start + idx

        print("PLACEHOLDER FOUND")
        print("----------------------------------------")
        print(f"Firmware Offset : 0x{idx:X}")
        print(f"Flash Address   : 0x{absolute_addr:X}")
        print(f"Value           : {PLACEHOLDER.decode()}")
        print("========================================")

        return

    print("PLACEHOLDER NOT FOUND")
    print("========================================")

    # Search likely injected key zones
    print("Searching for possible injected key areas...")
    print()

    found = False

    for i in range(len(firmware_bytes) - 28):

        chunk = firmware_bytes[i:i+28]

        # Detect non-empty random-looking binary data
        if (
            chunk != b"\x00" * 28 and
            chunk != b"\xFF" * 28 and
            sum(32 <= b <= 126 for b in chunk) < 10
        ):

            entropy = len(set(chunk))

            if entropy > 16:

                found = True

                absolute_addr = start + i

                print("----------------------------------------")
                print(f"Possible key candidate")
                print(f"Offset        : 0x{i:X}")
                print(f"Flash Address : 0x{absolute_addr:X}")
                print(f"Hex           : {chunk.hex()}")
                print()

                hexdump(chunk, absolute_addr)

                print("----------------------------------------")
                print()

                # limit output
                if i > 20:
                    break

    if not found:
        print("No obvious binary key candidates found.")

    print("========================================")


if __name__ == "__main__":

    if len(sys.argv) != 2:
        print("Usage:")
        print("python3 detect_placeholder.py firmware.hex")
        sys.exit(1)

    scan_firmware(sys.argv[1])