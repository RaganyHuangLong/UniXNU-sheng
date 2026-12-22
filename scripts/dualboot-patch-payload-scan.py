#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dual-boot patch: let UniXNURamDiskDxe find the UNXNFAT1 payload after the vendor ramdisk.

On a recovery boot the bootloader hands over an initrd that starts with the vendor ramdisk of
the active slot; the payload is the ramdisk of the recovery image and follows it. The driver
only used an initrd whose first bytes are the packed header. After this patch it also looks
for a consistent packed header at an aligned offset inside the initrd. An initrd that starts
with the header is used exactly as before.

Usage: patch_payload_scan.py <path to UniXNURamDiskDxe.c> [--check]
"""
import sys
from pathlib import Path

OLD = '''  mRamBase = (UINT8 *)(UINTN)Start;
  mSourceBytes = (UINTN)(End - Start);
  mLogicalBytes = End - Start;
  if ((mSourceBytes >= PACKED_HEADER_SIZE) && (CompareMem (mRamBase, "UNXNFAT1", 8) == 0)) {
'''

NEW = '''  mRamBase = (UINT8 *)(UINTN)Start;
  mSourceBytes = (UINTN)(End - Start);
  mLogicalBytes = End - Start;
  // A recovery boot hands over an initrd that starts with the vendor ramdisk of the active
  // slot; the payload follows it as the ramdisk of the recovery image. When the start is not
  // the packed header, look for one at an aligned offset with a consistent geometry and
  // publish from there. An initrd that starts with the header is used exactly as before.
  if ((mSourceBytes >= PACKED_HEADER_SIZE) && (CompareMem (mRamBase, "UNXNFAT1", 8) != 0)) {
    UINT64  Offset;

    for (Offset = 16; Offset + PACKED_HEADER_SIZE <= (UINT64)mSourceBytes; Offset += 16) {
      CONST UINT8  *Base = mRamBase + Offset;
      UINT32       ChunkSize;
      UINT64       Logical;
      UINT32       Chunks;

      if ((Base[0] != 'U') || (CompareMem (Base, "UNXNFAT1", 8) != 0)) {
        continue;
      }

      ChunkSize = ReadUnaligned32 ((CONST UINT32 *)(Base + 16));
      Logical   = ReadUnaligned64 ((CONST UINT64 *)(Base + 8));
      Chunks    = ReadUnaligned32 ((CONST UINT32 *)(Base + 20));
      if ((ChunkSize != PACKED_CHUNK_SIZE) || (Logical == 0) ||
          (Logical > 1024ULL * 1024 * 1024) || ((Logical % RAM_BLOCK_SIZE) != 0) ||
          (Chunks != (Logical + PACKED_CHUNK_SIZE - 1) / PACKED_CHUNK_SIZE) ||
          (PACKED_HEADER_SIZE + (UINT64)Chunks * 8 > (UINT64)mSourceBytes - Offset))
      {
        continue;
      }

      DEBUG ((DEBUG_ERROR, "UNIXNURAMDISK: payload at initrd offset 0x%lx\\n", (UINT64)Offset));
      mRamBase     = (UINT8 *)Base;
      mSourceBytes = (UINTN)((UINT64)mSourceBytes - Offset);
      break;
    }
  }

  if ((mSourceBytes >= PACKED_HEADER_SIZE) && (CompareMem (mRamBase, "UNXNFAT1", 8) == 0)) {
'''


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    path = Path(sys.argv[1])
    check = '--check' in sys.argv[2:]
    text = path.read_text()
    if text.count(NEW) == 1:
        print('payload scan patch: already applied:', path)
        return
    if text.count(OLD) != 1:
        raise SystemExit('payload scan patch: expected exactly one match in %s, found %d' % (path, text.count(OLD)))
    if check:
        print('payload scan patch: would apply cleanly (check only)')
        return
    path.write_text(text.replace(OLD, NEW))
    print('payload scan patch: applied to', path)


if __name__ == '__main__':
    main()
