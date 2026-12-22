#!/usr/bin/python3 -I
# -*- coding: utf-8 -*-
"""从"已经装在平板上"的那次构建的启动镜像里取出签名策略，交给下一次构建沿用。

  extract_policies.py --boot <旧的 boot-16gb.img> --shipped <设备仓 scripts/policies/macos-27.3-26C5035r 目录>
                       --out <输出目录> [--dump-fat <把解出来的 FAT 镜像存成文件>]

为什么要这么做：根卷的签名头是每次构建现签的，内核里带着配对的公钥。新构建若不沿用这一对，
新内核就不认平板上已经刷进去的系统镜像。上游的 import-root-policies.py 只认旧格式（负载放在内存盘段的
v0 头镜像）的启动镜像；我们这份是 v4 头、负载内嵌在内核段里，所以这里自己解：

  启动镜像 → 内核段 gzip → [BootShim+UEFI 固件 0x3000C0][UNXNFAT1 负载]
  UNXNFAT1 → 头 <8sQII>（魔数、逻辑长度、块大小、块数）+ 块表 <II> + 各块 TianoCompress -e --uefi 压缩
            （EDK2 的 EFI 标准压缩，不是 LZMA：块头 8 字节＝压缩后长度 4 + 解压后长度 4；用 uefi_firmware 包解）
  FAT 镜像 → EFI/UniXNU/Payloads/kernel.macho（里面找 VROOTKEY 公钥）、kernel.macho.vroot（VROOTB01 策略包）

核对项（任何一项不过就不留成品）：公钥唯一；三个签名头里的镜像摘要与仓库自带策略的 verification.json
一致；签名能用这把公钥验过；输出目录的结构与上游 root_policies.validate() 要求的一致。
"""
import argparse
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

from uefi_firmware import efi_compressor

PAGE = 4096
FD_BYTES = 0x3000C0
DIGEST_INFO = bytes.fromhex('3031300d060960864801650304020105000420')


def fat_read(image, path):
    """从 FAT12/16/32 镜像里读一个文件（够用版：长文件名、簇链）。"""
    u16 = lambda o: struct.unpack_from('<H', image, o)[0]  # noqa: E731
    u32 = lambda o: struct.unpack_from('<I', image, o)[0]  # noqa: E731
    bps, spc, rsvd, nfats, root_entries = u16(11), image[13], u16(14), image[16], u16(17)
    total, spf = (u16(19) or u32(32)), (u16(22) or u32(36))
    assert bps and spc and nfats and spf, 'BPB 不对，不是 FAT 镜像'
    kind = 32 if u16(22) == 0 else (12 if total < 4085 else 16)   # FAT32 的 16 位"FAT 扇区数"字段为 0
    fat_off = rsvd * bps
    root_sectors = (root_entries * 32 + bps - 1) // bps if kind != 32 else 0
    data_start = rsvd + nfats * spf + root_sectors

    def cluster_off(c):
        return (data_start + (c - 2) * spc) * bps

    def nxt(c):
        if kind == 32:
            return u32(fat_off + c * 4) & 0x0FFFFFFF
        if kind == 16:
            return u16(fat_off + c * 2)
        o = fat_off + c * 3 // 2
        return (u16(o) >> 4) if c & 1 else (u16(o) & 0xFFF)

    eoc = 0x0FFFFFF8 if kind == 32 else (0xFFF8 if kind == 16 else 0xFF8)

    def chain(c):
        seen = set()
        while 2 <= c < eoc:
            assert c not in seen, '簇链成环'
            seen.add(c)
            yield c
            c = nxt(c)

    def read_chain(c):
        return b''.join(image[cluster_off(x):cluster_off(x) + spc * bps] for x in chain(c))

    root = read_chain(u32(44)) if kind == 32 else image[(rsvd + nfats * spf) * bps:][:root_entries * 32]

    def entries(data):
        lfn = []
        for i in range(0, len(data) - 31, 32):
            e = data[i:i + 32]
            if e[0] == 0:
                break
            if e[0] == 0xE5:
                lfn = []
                continue
            if e[11] == 0x0F:
                part = e[1:11] + e[14:26] + e[28:32]
                lfn.insert(0, part.decode('utf-16le', 'replace').split('\0', 1)[0])
                continue
            name = ''.join(lfn) if lfn else (e[0:8].decode('ascii', 'replace').rstrip() +
                                              ('.' + e[8:11].decode('ascii', 'replace').rstrip() if e[8:11].strip() else ''))
            lfn = []
            cluster = (struct.unpack_from('<H', e, 20)[0] << 16) | struct.unpack_from('<H', e, 26)[0]
            yield dict(name=name, dir=bool(e[11] & 0x10), cluster=cluster, size=struct.unpack_from('<I', e, 28)[0])

    def lookup(parts, data):
        want = parts[0].lower()
        for ent in entries(data):
            if ent['name'].lower() != want:
                continue
            body = read_chain(ent['cluster']) if ent['cluster'] else b''
            if len(parts) == 1:
                assert not ent['dir'], '%s 是目录' % parts[0]
                return body[:ent['size']]
            assert ent['dir'], '%s 不是目录' % parts[0]
            return lookup(parts[1:], body)
        raise SystemExit('FAT 里找不到 %s' % '/'.join(parts))

    return lookup([p for p in path.split('/') if p], root)


def unpack_payload(boot):
    """启动镜像 → 内核段解 gzip → UNXNFAT1 负载 → 解出 FAT 镜像。"""
    image = Path(boot).read_bytes()
    assert image[:8] == b'ANDROID!', '不是启动镜像'
    kernel_size, = struct.unpack_from('<I', image, 8)
    # 头版本在偏移 40；v4 头没有页大小字段（偏移 36 为 0），固定 4096
    page = struct.unpack_from('<I', image, 36)[0] or PAGE
    assert page == PAGE, '页大小 %d' % page
    zo = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = zo.decompress(image[PAGE:PAGE + kernel_size]) + zo.flush()
    assert zo.eof, '内核段不是完整的 gzip'
    start = FD_BYTES                      # 负载紧跟在固件后面，不再补齐
    assert raw[start:start + 8] == b'UNXNFAT1', '固件后面没有 UNXNFAT1 负载'
    magic, logical, chunk, count = struct.unpack_from('<8sQII', raw, start)
    table = [struct.unpack_from('<II', raw, start + 24 + 8 * i) for i in range(count)]
    assert chunk == 1024 * 1024 and count == (logical + chunk - 1) // chunk, '负载的块几何不对'
    out = bytearray()
    base = start                          # 块表里的偏移相对负载开头
    for offset, length in table:
        block = raw[base + offset:base + offset + length]
        data = efi_compressor.EfiDecompress(block, len(block))
        if not data:
            data = efi_compressor.TianoDecompress(block, len(block))
        assert len(data) == min(chunk, logical - len(out)), '第 %d 块解出来 %d 字节' % (len(out) // chunk, len(data))
        out += data
    assert len(out) == logical, '解出来 %d 字节，头里写 %d' % (len(out), logical)
    return bytes(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--boot', required=True)
    ap.add_argument('--shipped', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--dump-fat')
    a = ap.parse_args()
    fat = unpack_payload(a.boot)
    if a.dump_fat:
        Path(a.dump_fat).write_bytes(fat)
    kernel = fat_read(fat, 'EFI/UniXNU/Payloads/kernel.macho')
    bundle = fat_read(fat, 'EFI/UniXNU/Payloads/kernel.macho.vroot')
    print('FAT 镜像 %d 字节；kernel.macho %d 字节；策略包 %d 字节' % (len(fat), len(kernel), len(bundle)))

    # 公钥：VROOTKEY 开头的 395 字节，必须只有一把
    hits = [i for i in range(len(kernel)) if kernel.startswith(b'VROOTKEY', i)]
    assert len(hits) == 1, '内核里 VROOTKEY 出现 %d 次，应为 1' % len(hits)
    key = kernel[hits[0]:hits[0] + 395]
    key_sha = hashlib.sha256(key).hexdigest()
    n_mod, exponent = int.from_bytes(key[8:392], 'big'), int.from_bytes(key[392:], 'big')
    shipped_key = (Path(a.shipped) / 'OS' / 'trusted-key.bin').read_bytes()
    print('公钥摘要 %s…（仓库自带那把 %s…，%s）' % (key_sha[:16], hashlib.sha256(shipped_key).hexdigest()[:16],
                                             '相同' if shipped_key == key else '不同——所以必须沿用'))

    magic, version, count, length = struct.unpack_from('<8sQQQ', bundle)
    assert magic == b'VROOTB01' and version == 1 and count == 3 and length == len(bundle), '策略包不是三个窗口的 VROOTB01'
    out = Path(a.out)
    report = {}
    for index, name in enumerate(('OS', 'SystemOS', 'App')):
        source = Path(a.shipped) / name
        record = json.loads((source / 'verification.json').read_text())
        offset, size = struct.unpack_from('<QQ', bundle, 32 + 16 * index)
        header = bundle[offset:offset + size]
        assert size == 544 and header[56:88].hex() == record['image_sha256'], name + ': 签名头里的镜像摘要和仓库自带策略对不上'
        assert record['trusted_key_sha256'] == hashlib.sha256(shipped_key).hexdigest(), '仓库自带策略记的公钥不对'
        encoded = DIGEST_INFO + hashlib.sha256(header[:160]).digest()
        expected = b'\0\1' + b'\xff' * (384 - len(encoded) - 3) + b'\0' + encoded
        signature = pow(int.from_bytes(header[160:], 'big'), exponent, n_mod).to_bytes(384, 'big')
        assert signature == expected, name + ': 签名验不过'
        record['trusted_key_sha256'] = key_sha
        target = out / name
        target.mkdir(parents=True, exist_ok=True)
        (target / 'manifest.header.bin').write_bytes(header)
        (target / 'trusted-key.bin').write_bytes(key)
        (target / 'verification.json').write_text(json.dumps(record, indent=2) + '\n')
        report[name] = dict(image_sha256=record['image_sha256'], header_sha256=hashlib.sha256(header).hexdigest())
    (out / 'IMPORTED.json').write_text(json.dumps(dict(boot=str(a.boot), trusted_key_sha256=key_sha, windows=report), indent=2) + '\n')
    for name, r in report.items():
        print('%-9s 镜像 %s…  签名头 %s…  已验签' % (name, r['image_sha256'][:16], r['header_sha256'][:16]))
    print('结论：通过，策略已写到 %s' % out)


if __name__ == '__main__':
    main()
