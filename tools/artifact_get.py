#!/usr/bin/python3 -I
"""取云端构建产物：先列目录，再多段并行下载，逐个文件核对 ZIP 里记的 CRC32。

用法：
  artifact_get.py info  <run_id> <产物名> [--repo OWNER/REPO]
  artifact_get.py fetch <run_id> <产物名> <输出目录> [--file 名称 ...] [--jobs 8] [--chunk-mib 64] [--repo OWNER/REPO]
  （自测专用）--direct-url <整包地址>：跳过 GitHub 签名，直接按地址读

产物只支持「原样存储」（upload-artifact 的 compression-level 0）；遇到压缩条目就停下。
分段下载可续传：每段一个 .part 文件，大小对得上就跳过。签名地址失效就自动换新的。
"""
import argparse
import json
import os
import re
import struct
import subprocess
import time
import zlib
from concurrent.futures import ThreadPoolExecutor

DEFAULT_REPO = "RaganyHuangLong/UniXNU-sheng"
REPO = DEFAULT_REPO
MIB = 1024 * 1024


def say(msg):
    print("%s  %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def gh_json(path):
    out = subprocess.check_output(["gh", "api", path], text=True, timeout=60)
    return json.loads(out)


def token():
    return subprocess.check_output(["gh", "auth", "token"], text=True, timeout=30).strip()


def artifact_id(run_id, name):
    result = gh_json("repos/%s/actions/runs/%s/artifacts?per_page=100" % (REPO, run_id))
    matches = [a for a in result["artifacts"] if a["name"] == name]
    if len(matches) != 1:
        raise SystemExit("产物 %s 找不到或不唯一（共 %d 个匹配）" % (name, len(matches)))
    if matches[0]["expired"]:
        raise SystemExit("产物 %s 已过期" % name)
    return matches[0]["id"], matches[0]["size_in_bytes"]


def signed_url(art_id, tok):
    """不跟随跳转，只拿地址。"""
    url = "https://api.github.com/repos/%s/actions/artifacts/%s/zip?t=%d" % (REPO, art_id, time.time_ns())
    r = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-D", "-", "-H", "Authorization: Bearer " + tok,
                        "-H", "Accept: application/vnd.github+json", "--connect-timeout", "20", "--max-time", "60", url],
                       capture_output=True, text=True, timeout=90)
    for line in r.stdout.splitlines():
        if line.lower().startswith("location:"):
            return line.split(":", 1)[1].strip()
    raise SystemExit("取签名地址失败：回应里没有 location（curl 退出码 %d）%s" % (
        r.returncode, (r.stderr or "").strip()[:200]))


def http_get(refresh, start, end, tries=6):
    """取整包里 [start, end] 闭区间的字节；失败就换新地址重试。refresh() 返回当前可用的整包地址。"""
    url = refresh()
    for attempt in range(tries):
        r = subprocess.run(["curl", "-sS", "-r", "%d-%d" % (start, end), "--connect-timeout", "20",
                            "--max-time", "300", url], capture_output=True, timeout=360)
        if r.returncode == 0 and len(r.stdout) == end - start + 1:
            return r.stdout
        time.sleep(2 + 2 * attempt)
        url = refresh()
    raise SystemExit("取 %d-%d 字节失败（已试 %d 次）" % (start, end, tries))


class Remote:
    """按字节范围读一个 ZIP 整包。"""

    def __init__(self, refresh):
        self.refresh = refresh
        head = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-D", "-", "-r", "0-0", "--connect-timeout", "20",
                               "--max-time", "60", refresh()], capture_output=True, text=True, timeout=90)
        m = re.search(r"(?i)^content-range:\s*bytes\s+0-0/(\d+)", head.stdout, re.M)
        if not m:
            raise SystemExit("存储不支持按字节范围读取：\n" + head.stdout[:500])
        self.size = int(m.group(1))

    def read(self, start, end):
        return http_get(self.refresh, start, end)


def entries(remote):
    """解析 ZIP 中央目录（含 zip64），返回每个条目的名称、方法、压缩前后大小、CRC、数据起始偏移。"""
    tail = remote.read(max(0, remote.size - 66000), remote.size - 1)
    at = tail.rfind(b"PK\x05\x06")
    if at < 0:
        raise SystemExit("找不到 ZIP 结尾标记")
    eocd = tail[at:at + 22]
    total, cd_size, cd_offset = struct.unpack_from("<HII", eocd, 10)
    loc = tail.rfind(b"PK\x06\x07")
    if loc >= 0:
        z64_at = struct.unpack_from("<Q", tail, loc + 8)[0]
        z64 = remote.read(z64_at, z64_at + 56 - 1)
        if z64[:4] != b"PK\x06\x06":
            raise SystemExit("zip64 结尾标记不对")
        total = struct.unpack_from("<Q", z64, 32)[0]
        cd_size = struct.unpack_from("<Q", z64, 40)[0]
        cd_offset = struct.unpack_from("<Q", z64, 48)[0]
    blob = remote.read(cd_offset, cd_offset + cd_size - 1)
    out, pos = [], 0
    for _ in range(total):
        if blob[pos:pos + 4] != b"PK\x01\x02":
            raise SystemExit("中央目录第 %d 项标记不对" % len(out))
        (_sig, _vmade, _vneed, _flags, method, _mt, _md, crc, csize, usize, nlen, elen, clen,
         _disk, _iattr, _eattr, lho) = struct.unpack_from("<IHHHHHHIIIHHHHHII", blob, pos)
        name = blob[pos + 46:pos + 46 + nlen].decode("utf-8")
        extra = blob[pos + 46 + nlen:pos + 46 + nlen + elen]
        e = 0
        while e + 4 <= len(extra):
            eid, esz = struct.unpack_from("<HH", extra, e)
            body, e = extra[e + 4:e + 4 + esz], e + 4 + esz
            if eid == 0x0001:
                b = 0
                for label, value in (("usize", usize), ("csize", csize), ("lho", lho)):
                    if value == 0xFFFFFFFF and b + 8 <= len(body):
                        v = struct.unpack_from("<Q", body, b)[0]
                        b += 8
                        if label == "usize":
                            usize = v
                        elif label == "csize":
                            csize = v
                        else:
                            lho = v
        out.append(dict(name=name, method=method, csize=csize, usize=usize, crc=crc, header=lho))
        pos += 46 + nlen + elen + clen
    for item in out:
        head = remote.read(item["header"], item["header"] + 29)
        if head[:4] != b"PK\x03\x04":
            raise SystemExit("%s 的本地文件头标记不对" % item["name"])
        n, x = struct.unpack_from("<HH", head, 26)
        item["data"] = item["header"] + 30 + n + x
        if item["data"] + item["csize"] > remote.size:
            raise SystemExit("%s 的数据越出整包范围" % item["name"])
    return out


def fetch(remote, item, outdir, jobs, chunk):
    if item["method"] != 0:
        raise SystemExit("%s 是压缩条目（方法 %d），本工具只下原样存储的" % (item["name"], item["method"]))
    target = os.path.join(outdir, item["name"])
    if os.path.exists(target) and os.path.getsize(target) == item["usize"]:
        say("  %s 已存在且大小一致，跳过" % item["name"])
        return
    partdir = target + ".parts"
    os.makedirs(partdir, exist_ok=True)
    step = chunk * MIB
    spans = [(o, min(o + step, item["usize"]) - 1) for o in range(0, item["usize"], step)]
    t0 = time.time()
    state = dict(done=0)

    def one(index):
        start, end = spans[index]
        want = end - start + 1
        part = os.path.join(partdir, "%05d" % index)
        if os.path.exists(part) and os.path.getsize(part) == want:
            return
        data = http_get(remote.refresh, item["data"] + start, item["data"] + end)
        with open(part + ".tmp", "wb") as f:
            f.write(data)
        os.replace(part + ".tmp", part)
        state["done"] += 1
        if state["done"] % 8 == 0 or state["done"] == len(spans):
            elapsed = time.time() - t0
            got = sum(min(step, item["usize"] - s) for s, _ in spans[:state["done"]])
            say("  %s：%d/%d 段，%.1f%%，平均 %.1f MiB/s" % (
                item["name"], state["done"], len(spans), 100.0 * got / item["usize"],
                got / MIB / max(elapsed, 0.001)))

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        list(pool.map(one, range(len(spans))))
    crc, size = 0, 0
    with open(target + ".tmp", "wb") as out:
        for index in range(len(spans)):
            with open(os.path.join(partdir, "%05d" % index), "rb") as f:
                for data in iter(lambda: f.read(64 * MIB), b""):
                    out.write(data)
                    crc = zlib.crc32(data, crc)
                    size += len(data)
    if size != item["usize"] or (crc & 0xFFFFFFFF) != item["crc"]:
        raise SystemExit("%s 拼起来不对：大小 %d/%d，CRC %08x/%08x" % (item["name"], size, item["usize"], crc, item["crc"]))
    os.replace(target + ".tmp", target)
    for index in range(len(spans)):
        os.remove(os.path.join(partdir, "%05d" % index))
    os.rmdir(partdir)
    say("  %s 完成：%d 字节，CRC 核对通过" % (item["name"], size))


def open_remote(run_id, name, direct):
    if direct:
        return Remote(lambda: direct), 0
    tok = token()
    art_id, _ = artifact_id(run_id, name)
    return Remote(lambda: signed_url(art_id, tok)), art_id


def main():
    global REPO
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["info", "fetch"])
    ap.add_argument("run_id")
    ap.add_argument("name")
    ap.add_argument("outdir", nargs="?")
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--chunk-mib", type=int, default=64)
    ap.add_argument("--repo", default=DEFAULT_REPO, help="OWNER/REPO，默认是自己的 fork")
    ap.add_argument("--direct-url", help="仅供自测：直接给整包地址，跳过 GitHub 签名")
    a = ap.parse_args()
    REPO = a.repo
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", REPO):
        ap.error("--repo 要写成 OWNER/REPO")
    remote, art_id = open_remote(a.run_id, a.name, a.direct_url)
    say("产物 %s（id %d）：整包 %d 字节（%.2f GiB）" % (a.name, art_id, remote.size, remote.size / 1024.0 ** 3))
    listing = entries(remote)
    for item in listing:
        say("  %-28s %16d 字节  方法=%d  CRC=%08x  数据偏移=%d" % (
            item["name"], item["usize"], item["method"], item["crc"], item["data"]))
    if a.action == "info":
        return
    if not a.outdir:
        ap.error("fetch 需要输出目录")
    items = {i["name"]: i for i in listing}
    want = a.file or list(items)
    for name in want:
        if name not in items:
            raise SystemExit("产物里没有 %s" % name)
        if "/" in name or name.startswith("."):
            raise SystemExit("拒绝写出目录外的路径：%s" % name)
    os.makedirs(a.outdir, exist_ok=True)
    # 小的先下（清单、启动镜像、负载），根镜像放最后
    for name in sorted(want, key=lambda n: items[n]["usize"]):
        fetch(remote, items[name], a.outdir, a.jobs, a.chunk_mib)


if __name__ == "__main__":
    main()
