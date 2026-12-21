#!/usr/bin/python3 -I
"""只取根镜像的"骨架"：清单块（镜像开头 1 MiB）和清单里的数据对象（.vroot 校验表）。

三个窗口（OS / SystemOS / App 的磁盘镜像内容）不落盘，只顺着解压流数过去。
在离 GitHub 近的机器上跑（CI 的 ubuntu 机器），输出只有几 MB；窗口内容由主机用
本地 IPSW 重新做出来，最后拿整镜像 SHA-256 对账。

用法：root_skeleton.py <run_id> <产物名> <输出目录> [--repo OWNER/REPO] [--direct-url 整包地址]
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import artifact_get as ag  # noqa: E402

MIB = 1024 * 1024
HEAD = MIB            # 镜像开头这么多字节整块留下（清单 4096 字节 + 零填充）


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_id")
    ap.add_argument("name")
    ap.add_argument("outdir")
    ap.add_argument("--repo", default=ag.DEFAULT_REPO)
    ap.add_argument("--direct-url")
    a = ap.parse_args()
    ag.REPO = a.repo
    t0 = time.time()
    remote, art_id = ag.open_remote(a.run_id, a.name, a.direct_url)
    listing = ag.entries(remote)
    items = {i["name"]: i for i in listing}
    for need in ("userdata-root.json", "userdata-root.img.zst"):
        if need not in items:
            raise SystemExit("产物里没有 %s" % need)
        if items[need]["method"] != 0:
            raise SystemExit("%s 不是原样存储的条目" % need)
    rep_item, big = items["userdata-root.json"], items["userdata-root.img.zst"]
    rep = json.loads(remote.read(rep_item["data"], rep_item["data"] + rep_item["csize"] - 1))
    ag.say("报告：镜像 %d 字节，分区 %d 字节，%d 个窗口，%d 个对象" % (
        rep["image_bytes"], rep["userdata_bytes"], len(rep["windows"]), len(rep.get("objects", []))))
    for w in rep["windows"]:
        ag.say("  窗口 %-10s 偏移 %#x 大小 %d" % (w["name"], w["offset"], w["size"]))
    for o in rep.get("objects", []):
        ag.say("  对象 %-14s 偏移 %#x 大小 %d" % (o["name"], o["offset"], o["size"]))

    os.makedirs(a.outdir, exist_ok=True)
    keep = [(0, HEAD, "manifest.bin")]
    for o in rep.get("objects", []):
        keep.append((o["offset"], o["offset"] + o["size"], os.path.join("objects", o["name"])))
    keep.sort()
    for start, end, rel in keep:
        if "/" in rel.split("/")[0] or ".." in rel.split("/"):
            raise SystemExit("对象名不安全：%s" % rel)
    os.makedirs(os.path.join(a.outdir, "objects"), exist_ok=True)
    handles = {rel: open(os.path.join(a.outdir, rel), "wb") for _, _, rel in keep}

    zlog = open(os.path.join(a.outdir, "zstd.log"), "wb")
    z = subprocess.Popen(["zstd", "-d", "-c"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=zlog)
    feed_err = []

    def feed():
        try:
            base, total, step = big["data"], big["csize"], 64 * MIB
            for off in range(0, total, step):
                data = remote.read(base + off, base + min(off + step, total) - 1)
                z.stdin.write(data)
            z.stdin.close()
        except BaseException as error:      # 读取失败也要关掉管道，让解压进程结束
            feed_err.append(repr(error))
            try:
                z.stdin.close()
            except OSError:
                pass

    threading.Thread(target=feed, daemon=True).start()
    sha, pos = hashlib.sha256(), 0
    index = 0
    while True:
        data = z.stdout.read(8 * MIB)
        if not data:
            break
        end = pos + len(data)
        while index < len(keep) and keep[index][1] <= pos:
            index += 1
        for start, stop, rel in keep[index:]:
            if start >= end:
                break
            lo, hi = max(start, pos), min(stop, end)
            handles[rel].write(data[lo - pos:hi - pos])
        sha.update(data)
        pos = end
    code = z.wait()
    for h in handles.values():
        h.close()
    if feed_err:
        raise SystemExit("读取压缩流失败：%s" % feed_err[0])
    if code != 0:
        raise SystemExit("zstd 退出码 %d（见 zstd.log）" % code)
    if pos != rep["image_bytes"]:
        raise SystemExit("解压出 %d 字节，报告说 %d 字节" % (pos, rep["image_bytes"]))
    pieces = []
    for start, stop, rel in keep:
        size = os.path.getsize(os.path.join(a.outdir, rel))
        if size != stop - start:
            raise SystemExit("%s 写出 %d 字节，应为 %d" % (rel, size, stop - start))
        pieces.append(dict(name=rel, offset=start, size=size))
    seen = sha.hexdigest()
    summary = dict(run=a.run_id, artifact=a.name, image_bytes=pos, image_sha256_reported=rep["image_sha256"],
                   image_sha256_seen=seen, pieces=pieces, seconds=round(time.time() - t0, 1))
    with open(os.path.join(a.outdir, "userdata-root.json"), "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=2)
    with open(os.path.join(a.outdir, "skeleton.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    ag.say("骨架完成：%s；整镜像哈希%s（%.0f 秒）" % (
        ", ".join("%s %d 字节" % (p["name"], p["size"]) for p in pieces),
        "与报告一致" if seen == rep["image_sha256"] else "!! 与报告不一致", time.time() - t0))
    if seen != rep["image_sha256"]:
        raise SystemExit("云端解压出的整镜像哈希与报告不一致")


if __name__ == "__main__":
    main()
