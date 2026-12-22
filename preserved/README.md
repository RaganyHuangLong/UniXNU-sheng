# 沿用件：让重新构建认得平板上已经装好的系统

这里的文件都来自平板上现役的那一次构建（run 50841521269），重新构建时必须原样带上，否则新镜像和平板上已有的东西对不上：

- `data.dbr`：数据种子。每次构建都会重新生成一个（数据卷编号是随机的），而数据卷的持久覆盖层认的是种子的哈希；换了种子，已有的数据续不上，要重新初始化。
  sha256 `b7b1e56b02ede5219d2bfba23b19da7d64302f0b21462b96104f171c4aa939c1`
- `policies/`：根卷签名策略——现役内核里的公钥（`trusted-key.bin`）和三个签名头（`manifest.header.bin`），`verification.json` 里记的公钥摘要已改成现役这把。
  公钥 sha256 `bef7eb8f61ae5016ef61cae24d6cc618de656ae97b84cdd3916a9eb63af3ab72`（仓库自带的那把是 `896b3246…`，不同）。平板上的系统镜像就是用现役这把密钥签的，新内核不带上它就不认。
- `extract_policies.py`：从现役启动镜像里取出上面这些的脚本（负载内嵌在内核段里，上游的 import-root-policies.py 只认旧格式）。
  需要 `pip install uefi_firmware`（负载的压缩块是 EDK2 的 EFI 标准压缩，不是 LZMA）。

工作流 `macos-lab.yml` 里对应三步：Prepare installation 之前把种子放到 `<工作目录>/runtime/data.dbr`；Build images 之前把策略放到
`<工作目录>/tree/build/verified-root-<版本>/`（核心仓 `root_policies.prepare` 优先用这里）；打包后核对公钥和种子都没变。
