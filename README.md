# JanusPDF

**同一份加密 PDF，零 JavaScript，原生密码框——输入密码 A 看到文档 A，输入密码 B 看到文档 B；叠加屏幕 / 打印双态，可呈现 4 套完全独立的内容。**

> 名称取自罗马神话中的双面神雅努斯（Janus）。本项目是一个面向 PDF 加密标准（ISO 32000-2）与解析器行为的格式奇观与研究项目。

![JanusPDF 四态预览](assets/quad-preview.png)

---

## 快速试玩

直接下载并打开 [samples/daybreak-nightfall-quad.pdf](samples/daybreak-nightfall-quad.pdf)（也可通过 `www/index.html` 静态演示页体验）：

| 输入密码 | 查看方式 | 呈现内容 |
|---|---|---|
| `DAYBREAK2026` | 屏幕阅读 | **破晓之境 · 屏幕视图**（暖金象牙白主题） |
| `DAYBREAK2026` | 打印 / 打印预览（Ctrl+P） | **破晓之境 · 纸面刻印**（赤铜朱砂主题，正文完全不同） |
| `NIGHTFALL2026` | 屏幕阅读 | **夜幕之境 · 屏幕视图**（午夜深蓝主题） |
| `NIGHTFALL2026` | 打印 / 打印预览（Ctrl+P） | **夜幕之境 · 纸面刻印**（深靛紫墨主题，正文完全不同） |

### 成品文件校验

为确保文件完整、且确认两把密码打开的确实是字节级完全一致的同一个文件：

- **文件名**：`daybreak-nightfall-quad.pdf`
- **大小**：`204,783` 字节
- **SHA-256**：`97bb7cefb2e3b7647b7d9ac67016e3d90e206fbb01d54c6b258b7aa1e185f28a`
- **SHA-512**：`27639f975df5b0008ad12cc2a0aaec3c4af5391d80a4bc370079b191ceb59c8b372789c64f1c6c7257d5ef49427101efbce1985e166c2ee9307f20ad427ce3b1`
- 校验清单：[samples/SHA256SUMS.txt](samples/SHA256SUMS.txt)

```bash
# Linux / macOS
sha256sum -c samples/SHA256SUMS.txt

# Windows PowerShell
Get-FileHash .\samples\daybreak-nightfall-quad.pdf -Algorithm SHA256
```

### 兼容性说明

- 在**绝大部分主流浏览器内置 PDF 阅读器与常见桌面 PDF 阅读器**中，两套密码的浏览与打印预览四态均能正常呈现；
- 极少数阅读器在特定路径下可能暂不支持打印双态切换，或因严格校验 `/Perms` 的全部 96 位而拒绝其中一把密码。

---

## 核心技术原理

> 完整的密码学推演、CUDA 优化细节、PDFium 源码分析、大模型智能体黑白盒实测及防御检测建议，请阅读 **[技术深潜报告（docs/TECHNICAL.md）](docs/TECHNICAL.md)**。

1. **R6 双密钥独立封装（`/UE` ≠ `/OE`）**：
   在 PDF 2.0（`V=5, R=6` AES-256）标准安全处理器中，User 密码经 `/UE` 解出文件加密密钥，Owner 密码经 `/OE` 解出文件加密密钥。规范假定二者封装同一把密钥，但结构上完全独立，因此可以分别封装两把不同的 256-bit 文件密钥 `K_A ≠ K_B`。
2. **57-bit `/Perms` 生日碰撞（含打印权限位约束）**：
   主流引擎中，部分实现不校验 `/Perms`；另一些引擎（如 PDFium）仅校验解密后的 3 字节魔数 `"adb"`（24 bit）与 4 字节 `/P`（32 bit 自由变量），在 `/EncryptMetadata true` 时不校验 `perms[8]`。
   本项目提供基于逆向在线密钥扩展的 CUDA 搜索器（`collider/perms_collide.cu`），可在消费级 GPU 上搜索出一对同时满足 `"adb"` + 相同 `/P` + 允许打印（`bit 3 = 1`）的碰撞密钥 `K_A`、`K_B`。
   **一次碰撞，终身复用**：更换任意自定义密码或任意页面内容，均无需重新跑碰撞。
3. **跨引擎干净分流（1-Block 包装流 + Form XObject + OCG 双态）**：
   - 两份文档的完整内容（各自包含 `/Screen` 与 `/Print` 两个 OCG 图层）分别封装在独立 Form XObject（`/XA`、`/XB`）中；
   - 页面 `/Contents` 仅保留两条 16 字节单块包装流。通过筛选特定 IV，使其在另一把错误密钥下解密后末字节 `>= 0x11`（PDFium 的 `DecryptFinish` 会直接将其丢弃为精确的 0 字节），同时构造成无害 PDF 注释 `%...\n`，确保任意体积的双文档互不干扰；
   - OCG 的 `/Name` 字段同样筛选了双密钥均满足合法 1 字节 PKCS#7 填充的 IV，提升各类阅读器在打印事件下解析 OCG 的兼容性；
   - 中文与英文排版均转为纯矢量路径，彻底避免字体子集或 CID 字符串在双密钥下的解密冲突。

---

## 目录结构

```text
JanusPDF/
├── assets/
│   └── quad-preview.png             # 四态对比预览图
├── collider/
│   └── perms_collide.cu             # CUDA AES-256 /Perms 碰撞搜索器（含打印权限位约束）
├── docs/
│   └── TECHNICAL.md                 # 技术深潜报告（原理、智能体取证视角与防御建议）
├── generator/
│   ├── build_quad_mirror_pdf.py     # 四态（2 密码 × 屏显/打印）纯矢量中文宣言生成脚本
│   └── build_dual_key_pdf.py        # 极简双态（2 密码）生成脚本参考
├── samples/
│   ├── daybreak-nightfall-quad.pdf  # 最终四态成品样本
│   └── SHA256SUMS.txt               # 成品 SHA-256 校验文件
├── www/
│   ├── index.html                   # 零技术细节的静态试玩演示页
│   └── daybreak-nightfall-quad.pdf  # 供演示页直接下载的四态成品副本
├── LICENSE                          # MIT License
└── README.md
```

---

## 复现与自定义

### 环境依赖（Python）
```bash
pip install cryptography pypdf pymupdf fonttools
```

### 重新生成四态样本
```bash
python generator/build_quad_mirror_pdf.py
# 非 Windows 环境或自定义字体：
python generator/build_quad_mirror_pdf.py --font-regular /path/to/regular.ttf --font-bold /path/to/bold.ttf
```

### 重新搜索一组私有碰撞密钥（需要 NVIDIA GPU + CUDA）
```bash
nvcc -O3 -arch=sm_89 collider/perms_collide.cu -o perms_collide.exe
./perms_collide.exe
```

---

## 安全与边界说明

- **演示密钥公开**：仓库脚本中内置的 `K_A`、`K_B` 为公开演示密钥，**请勿用于加密真实隐私或机密文件**。如需真实保密，请修改 `collider/perms_collide.cu` 的初始种子重新生成私有密钥对，且不要公开所生成的底层文件密钥。
- **用途声明**：本项目仅用于探索 PDF 规范的结构自由度与格式奇观演示，采用 [MIT License](LICENSE) 开源。
