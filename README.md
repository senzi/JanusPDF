# JanusPDF

**一份 PDF，两组密码，四种视图。**

在阅读器的原生密码框中输入不同密码，即可查看不同内容。切换到打印或打印预览，还能看到各自的打印版本。整个过程无需 JavaScript 或额外插件。

> JanusPDF 得名于罗马神话中的双面神雅努斯（Janus）。本项目探索 PDF 加密机制、可选内容组与阅读器行为之间的关系。

![JanusPDF 四态预览](assets/quad-preview.png)

---

## 快速试玩

直接下载并打开 [samples/daybreak-nightfall-quad.pdf](samples/daybreak-nightfall-quad.pdf)，或访问在线演示页 [janus.closeai.moe](https://janus.closeai.moe)（对应仓库内 `www/` 目录）：

| 输入密码 | 查看方式 | 呈现内容 |
|---|---|---|
| `DAYBREAK2026` | 屏幕阅读 | **破晓之境 · 屏幕视图**（暖金象牙白主题） |
| `DAYBREAK2026` | 打印 / 打印预览（Ctrl+P） | **破晓之境 · 纸面刻印**（赤铜朱砂主题，正文完全不同） |
| `NIGHTFALL2026` | 屏幕阅读 | **夜幕之境 · 屏幕视图**（午夜深蓝主题） |
| `NIGHTFALL2026` | 打印 / 打印预览（Ctrl+P） | **夜幕之境 · 纸面刻印**（深靛紫墨主题，正文完全不同） |

### 示例文件校验

在仓库根目录运行下方命令，核对下载的文件是否与仓库中的示例一致。

- **文件名**：`daybreak-nightfall-quad.pdf`
- **大小**：`204,783` 字节
- **SHA-256**：`97bb7cefb2e3b7647b7d9ac67016e3d90e206fbb01d54c6b258b7aa1e185f28a`
- **SHA-512**：`27639f975df5b0008ad12cc2a0aaec3c4af5391d80a4bc370079b191ceb59c8b372789c64f1c6c7257d5ef49427101efbce1985e166c2ee9307f20ad427ce3b1`
- 校验清单：[samples/SHA256SUMS.txt](samples/SHA256SUMS.txt)

```bash
# Linux
(cd samples && sha256sum -c SHA256SUMS.txt)

# macOS
(cd samples && shasum -a 256 -c SHA256SUMS.txt)

# Windows PowerShell
Get-FileHash .\samples\daybreak-nightfall-quad.pdf -Algorithm SHA256
```

### 兼容性说明

- 在**绝大部分主流浏览器内置 PDF 阅读器与常见桌面 PDF 阅读器**中，两套密码的浏览与打印预览四态均能正常呈现；
- 极少数阅读器在特定路径下可能无法切换到打印视图，或因权限数据校验失败而拒绝其中一组密码。

---

## 核心技术原理

1. **密码选择内容。** 示例文件为用户密码和所有者密码分别关联不同的文件加密密钥。页面通过两条入口流调用对应的内容，每条入口流占 32 字节，包括 16 字节初始化向量（IV）和 16 字节密文。
2. **查看方式决定视图。** 每套内容都通过可选内容组（OCG）区分屏幕视图和打印视图。支持相应规则的阅读器会在打印时切换显示内容。
3. **呈现效果取决于阅读器。** 示例使用两把不同的文件密钥，偏离了标准安全处理器的常规设计。四种视图能否正常呈现，还取决于阅读器如何校验权限数据、处理解码错误和应用打印规则。

[技术报告](docs/TECHNICAL.md) 介绍了文件结构、实验数据、阅读器行为及防御建议。

---

## 目录结构

```text
JanusPDF/
├── assets/
│   └── quad-preview.png             # 四态对比预览图
├── collider/
│   └── perms_collide.cu             # CUDA AES-256 /Perms 碰撞搜索器（含打印权限位约束）
├── docs/
│   └── TECHNICAL.md                 # 技术报告（原理、自动化分析与防御建议）
├── generator/
│   ├── build_quad_mirror_pdf.py     # 四态示例生成脚本（两组密码 × 屏幕与打印视图）
│   └── build_dual_key_pdf.py        # 极简双态（2 密码）生成脚本参考
├── samples/
│   ├── daybreak-nightfall-quad.pdf  # 四态示例文件
│   └── SHA256SUMS.txt               # 示例文件 SHA-256 校验文件
├── www/
│   ├── index.html                   # 零技术细节的静态试玩演示页
│   └── daybreak-nightfall-quad.pdf  # 供演示页直接下载的示例文件副本
├── wrangler.jsonc                   # Cloudflare Workers 静态部署配置（janus.closeai.moe）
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

**演示密码和文件加密密钥均已公开，示例文件不具备保密性。** 即使更换密钥，也不建议将此实验方案用于存储或传输敏感信息，或作为访问控制与文档真实性验证的依据。

本项目采用 [MIT License](LICENSE) 开源。
