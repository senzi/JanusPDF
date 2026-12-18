"""Build a 4-state (2 passwords x Screen/Print) encrypted PDF with zero JavaScript (v3).

Fixes Chrome (PDFium) blank-page bug on the second password:
  PDFium's CPDF_StreamAcc::ProcessFilteredData falls back to raw undecoded bytes when
  FlateDecode fails. For a 100 KB first stream, random fallback bytes inevitably contain
  unclosed delimiters or state operators that corrupt the second stream.

Solution (100% standard /StdCF, zero /Identity):
  - Put heavy vector artwork in Form XObjects /XA (encrypted with K_A) and /XB (encrypted with K_B).
  - Page /Contents is [stream_8, stream_9], where each stream is a tiny 1-block (16-byte)
    FlateDecode call ("/XA Do" or "/XB Do").
  - For each tiny wrapper stream, search a 16-byte IV (~0.3s) so that decrypting it with the
    WRONG key yields a 16-byte valid PDF comment: 0x25 ('%') + 14 non-CR/LF bytes + 0x0a ('\\n').
  - Result:
      * Viewers that skip failed FlateDecode streams (MuPDF, UPDF, Firefox) cleanly skip it.
      * Viewers that fall back to raw bytes (Chrome/Edge PDFium) parse a harmless PDF comment
        line and execute the active stream cleanly!
"""
import argparse
import os
import zlib
from pathlib import Path
from secrets import token_bytes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from fontTools.ttLib import TTFont
from fontTools.pens.basePen import BasePen
from pypdf._encryption import AlgV5
import fitz

# Precomputed 57-bit /Perms collision pair (for /Perms = 16 zero bytes)
# /P = 0x873a5c55 (-2026218411): Print (bit 3) = 1, High-Res Print (bit 12) = 1, Copy (bit 5) = 1
PERMS_CT = b"\x00" * 16
KEY_A = bytes.fromhex("dd20f545ed7529f0c821ebbb7c66ef17ee259abc67784419f3c48d5ff06b6492")
KEY_B = bytes.fromhex("350eba3e80385d92468e6cc5a473ece91221c2eb875d13e75d61e8978aca737e")
P_VAL = -2026218411  # 0x873a5c55

PW_A = b"DAYBREAK2026"
PW_B = b"NIGHTFALL2026"

PAGE_W, PAGE_H = 595, 420


class PDFPathPen(BasePen):
    def __init__(self, glyphSet, scale: float, ox: float, oy: float):
        super().__init__(glyphSet)
        self.scale = scale
        self.ox = ox
        self.oy = oy
        self.ops: list[str] = []
        self.cur = (0.0, 0.0)

    def _pt(self, pt):
        return self.ox + pt[0] * self.scale, self.oy + pt[1] * self.scale

    def _fmt(self, x, y):
        return f"{x:.1f} {y:.1f}"

    def _moveTo(self, p0):
        x0, y0 = self._pt(p0)
        self.ops.append(f"{self._fmt(x0, y0)} m")
        self.cur = (x0, y0)

    def _lineTo(self, p1):
        x1, y1 = self._pt(p1)
        self.ops.append(f"{self._fmt(x1, y1)} l")
        self.cur = (x1, y1)

    def _curveToOne(self, p1, p2, p3):
        x1, y1 = self._pt(p1)
        x2, y2 = self._pt(p2)
        x3, y3 = self._pt(p3)
        self.ops.append(f"{self._fmt(x1, y1)} {self._fmt(x2, y2)} {self._fmt(x3, y3)} c")
        self.cur = (x3, y3)

    def _qCurveToOne(self, p1, p2):
        x0, y0 = self.cur
        qx, qy = self._pt(p1)
        x2, y2 = self._pt(p2)
        c1x = x0 + (2.0 / 3.0) * (qx - x0)
        c1y = y0 + (2.0 / 3.0) * (qy - y0)
        c2x = x2 + (2.0 / 3.0) * (qx - x2)
        c2y = y2 + (2.0 / 3.0) * (qy - y2)
        self.ops.append(f"{self._fmt(c1x, c1y)} {self._fmt(c2x, c2y)} {self._fmt(x2, y2)} c")
        self.cur = (x2, y2)

    def _closePath(self):
        self.ops.append("h")


class VectorFont:
    def __init__(self, path: str, font_number: int = 0):
        self.tt = TTFont(path, fontNumber=font_number)
        self.upm = float(self.tt["head"].unitsPerEm)
        self.cmap = self.tt.getBestCmap()
        self.glyph_set = self.tt.getGlyphSet()
        self.hmtx = self.tt["hmtx"]

    def measure(self, text: str, size: float) -> float:
        scale = size / self.upm
        w = 0.0
        for ch in text:
            gname = self.cmap.get(ord(ch))
            w += (self.hmtx[gname][0] * scale) if gname else (size * 0.5)
        return w

    def draw_text(self, text: str, x: float, y: float, size: float, rgb: str) -> str:
        scale = size / self.upm
        cx = x
        ops = [f"{rgb} rg"]
        for ch in text:
            gname = self.cmap.get(ord(ch))
            if not gname:
                cx += size * 0.5
                continue
            glyph = self.glyph_set[gname]
            pen = PDFPathPen(self.glyph_set, scale, cx, y)
            glyph.draw(pen)
            if pen.ops:
                ops.extend(pen.ops)
                ops.append("f")
            cx += self.hmtx[gname][0] * scale
        return "\n".join(ops)

    def wrap_lines(self, text: str, size: float, max_w: float) -> list[str]:
        no_start = set("，。、；：！？）》】」』—.,;:!?)")
        lines: list[str] = []
        cur = ""
        for ch in text:
            cand = cur + ch
            if self.measure(cand, size) <= max_w or not cur:
                cur = cand
            elif ch in no_start:
                if len(cur) > 1:
                    lines.append(cur[:-1])
                    cur = cur[-1] + ch
                else:
                    cur = cand
            else:
                lines.append(cur)
                cur = ch
        if cur:
            lines.append(cur)
        return lines


def circle_path(cx: float, cy: float, r: float) -> str:
    k = 0.552285 * r
    return (
        f"{cx+r:.1f} {cy:.1f} m "
        f"{cx+r:.1f} {cy+k:.1f} {cx+k:.1f} {cy+r:.1f} {cx:.1f} {cy+r:.1f} c "
        f"{cx-k:.1f} {cy+r:.1f} {cx-r:.1f} {cy+k:.1f} {cx-r:.1f} {cy:.1f} c "
        f"{cx-r:.1f} {cy-k:.1f} {cx-k:.1f} {cy-r:.1f} {cx:.1f} {cy-r:.1f} c "
        f"{cx+k:.1f} {cy-r:.1f} {cx+r:.1f} {cy-k:.1f} {cx+r:.1f} {cy:.1f} c"
    )


def render_card(
    vf_reg: VectorFont,
    vf_bold: VectorFont,
    *,
    bg_rgb: str,
    header_rgb: str,
    accent_rgb: str,
    title_rgb: str,
    body_rgb: str,
    badge_bg: str,
    badge_fg: str,
    header_left: str,
    header_right: str,
    headline: str,
    paragraphs: list[str],
    footer_badge: str,
    emblem: str,
) -> str:
    ops: list[str] = []
    ops.append(f"{bg_rgb} rg 0 0 {PAGE_W} {PAGE_H} re f")
    ops.append(f"{header_rgb} rg 0 {PAGE_H - 72} {PAGE_W} 72 re f")
    ops.append(f"{accent_rgb} rg 0 {PAGE_H - 76} {PAGE_W} 4 re f")
    ops.append(f"{accent_rgb} RG 1.2 w 28 28 {PAGE_W - 56} {PAGE_H - 122} re S")

    ops.append(vf_bold.draw_text(header_left, 36, PAGE_H - 45, 16, "1 1 1"))
    rw = vf_bold.measure(header_right, 12)
    ops.append(vf_bold.draw_text(header_right, PAGE_W - 36 - rw, PAGE_H - 43, 12, "0.92 0.94 0.98"))

    ex, ey = PAGE_W - 76, PAGE_H - 134
    if emblem == "sun":
        ops.append(f"{accent_rgb} rg {circle_path(ex, ey, 20)} f")
        ops.append(f"{bg_rgb} rg {circle_path(ex, ey, 11)} f")
        ops.append(f"{accent_rgb} rg {circle_path(ex, ey, 6)} f")
    elif emblem == "sun_rays":
        ops.append(f"{accent_rgb} RG 2.2 w {circle_path(ex, ey, 23)} S")
        ops.append(f"{accent_rgb} rg {circle_path(ex, ey, 14)} f")
        ops.append(f"{bg_rgb} rg {circle_path(ex, ey, 5)} f")
    elif emblem == "moon":
        ops.append(f"{accent_rgb} rg {circle_path(ex, ey, 20)} f")
        ops.append(f"{bg_rgb} rg {circle_path(ex + 8, ey + 4, 17)} f")
    elif emblem == "eclipse":
        ops.append(f"{accent_rgb} rg {circle_path(ex, ey, 21)} f")
        ops.append(f"{bg_rgb} rg {circle_path(ex, ey, 15)} f")
        ops.append(f"{header_rgb} rg {circle_path(ex - 3, ey, 11)} f")

    ops.append(vf_bold.draw_text(headline, 46, PAGE_H - 144, 24, title_rgb))
    ops.append(f"{accent_rgb} RG 0.8 w 46 {PAGE_H - 160} m {PAGE_W - 115} {PAGE_H - 160} l S")

    y = PAGE_H - 190
    max_w = PAGE_W - 96
    for para in paragraphs:
        for line in vf_reg.wrap_lines(para, 13.5, max_w):
            ops.append(vf_reg.draw_text(line, 46, y, 13.5, body_rgb))
            y -= 22
        y -= 10

    bw = vf_bold.measure(footer_badge, 11.5) + 28
    ops.append(f"{badge_bg} rg 46 44 {bw:.1f} 26 re f")
    ops.append(vf_bold.draw_text(footer_badge, 60, 52.5, 11.5, badge_fg))
    return "\n".join(ops) + "\n"


def aes_cbc_encrypt(key: bytes, data: bytes) -> bytes:
    iv = token_bytes(16)
    padder = PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    return iv + Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(padded)


def encrypt_comment_fallback_wrapper(enc_key: bytes, wrong_key: bytes, cmd: bytes) -> bytes:
    """Encrypt a tiny 1-block FlateDecode wrapper stream so wrong_key yields '%<14 safe bytes>\\n'."""
    z = zlib.compress(cmd, level=9)
    assert len(z) <= 15, f"Compressed wrapper too big ({len(z)} > 15 bytes)"
    padder = PKCS7(128).padder()
    padded = padder.update(z) + padder.finalize()
    assert len(padded) == 16

    enc_ecb = Cipher(algorithms.AES(enc_key), modes.ECB()).encryptor()
    dec_wrong_ecb = Cipher(algorithms.AES(wrong_key), modes.ECB()).decryptor()

    # For 1-block CBC:
    #   C0 = AES_Enc(enc_key, padded ^ IV)
    #   P_wrong = AES_Dec(wrong_key, C0) ^ IV
    # Chrome/PDFium's DecryptFinish checks `if (block_buf.back() < 16)` and drops the block
    # to 0 bytes whenever block_buf[15] >= 16!
    # We require:
    #   1) p_wrong[15] >= 0x11 (so PDFium drops the entire 1-block stream to 0 bytes!)
    #   2) p_wrong[0] == 0x25 ('%'), p_wrong[14] == 0x0a ('\n'), no CR/LF in [1:14],
    #      and p_wrong[15] is a harmless non-delimiter byte (fallback safety for any other engine).
    bad_last = set(b"()<>[]{}/%\r\n")
    for tries in range(1, 2_000_000):
        iv = token_bytes(16)
        x = bytes(a ^ b for a, b in zip(padded, iv))
        c0 = enc_ecb.update(x)
        w = dec_wrong_ecb.update(c0)
        p_wrong = bytes(a ^ b for a, b in zip(w, iv))
        if p_wrong[0] == 0x25 and p_wrong[14] == 0x0A and p_wrong[15] >= 0x11 and p_wrong[15] not in bad_last:
            mid = p_wrong[1:14]
            if 0x0A not in mid and 0x0D not in mid:
                print(f"  Found zero-drop/comment IV for {cmd!r} in {tries:,} tries: wrong_dec={p_wrong!r}")
                return iv + c0
    raise RuntimeError("Failed to find comment-fallback IV")


def encrypt_dual_valid_string(enc_key: bytes, wrong_key: bytes, data: bytes) -> bytes:
    """Encrypt a short (<16B) PDF string so wrong_key also yields valid PKCS#7 (0x01) non-empty bytes."""
    assert len(data) <= 15
    padder = PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    enc_ecb = Cipher(algorithms.AES(enc_key), modes.ECB()).encryptor()
    dec_wrong_ecb = Cipher(algorithms.AES(wrong_key), modes.ECB()).decryptor()
    for _ in range(100_000):
        iv = token_bytes(16)
        x = bytes(a ^ b for a, b in zip(padded, iv))
        c0 = enc_ecb.update(x)
        w = dec_wrong_ecb.update(c0)
        p_wrong = bytes(a ^ b for a, b in zip(w, iv))
        # Valid 1-byte PKCS#7 padding (0x01) and no NUL bytes in payload
        if p_wrong[15] == 0x01 and 0x00 not in p_wrong[:15]:
            return iv + c0
    raise RuntimeError("Failed to find dual-valid string IV")


def resolve_default_fonts() -> tuple[str, str]:
    win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    reg = win_fonts / "msyh.ttc"
    bold = win_fonts / "msyhbd.ttc"
    if reg.exists() and bold.exists():
        return str(reg), str(bold)
    raise FileNotFoundError("Default Chinese fonts not found; pass --font-regular and --font-bold.")


def build_quad_pdf_v3(out_path: Path, font_regular: str, font_bold: str):
    vf_reg = VectorFont(font_regular, 0)
    vf_bold = VectorFont(font_bold, 0)

    card_a_screen = render_card(
        vf_reg, vf_bold,
        bg_rgb="0.99 0.97 0.93",
        header_rgb="0.78 0.44 0.12",
        accent_rgb="0.88 0.62 0.24",
        title_rgb="0.34 0.18 0.05",
        body_rgb="0.24 0.18 0.12",
        badge_bg="0.78 0.44 0.12",
        badge_fg="1 1 1",
        header_left="破晓之境  ·  屏幕视图",
        header_right="DAYBREAK2026",
        headline="你正站在破晓的一侧。",
        paragraphs=[
            "你刚刚用 DAYBREAK2026 推开了这扇门。此刻映入眼帘的，只是这份文件在屏幕光影下为你呈现的一面。",
            "在同一份文件深处，还沉睡着与它互为镜像的另一重世界——若重新打开它，换上另一把属于夜幕的钥匙，眼前的一切都将彻底改写。",
            "先别急着合上。试着按下打印，或打开打印预览：当它离开屏幕、准备落向纸面时，文字会再次苏醒，说出只属于纸张的话。",
        ],
        footer_badge="破晓 · 屏幕阅读态  |  试着打印预览，或换一把钥匙重开",
        emblem="sun",
    )

    card_a_print = render_card(
        vf_reg, vf_bold,
        bg_rgb="0.98 0.94 0.92",
        header_rgb="0.64 0.16 0.14",
        accent_rgb="0.80 0.28 0.20",
        title_rgb="0.46 0.10 0.09",
        body_rgb="0.24 0.12 0.12",
        badge_bg="0.64 0.16 0.14",
        badge_fg="1 1 1",
        header_left="破晓之境  ·  纸面刻印",
        header_right="PRINT EDITION",
        headline="光已落纸，言语随之改变。",
        paragraphs=[
            "你现在看到的是打印预览，或是已经握在手中的纸页。刚才屏幕里那段关于破晓的引言已经退场，此刻浮现的，是只为纸面留存的宣言。",
            "同一把钥匙 DAYBREAK2026，在玻璃之后与在油墨之上，讲述的并不是同一个故事。你读到的这段话，从未在屏幕视图里露面。",
            "而在另一侧的夜幕之中，同样藏着两重截然不同的回响——屏上一段，纸上一段，静候另一把镜像钥匙去唤醒。",
        ],
        footer_badge="破晓 · 打印 / 预览态  |  此段宣言仅在落纸时显现",
        emblem="sun_rays",
    )

    card_b_screen = render_card(
        vf_reg, vf_bold,
        bg_rgb="0.07 0.11 0.19",
        header_rgb="0.13 0.21 0.36",
        accent_rgb="0.46 0.68 0.94",
        title_rgb="0.94 0.97 1.00",
        body_rgb="0.82 0.88 0.96",
        badge_bg="0.46 0.68 0.94",
        badge_fg="0.06 0.10 0.18",
        header_left="夜幕之境  ·  屏幕视图",
        header_right="NIGHTFALL2026",
        headline="欢迎步入夜幕的背面。",
        paragraphs=[
            "你用 NIGHTFALL2026 唤醒了这份文件的另一面。你此刻看到的午夜与微光，在另一把钥匙眼中从未存在过。",
            "它们共存于同一份文件之中，却像白昼与黑夜一样互不相见；若用破晓的钥匙重新开启，这里的一切都会瞬间消散，换上完全不同的面孔。",
            "而此刻你所读到的，仍只是夜幕的一半——打开打印预览，让它离开屏幕、走向纸面，真正的夜色宣言才会浮现。",
        ],
        footer_badge="夜幕 · 屏幕阅读态  |  试着打印预览，或换一把钥匙重开",
        emblem="moon",
    )

    card_b_print = render_card(
        vf_reg, vf_bold,
        bg_rgb="0.95 0.94 0.98",
        header_rgb="0.25 0.16 0.44",
        accent_rgb="0.45 0.34 0.72",
        title_rgb="0.20 0.12 0.38",
        body_rgb="0.18 0.16 0.28",
        badge_bg="0.25 0.16 0.44",
        badge_fg="1 1 1",
        header_left="夜幕之境  ·  纸面刻印",
        header_right="PRINT EDITION",
        headline="纸面已承夜色，信息已非从前。",
        paragraphs=[
            "你此刻正处于打印或打印预览之中。刚才屏幕里那片深蓝的夜幕已经隐去，现在呈现在你眼前的，是第四重、也是最后一份独立宣言。",
            "一份文件，两把镜像钥匙，两种呈现媒介——在破晓与夜幕之间，在屏幕与纸张之间，四段文字各自完整，互不重叠。",
            "当你把这一页真正印在纸上时，屏幕永远无法复述此刻你读到的内容。",
        ],
        footer_badge="夜幕 · 打印 / 预览态  |  四重宣言之终章 · 仅在纸面显现",
        emblem="eclipse",
    )

    xobj_a_plain = (
        f"/OC /Print BDC q\n{card_a_print}Q EMC\n"
        f"/OC /Screen BDC q\n{card_a_screen}Q EMC\n"
    ).encode("ascii")

    xobj_b_plain = (
        f"/OC /Print BDC q\n{card_b_print}Q EMC\n"
        f"/OC /Screen BDC q\n{card_b_screen}Q EMC\n"
    ).encode("ascii")

    ct_xobj_a = aes_cbc_encrypt(KEY_A, zlib.compress(xobj_a_plain, level=9))
    ct_xobj_b = aes_cbc_encrypt(KEY_B, zlib.compress(xobj_b_plain, level=9))

    # Tiny 1-block wrapper streams whose wrong-key decryption is a clean PDF comment '%...\n'
    ct_wrap_a = encrypt_comment_fallback_wrapper(KEY_A, KEY_B, b"/XA Do\n")
    ct_wrap_b = encrypt_comment_fallback_wrapper(KEY_B, KEY_A, b"/XB Do\n")

    ocg_screen_name = encrypt_dual_valid_string(KEY_A, KEY_B, b"Screen").hex()
    ocg_print_name = encrypt_dual_valid_string(KEY_A, KEY_B, b"Print").hex()

    u, ue = AlgV5.compute_U_value(6, PW_A, KEY_A)
    o, oe = AlgV5.compute_O_value(6, PW_B, KEY_B, u)
    fields = dict(U=u, UE=ue, O=o, OE=oe, Perms=PERMS_CT)
    enc_dict = (
        f"<< /Filter /Standard /V 5 /R 6 /Length 256 /P {P_VAL} /EncryptMetadata true "
        f"/CF << /StdCF << /CFM /AESV3 /Length 32 /AuthEvent /DocOpen >> >> "
        f"/StmF /StdCF /StrF /StdCF "
    ).encode() + b" ".join(f"/{k} <{v.hex()}>".encode() for k, v in fields.items()) + b" >>"

    objects = [
        # 1: Catalog
        b"<< /Type /Catalog /Pages 2 0 R /OCProperties << "
        b"/OCGs [4 0 R 5 0 R] "
        b"/D << /BaseState /ON /ON [4 0 R 5 0 R] /Order [4 0 R 5 0 R] "
        b"/AS [ << /Event /View /Category [/View] /OCGs [4 0 R 5 0 R] >> "
        b"<< /Event /Print /Category [/Print] /OCGs [4 0 R 5 0 R] >> ] >> >> >>",
        # 2: Pages
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        # 3: Page (Contents = [8 0 R, 9 0 R], Resources = XObjects /XA, /XB)
        f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
        f"/Resources << /XObject << /XA 6 0 R /XB 7 0 R >> /Properties << /Screen 4 0 R /Print 5 0 R >> >> "
        f"/Contents [8 0 R 9 0 R] >>".encode(),
        # 4: OCG Screen
        f"<< /Type /OCG /Name <{ocg_screen_name}> /Usage << /View << /ViewState /ON >> "
        f"/Print << /PrintState /OFF /Subtype /Artwork >> >> >>".encode(),
        # 5: OCG Print
        f"<< /Type /OCG /Name <{ocg_print_name}> /Usage << /View << /ViewState /OFF >> "
        f"/Print << /PrintState /ON /Subtype /Artwork >> >> >>".encode(),
        # 6: Form XObject /XA (DAYBREAK2026)
        f"<< /Type /XObject /Subtype /Form /BBox [0 0 {PAGE_W} {PAGE_H}] "
        f"/Resources << /Properties << /Screen 4 0 R /Print 5 0 R >> >> "
        f"/Filter /FlateDecode /Length {len(ct_xobj_a)} >>\nstream\n".encode()
        + ct_xobj_a + b"\nendstream",
        # 7: Form XObject /XB (NIGHTFALL2026)
        f"<< /Type /XObject /Subtype /Form /BBox [0 0 {PAGE_W} {PAGE_H}] "
        f"/Resources << /Properties << /Screen 4 0 R /Print 5 0 R >> >> "
        f"/Filter /FlateDecode /Length {len(ct_xobj_b)} >>\nstream\n".encode()
        + ct_xobj_b + b"\nendstream",
        # 8: Tiny wrapper stream A
        b"<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(ct_wrap_a) + ct_wrap_a + b"\nendstream",
        # 9: Tiny wrapper stream B
        b"<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(ct_wrap_b) + ct_wrap_b + b"\nendstream",
        # 10: Encrypt
        enc_dict,
    ]

    pdf = bytearray(b"%PDF-2.0\n%\xe2\xe3\xcf\xd3\n")
    xref = [b"xref\n", f"0 {len(objects)+1}\n".encode(), b"0000000000 65535 f \n"]
    for i, obj in enumerate(objects, 1):
        xref.append(f"{len(pdf):010d} 00000 n \n".encode())
        pdf += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref_off = len(pdf)
    uid = token_bytes(16).hex()
    pdf += b"".join(xref)
    pdf += (
        f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R /Encrypt 10 0 R "
        f"/ID [<{uid}><{uid}>] >>\nstartxref\n{xref_off}\n%%EOF\n"
    ).encode()
    out_path.write_bytes(pdf)
    print(f"Wrote {out_path} ({len(pdf):,} bytes)")

    # Verify in MuPDF: both passwords render distinct non-blank pages!
    import hashlib
    hashes = []
    for pw in (PW_A.decode(), PW_B.decode()):
        doc = fitz.open(str(out_path))
        auth = doc.authenticate(pw)
        assert auth != 0
        pix = doc[0].get_pixmap(dpi=100)
        h = hashlib.sha256(pix.samples).hexdigest()[:16]
        hashes.append(h)
        # Ensure page is not blank white
        assert len(set(pix.samples)) > 10, f"Blank page for {pw}!"
        print(f"  MuPDF [{pw:13s}] auth={auth} non-blank pixmap_sha256={h}")
        doc.close()
    assert hashes[0] != hashes[1]
    print("SUCCESS: v3 comment-fallback quad-state PDF verified!")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Build the 4-state JanusPDF sample.")
    ap.add_argument("--font-regular", default=None, help="Path to regular TTF/TTC font")
    ap.add_argument("--font-bold", default=None, help="Path to bold TTF/TTC font")
    ap.add_argument("-o", "--output", default=None, help="Output PDF path")
    args = ap.parse_args()

    if args.font_regular and args.font_bold:
        f_reg, f_bold = args.font_regular, args.font_bold
    else:
        f_reg, f_bold = resolve_default_fonts()

    out_path = Path(args.output) if args.output else (
        Path(__file__).resolve().parent.parent / "samples" / "daybreak-nightfall-quad.pdf"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    build_quad_pdf_v3(out_path, f_reg, f_bold)
