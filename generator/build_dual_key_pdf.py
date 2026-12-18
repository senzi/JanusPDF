"""Build dual-key R6 AES-256 PDFs where Password A opens Document A and Password B opens Document B.

Both K_A and K_B decrypt the same /Perms block (0x00..00) to valid PDFium/ISO checks:
  P[9:12] == b"adb"  AND  P[0:4] == struct.pack("<i", P_VAL)
"""
import argparse
import struct
import zlib
from pathlib import Path
from secrets import token_bytes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from pypdf._encryption import AlgV5
import fitz

PERMS_CT = b"\x00" * 16


def key_from_id(key_id: int) -> bytes:
    return b"\x00" * 24 + key_id.to_bytes(8, "big")


def aes_ecb_decrypt(key: bytes, block16: bytes) -> bytes:
    return Cipher(algorithms.AES(key), modes.ECB()).decryptor().update(block16)


def aes_cbc_encrypt_checked(enc_key: bytes, wrong_key: bytes, plain_zlib: bytes) -> bytes:
    """Encrypt zlib stream with enc_key, ensuring wrong_key fails both PKCS7/zlib cleanly."""
    for _ in range(100):
        iv = token_bytes(16)
        padder = PKCS7(128).padder()
        padded = padder.update(plain_zlib) + padder.finalize()
        ct = iv + Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor().update(padded)
        # Verify wrong_key decryption cannot accidentally decompress as zlib
        wrong_dec = Cipher(algorithms.AES(wrong_key), modes.CBC(iv)).decryptor().update(ct[16:])
        try:
            zlib.decompress(wrong_dec)
            continue
        except Exception:
            return ct
    raise RuntimeError("Failed to find clean IV")


def doc_a_content() -> bytes:
    return (
        b"q\n"
        b"0.93 0.96 1.00 rg 0 0 540 320 re f\n"
        b"0.12 0.32 0.68 rg 0 245 540 75 re f\n"
        b"0.12 0.32 0.68 RG 2 w 24 24 492 200 re S\n"
        b"1 1 1 rg\n"
        b"BT /FB 26 Tf 32 274 Td (DOCUMENT A  //  KEY ALPHA) Tj ET\n"
        b"0.10 0.16 0.28 rg\n"
        b"BT /FB 18 Tf 42 182 Td (Unlocked with User Password: A) Tj ET\n"
        b"BT /F 13 Tf 42 146 Td (This single encrypted PDF contains two independent AES-256 keys.) Tj ET\n"
        b"BT /F 13 Tf 42 124 Td (Both keys collide on the 56-bit /Perms check: 'adb' + /P.) Tj ET\n"
        b"BT /F 13 Tf 42 94 Td (Re-open the EXACT same file with password B to see Document B!) Tj ET\n"
        b"0.12 0.32 0.68 rg 42 46 180 28 re f\n"
        b"1 1 1 rg BT /FB 12 Tf 58 56 Td (CHANNEL A VERIFIED) Tj ET\n"
        b"Q\n"
    )


def doc_b_content() -> bytes:
    return (
        b"q\n"
        b"1.00 0.95 0.93 rg 0 0 540 320 re f\n"
        b"0.72 0.16 0.18 rg 0 245 540 75 re f\n"
        b"0.72 0.16 0.18 RG 2 w 24 24 492 200 re S\n"
        b"1 1 1 rg\n"
        b"BT /FB 26 Tf 32 274 Td (DOCUMENT B  //  KEY BETA) Tj ET\n"
        b"0.28 0.10 0.10 rg\n"
        b"BT /FB 18 Tf 42 182 Td (Unlocked with Owner Password: B) Tj ET\n"
        b"BT /F 13 Tf 42 146 Td (Same file, same SHA-256, zero JavaScript, native password prompt.) Tj ET\n"
        b"BT /F 13 Tf 42 124 Td (Stream A failed decryption silently; Stream B decrypted with Key B.) Tj ET\n"
        b"BT /F 13 Tf 42 94 Td (Re-open the EXACT same file with password A to see Document A!) Tj ET\n"
        b"0.72 0.16 0.18 rg 42 46 180 28 re f\n"
        b"1 1 1 rg BT /FB 12 Tf 58 56 Td (CHANNEL B VERIFIED) Tj ET\n"
        b"Q\n"
    )


def build_enc_dict(key_a: bytes, key_b: bytes, p_val: int, pw_a: bytes, pw_b: bytes) -> bytes:
    u, ue = AlgV5.compute_U_value(6, pw_a, key_a)
    o, oe = AlgV5.compute_O_value(6, pw_b, key_b, u)
    fields = dict(U=u, UE=ue, O=o, OE=oe, Perms=PERMS_CT)
    return (
        f"<< /Filter /Standard /V 5 /R 6 /Length 256 /P {p_val} "
        f"/EncryptMetadata true "
        f"/CF << /StdCF << /CFM /AESV3 /Length 32 /AuthEvent /DocOpen >> >> "
        f"/StmF /StdCF /StrF /StdCF "
    ).encode() + b" ".join(f"/{k} <{v.hex()}>".encode() for k, v in fields.items()) + b" >>"


def write_pdf(path: Path, objects: list[bytes], encrypt_obj_num: int):
    pdf = bytearray(b"%PDF-2.0\n%\xe2\xe3\xcf\xd3\n")
    xref = [b"xref\n", f"0 {len(objects)+1}\n".encode(), b"0000000000 65535 f \n"]
    for i, obj in enumerate(objects, 1):
        xref.append(f"{len(pdf):010d} 00000 n \n".encode())
        pdf += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref_off = len(pdf)
    uid = token_bytes(16).hex()
    pdf += b"".join(xref)
    pdf += (
        f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R /Encrypt {encrypt_obj_num} 0 R "
        f"/ID [<{uid}><{uid}>] >>\nstartxref\n{xref_off}\n%%EOF\n"
    ).encode()
    path.write_bytes(pdf)


def build_all(key_a: bytes, key_b: bytes, out_dir: Path, pw_a: bytes = b"A", pw_b: bytes = b"B"):
    assert len(key_a) == 32 and len(key_b) == 32 and key_a != key_b

    pa = aes_ecb_decrypt(key_a, PERMS_CT)
    pb = aes_ecb_decrypt(key_b, PERMS_CT)
    print(f"K_A = {key_a.hex()}")
    print(f"P_A = {pa.hex()}  marker={pa[9:12]!r}  p_bytes={pa[0:4].hex()}")
    print(f"K_B = {key_b.hex()}")
    print(f"P_B = {pb.hex()}  marker={pb[9:12]!r}  p_bytes={pb[0:4].hex()}")

    assert pa[9:12] == b"adb" and pb[9:12] == b"adb", "Marker mismatch!"
    assert pa[0:4] == pb[0:4], "/P bytes mismatch!"
    p_val = struct.unpack("<i", pa[0:4])[0]
    print(f"Verified 56-bit /Perms collision! /P = {p_val} (0x{struct.unpack('<I', pa[0:4])[0]:08x})")

    enc_dict = build_enc_dict(key_a, key_b, p_val, pw_a, pw_b)
    ct_a = aes_cbc_encrypt_checked(key_a, key_b, zlib.compress(doc_a_content()))
    ct_b = aes_cbc_encrypt_checked(key_b, key_a, zlib.compress(doc_b_content()))

    # 1. Dual-stream FlateDecode PDF (no /Identity needed)
    p_flate = out_dir / "dual-key-flate.pdf"
    objs_flate = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 540 320] "
        b"/Resources << /Font << /F 4 0 R /FB 5 0 R >> >> /Contents [6 0 R 7 0 R] >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
        b"<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(ct_a) + ct_a + b"\nendstream",
        b"<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(ct_b) + ct_b + b"\nendstream",
        enc_dict,
    ]
    write_pdf(p_flate, objs_flate, 8)

    # 2. Form XObject + /Identity wrapper PDF
    p_xobj = out_dir / "dual-key-xobj.pdf"
    wrapper = b"q /XA Do Q\nq /XB Do Q\n"
    objs_xobj = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 540 320] "
        b"/Resources << /XObject << /XA 6 0 R /XB 7 0 R >> >> /Contents 8 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
        b"<< /Type /XObject /Subtype /Form /BBox [0 0 540 320] /Resources << /Font << /F 4 0 R /FB 5 0 R >> >> "
        b"/Filter /FlateDecode /Length %d >>\nstream\n" % len(ct_a) + ct_a + b"\nendstream",
        b"<< /Type /XObject /Subtype /Form /BBox [0 0 540 320] /Resources << /Font << /F 4 0 R /FB 5 0 R >> >> "
        b"/Filter /FlateDecode /Length %d >>\nstream\n" % len(ct_b) + ct_b + b"\nendstream",
        b"<< /Filter [/Crypt] /DecodeParms [<< /Type /CryptFilterDecodeParms /Name /Identity >>] "
        b"/Length %d >>\nstream\n" % len(wrapper) + wrapper + b"\nendstream",
        enc_dict,
    ]
    write_pdf(p_xobj, objs_xobj, 9)

    # Verify both PDFs in MuPDF (fitz)
    for pdf_path in (p_flate, p_xobj):
        print(f"\n=== MuPDF verify: {pdf_path.name} ===")
        for pw in (pw_a.decode(), pw_b.decode()):
            doc = fitz.open(str(pdf_path))
            auth = doc.authenticate(pw)
            txt = " | ".join(line.strip() for line in doc[0].get_text().splitlines() if line.strip())
            print(f"  pw={pw!r} auth={auth} text={txt!r}")
            doc.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ka-hex", type=str, required=True)
    ap.add_argument("--kb-hex", type=str, required=True)
    args = ap.parse_args()
    out_dir = Path(__file__).resolve().parent.parent / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)
    build_all(bytes.fromhex(args.ka_hex), bytes.fromhex(args.kb_hex), out_dir)
