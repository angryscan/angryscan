#!/usr/bin/env python3
"""Deterministic mixed-format corpus generator for M2 vs v1 A/B file-pipeline benchmarking.

Generates TXT, CSV, XLSX, DOCX, ZIP (nested TXT + CSV), and a configurable large
streaming text file (default 256 MiB) containing checksum-valid test PII and
writes `corpus_manifest.json` with exact byte totals.

Pure Python 3 stdlib only.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import random
import xml.sax.saxutils as xml_utils
import zipfile
from pathlib import Path
from typing import Iterable

MIB = 1024 * 1024


def make_inn10(rng: random.Random) -> str:
    digits = [rng.randint(1, 9)] + [rng.randint(0, 9) for _ in range(8)]
    weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    check = (sum(d * w for d, w in zip(digits, weights)) % 11) % 10
    return "".join(str(d) for d in (*digits, check))


def make_inn12(rng: random.Random) -> str:
    digits = [rng.randint(1, 9)] + [rng.randint(0, 9) for _ in range(9)]
    w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    d11 = (sum(d * w for d, w in zip(digits, w11)) % 11) % 10
    digits11 = [*digits, d11]
    w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    d12 = (sum(d * w for d, w in zip(digits11, w12)) % 11) % 10
    return "".join(str(d) for d in (*digits11, d12))


def make_snils(rng: random.Random) -> str:
    # Ensure number > 001-001-998 so SNILS checksum rules apply cleanly.
    num = rng.randint(100_000_000, 899_999_999)
    s = f"{num:09d}"
    digits = [int(ch) for ch in s]
    total = sum(d * (9 - idx) for idx, d in enumerate(digits))
    if total < 100:
        ctrl = total
    elif total in (100, 101):
        ctrl = 0
    else:
        rem = total % 101
        ctrl = 0 if rem == 100 else rem
    return f"{s[0:3]}-{s[3:6]}-{s[6:9]} {ctrl:02d}"


def make_luhn_card(rng: random.Random, prefix: str = "4276") -> str:
    body = [int(ch) for ch in prefix] + [rng.randint(0, 9) for _ in range(15 - len(prefix))]
    total = 0
    for idx, digit in enumerate(reversed(body)):
        val = digit * 2 if idx % 2 == 0 else digit
        if val > 9:
            val -= 9
        total += val
    check = (10 - (total % 10)) % 10
    full = "".join(str(d) for d in (*body, check))
    return f"{full[0:4]}-{full[4:8]}-{full[8:12]}-{full[12:16]}"


def make_record(rng: random.Random, idx: int) -> dict[str, str]:
    first_names = ("Иван", "Елена", "Алексей", "Мария", "Дмитрий", "Ольга")
    last_names = ("Петров", "Смирнова", "Волков", "Соколова", "Кузнецов", "Морозова")
    full_name = f"{last_names[idx % len(last_names)]} {first_names[idx % len(first_names)]}"
    return {
        "id": str(idx + 1),
        "full_name": full_name,
        "inn": make_inn12(rng) if idx % 2 == 0 else make_inn10(rng),
        "snils": make_snils(rng),
        "email": f"client{idx + 1:04d}@corp-example.ru",
        "phone": f"+7 (916) {rng.randint(100, 999):03d}-{rng.randint(10, 99):02d}-{rng.randint(10, 99):02d}",
        "card": make_luhn_card(rng, "4276" if idx % 2 == 0 else "5469"),
    }


def write_zip_entries(path: Path, entries: Iterable[tuple[str, bytes]]) -> None:
    with zipfile.ZipFile(path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            info = zipfile.ZipInfo(filename=name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)


def build_xlsx_bytes(rows: list[dict[str, str]]) -> bytes:
    headers = ["id", "ФИО", "ИНН", "СНИЛС", "email", "телефон", "номер карты"]
    strings: list[str] = []
    string_index: dict[str, int] = {}

    def intern(value: str) -> int:
        idx = string_index.get(value)
        if idx is None:
            idx = len(strings)
            strings.append(value)
            string_index[value] = idx
        return idx

    table_rows: list[list[int]] = [[intern(h) for h in headers]]
    for rec in rows:
        table_rows.append(
            [
                intern(rec["id"]),
                intern(rec["full_name"]),
                intern(rec["inn"]),
                intern(rec["snils"]),
                intern(rec["email"]),
                intern(rec["phone"]),
                intern(rec["card"]),
            ]
        )

    sst_items = "".join(
        f"<si><t xml:space=\"preserve\">{xml_utils.escape(s)}</t></si>" for s in strings
    )
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'count="{len(strings)}" uniqueCount="{len(strings)}">{sst_items}</sst>'
    ).encode("utf-8")

    col_letters = ("A", "B", "C", "D", "E", "F", "G")
    row_xml_parts: list[str] = []
    for r_idx, row_vals in enumerate(table_rows, start=1):
        cells = "".join(
            f'<c r="{col_letters[c_idx]}{r_idx}" t="s"><v>{s_idx}</v></c>'
            for c_idx, s_idx in enumerate(row_vals)
        )
        row_xml_parts.append(f'<row r="{r_idx}">{cells}</row>')

    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{''.join(row_xml_parts)}</sheetData>"
        "</worksheet>"
    ).encode("utf-8")

    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    ).encode("utf-8")

    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    ).encode("utf-8")

    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Clients" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    ).encode("utf-8")

    workbook_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
        "</Relationships>"
    ).encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in (
            ("[Content_Types].xml", content_types_xml),
            ("_rels/.rels", root_rels_xml),
            ("xl/workbook.xml", workbook_xml),
            ("xl/_rels/workbook.xml.rels", workbook_rels_xml),
            ("xl/sharedStrings.xml", shared_strings_xml),
            ("xl/worksheets/sheet1.xml", sheet1_xml),
        ):
            info = zipfile.ZipInfo(filename=name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    return buf.getvalue()


def build_docx_bytes(rows: list[dict[str, str]]) -> bytes:
    paragraphs = []
    for rec in rows:
        text = (
            f"Клиент #{rec['id']}: {rec['full_name']}, "
            f"ИНН {rec['inn']}, СНИЛС {rec['snils']}, "
            f"телефон {rec['phone']}, email {rec['email']}, "
            f"номер карты {rec['card']}."
        )
        paragraphs.append(
            f"<w:p><w:r><w:t xml:space=\"preserve\">{xml_utils.escape(text)}</w:t></w:r></w:p>"
        )

    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(paragraphs)}</w:body>"
        "</w:document>"
    ).encode("utf-8")

    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    ).encode("utf-8")

    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        "</Relationships>"
    ).encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in (
            ("[Content_Types].xml", content_types_xml),
            ("_rels/.rels", root_rels_xml),
            ("word/document.xml", document_xml),
        ):
            info = zipfile.ZipInfo(filename=name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    return buf.getvalue()


def format_csv_bytes(rows: list[dict[str, str]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["id", "ФИО", "ИНН", "СНИЛС", "email", "телефон", "номер карты"])
    for rec in rows:
        writer.writerow(
            [
                rec["id"],
                rec["full_name"],
                rec["inn"],
                rec["snils"],
                rec["email"],
                rec["phone"],
                rec["card"],
            ]
        )
    return buf.getvalue().encode("utf-8")


def format_txt_bytes(rows: list[dict[str, str]]) -> bytes:
    lines = ["Отчет по клиентским реквизитам (тестовый корпус ПДн)"]
    for rec in rows:
        lines.append(
            f"[{rec['id']}] ФИО: {rec['full_name']} | ИНН: {rec['inn']} | "
            f"СНИЛС: {rec['snils']} | телефон: {rec['phone']} | "
            f"email: {rec['email']} | карта: {rec['card']}"
        )
    return ("\n".join(lines) + "\n").encode("utf-8")


def write_large_text_file(path: Path, target_bytes: int, rng: random.Random) -> None:
    start_rec = make_record(rng, 100)
    mid_rec = make_record(rng, 101)
    end_rec = make_record(rng, 102)

    def marker_line(tag: str, rec: dict[str, str]) -> bytes:
        return (
            f"{tag} Журнал событий: клиент {rec['full_name']}, ИНН {rec['inn']}, "
            f"СНИЛС {rec['snils']}, телефон {rec['phone']}, email {rec['email']}, "
            f"номер карты {rec['card']}\n"
        ).encode("utf-8")

    start_bytes = marker_line("START_MARKER", start_rec)
    mid_bytes = marker_line("MIDDLE_MARKER", mid_rec)
    end_bytes = marker_line("END_MARKER", end_rec)

    min_needed = len(start_bytes) + len(mid_bytes) + len(end_bytes)
    if target_bytes < min_needed:
        raise ValueError(
            f"large-mb target ({target_bytes} B) is smaller than marker payload ({min_needed} B)"
        )

    pad_line = b"status=ok subsystem=audit action=heartbeat message=clean_padding_line_no_pii\n"
    repeats = max(1, MIB // len(pad_line))
    chunk_block = (pad_line * repeats)[:MIB]
    # Trim chunk_block to a newline boundary if exact 1 MiB cut mid-line, or keep pure ASCII.
    # For arbitrary remainder bytes, pad with spaces + trailing '\n'.

    def write_padding(fh: io.BufferedWriter, count: int) -> None:
        remaining = count
        while remaining >= len(chunk_block):
            fh.write(chunk_block)
            remaining -= len(chunk_block)
        if remaining > 0:
            if remaining == 1:
                fh.write(b"\n")
            else:
                # Write whole pad lines if possible, then spaces + '\n'.
                full_lines = (remaining - 1) // len(pad_line)
                if full_lines > 0:
                    block = pad_line * full_lines
                    fh.write(block)
                    remaining -= len(block)
                if remaining > 1:
                    fh.write(b" " * (remaining - 1) + b"\n")
                elif remaining == 1:
                    fh.write(b"\n")

    mid_offset = target_bytes // 2
    pre_mid_pad = max(0, mid_offset - len(start_bytes))
    post_mid_pad = target_bytes - len(start_bytes) - pre_mid_pad - len(mid_bytes) - len(end_bytes)

    with open(path, "wb", buffering=MIB) as fh:
        fh.write(start_bytes)
        write_padding(fh, pre_mid_pad)
        fh.write(mid_bytes)
        write_padding(fh, post_mid_pad)
        fh.write(end_bytes)

    actual = path.stat().st_size
    if actual != target_bytes:
        raise RuntimeError(f"Expected {target_bytes} bytes in {path}, got {actual}")


def generate_corpus(
    out_dir: Path,
    large_mb: int = 256,
    seed: int = 42,
    manifest_path: Path | None = None,
) -> dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    records = [make_record(rng, idx) for idx in range(25)]

    txt_path = out_dir / "sample.txt"
    txt_path.write_bytes(format_txt_bytes(records[:10]))

    csv_path = out_dir / "records.csv"
    csv_path.write_bytes(format_csv_bytes(records[5:18]))

    xlsx_path = out_dir / "spreadsheet.xlsx"
    xlsx_path.write_bytes(build_xlsx_bytes(records[8:20]))

    docx_path = out_dir / "document.docx"
    docx_path.write_bytes(build_docx_bytes(records[10:22]))

    zip_path = out_dir / "bundle.zip"
    write_zip_entries(
        zip_path,
        [
            ("nested/info.txt", format_txt_bytes(records[15:22])),
            ("nested/table.csv", format_csv_bytes(records[18:25])),
        ],
    )

    large_path = out_dir / f"large_{large_mb}mib.txt"
    write_large_text_file(large_path, large_mb * MIB, rng)

    corpus_files = [txt_path, csv_path, xlsx_path, docx_path, zip_path, large_path]
    file_entries = [
        {"name": p.name, "bytes": p.stat().st_size}
        for p in corpus_files
    ]
    total_bytes = sum(item["bytes"] for item in file_entries)

    manifest = {
        "seed": seed,
        "large_mb": large_mb,
        "file_count": len(file_entries),
        "total_bytes": total_bytes,
        "files": file_entries,
    }

    target_manifest = manifest_path if manifest_path is not None else (out_dir / "corpus_manifest.json")
    target_manifest.parent.mkdir(parents=True, exist_ok=True)
    target_manifest.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate deterministic mixed-format corpus (TXT, CSV, XLSX, DOCX, ZIP, 256 MiB TXT)."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("corpus"),
        help="Destination directory for generated corpus files (default: ./corpus)",
    )
    parser.add_argument(
        "--large-mb",
        type=int,
        default=256,
        help="Size in MiB of the large streaming text file (default: 256)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic PRNG seed (default: 42)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Optional explicit path for corpus_manifest.json (default: <out-dir>/corpus_manifest.json)",
    )
    args = parser.parse_args()

    if args.large_mb < 1:
        parser.error("--large-mb must be >= 1")

    manifest = generate_corpus(
        out_dir=args.out_dir,
        large_mb=args.large_mb,
        seed=args.seed,
        manifest_path=args.manifest,
    )
    print(json.dumps(manifest, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
