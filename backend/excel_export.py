import io
import zipfile
from typing import Any, Dict, List, Optional
from xml.sax.saxutils import escape


def _xml_safe_text(val: Any) -> str:
    if val is None:
        return "-"
    s = str(val)
    # XML 1.0 melarang karakter kontrol selain \t, \n, \r
    return "".join(ch for ch in s if ch in ("\t", "\n", "\r") or ord(ch) >= 32)


def _col_letter(col_idx: int) -> str:
    """Konversi indeks kolom 1-based ke huruf kolom Excel (1->A, 27->AA)."""
    out = []
    n = col_idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out.append(chr(65 + rem))
    return "".join(reversed(out))


def _cell_xml(row_idx: int, col_idx: int, value: Any, style_id: int = 0) -> str:
    ref = f"{_col_letter(col_idx)}{row_idx}"
    if isinstance(value, bool):
        return f'<c r="{ref}" t="inlineStr" s="{style_id}"><is><t>{"Ya" if value else "Tidak"}</t></is></c>'
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return f'<c r="{ref}" s="{style_id}"><v>{value}</v></c>'
    txt = escape(_xml_safe_text(value))
    return f'<c r="{ref}" t="inlineStr" s="{style_id}"><is><t xml:space="preserve">{txt}</t></is></c>'


def _build_sheet_xml(
    rows: List[List[tuple]],
    col_widths: List[float],
    freeze_header: bool = True,
    auto_filter_cols: Optional[int] = None,
    row_heights: Optional[Dict[int, float]] = None,
) -> str:
    cols_xml = "".join(
        f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>'
        for i, w in enumerate(col_widths, start=1)
    )
    sheet_views = (
        '<sheetViews><sheetView workbookViewId="0">'
        '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
        "</sheetView></sheetViews>"
        if freeze_header
        else '<sheetViews><sheetView workbookViewId="0"/></sheetViews>'
    )

    row_xml_parts: List[str] = []
    heights = row_heights or {}
    for r_idx, row_cells in enumerate(rows, start=1):
        ht = heights.get(r_idx)
        ht_attr = f' ht="{ht}" customHeight="1"' if ht else ""
        cells_xml = "".join(
            _cell_xml(r_idx, c_idx, val, style_id)
            for c_idx, (val, style_id) in enumerate(row_cells, start=1)
        )
        row_xml_parts.append(f'<row r="{r_idx}"{ht_attr}>{cells_xml}</row>')

    filter_xml = ""
    if auto_filter_cols and len(rows) >= 1:
        end_col = _col_letter(auto_filter_cols)
        filter_xml = f'<autoFilter ref="A1:{end_col}{len(rows)}"/>'

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{sheet_views}"
        "<sheetFormatPr defaultRowHeight=\"20\"/>"
        f"<cols>{cols_xml}</cols>"
        f"<sheetData>{''.join(row_xml_parts)}</sheetData>"
        f"{filter_xml}"
        "</worksheet>"
    )


def _styles_xml() -> str:
    # Style IDs:
    # 0 = Normal text left-aligned wrapped
    # 1 = Header (Navy fill, white bold, centered)
    # 2 = Center text
    # 3 = Zebra light row left-aligned
    # 4 = Zebra light row centered
    # 5 = Green badge (Normal / Benar)
    # 6 = Red badge (AI / Salah)
    # 7 = Amber badge (Belum Diverifikasi / Tidak pasti)
    # 8 = Title bold large
    # 9 = Section bold label
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="5">'
        '<font><sz val="10"/><name val="Calibri"/><color rgb="FF1E293B"/></font>'
        '<font><b/><sz val="10"/><name val="Calibri"/><color rgb="FFFFFFFF"/></font>'
        '<font><b/><sz val="10"/><name val="Calibri"/><color rgb="FF065F46"/></font>'
        '<font><b/><sz val="10"/><name val="Calibri"/><color rgb="FF9F1239"/></font>'
        '<font><b/><sz val="12"/><name val="Calibri"/><color rgb="FF0F172A"/></font>'
        "</fonts>"
        '<fills count="7">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF0F172A"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFF8FAFC"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFD1FAE5"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFFFE4E6"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFFEF3C7"/></patternFill></fill>'
        "</fills>"
        '<borders count="2">'
        '<border><left/><right/><top/><bottom/><diagonal/></border>'
        '<border>'
        '<left style="thin"><color rgb="FFCBD5E1"/></left>'
        '<right style="thin"><color rgb="FFCBD5E1"/></right>'
        '<top style="thin"><color rgb="FFCBD5E1"/></top>'
        '<bottom style="thin"><color rgb="FFCBD5E1"/></bottom>'
        "<diagonal/>"
        "</border>"
        "</borders>"
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="10">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="3" borderId="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="3" borderId="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="2" fillId="4" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>'
        '<xf numFmtId="0" fontId="3" fillId="5" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="6" borderId="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>'
        '<xf numFmtId="0" fontId="4" fillId="0" borderId="0" applyFont="1" applyAlignment="1"><alignment vertical="center"/></xf>'
        '<xf numFmtId="0" fontId="4" fillId="3" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>'
        "</cellXfs>"
        "</styleSheet>"
    )


def _badge_style(text: str) -> int:
    low = (text or "").strip().lower()
    if low == "normal" or low.startswith("benar"):
        return 5
    if low == "ai" or low.startswith("salah"):
        return 6
    return 7


def build_lensint_xlsx(results: List[Dict[str, Any]], metrics: Dict[str, Any]) -> bytes:
    """Bangun berkas Excel (.xlsx) rapi dengan 2 sheet: Hasil Pengujian & Ringkasan Metrik."""
    headers = [
        "No",
        "Evidence ID",
        "Nama File",
        "Ukuran (KB)",
        "Resolusi",
        "BPP",
        "Kamera / Perangkat",
        "Skor EXIF (%)",
        "GPS",
        "C2PA / AI Manifest",
        "Profil Akuisisi",
        "ELA Mean",
        "ELA Std",
        "ELA Block-CV",
        "Noise Mean",
        "Noise Std",
        "Noise Block-CV",
        "FFT-HF Ratio",
        "Skor Forensik (%)",
        "Vault AES-256-GCM",
        "Threshold",
        "Prob. AI (%)",
        "Prob. Normal (%)",
        "Prediksi Sistem",
        "Label Aktual",
        "Status Evaluasi",
        "Keterangan Status",
        "Chain Index",
        "MD5 File",
        "SHA-256 File",
        "Timestamp UTC",
    ]
    col_widths_1 = [
        6, 15, 34, 13, 14, 10, 26, 13, 22, 34, 38,
        11, 11, 13, 12, 12, 14, 13, 15, 16, 11,
        13, 15, 16, 15, 18, 42, 12, 34, 66, 22,
    ]

    sheet1_rows: List[List[tuple]] = [[(h, 1) for h in headers]]
    row_heights_1: Dict[int, float] = {1: 28}

    for idx, r in enumerate(results, start=1):
        zebra_left = 3 if idx % 2 == 0 else 0
        zebra_center = 4 if idx % 2 == 0 else 2

        m = r.get("metadata") or {}
        ela_m = r.get("ela_metrics") or {}
        noise_m = r.get("noise_metrics") or {}
        fa = r.get("forensic_analysis") or {}

        res_text = f"{m['width']}x{m['height']}" if m.get("width") and m.get("height") else "-"
        cam_text = " ".join(x for x in (m.get("make"), m.get("model")) if x) or "-"
        gps_obj = m.get("gps")
        gps_text = f"{gps_obj['lat']}, {gps_obj['lon']}" if isinstance(gps_obj, dict) else "-"
        c2pa_text = "; ".join(r.get("c2pa_details") or []) if r.get("c2pa_detected") else "Tidak terdeteksi"
        ai_prob = r.get("ai_probability")
        ai_pct = round(float(ai_prob) * 100, 2) if ai_prob is not None else "N/A"
        norm_pct = round((1.0 - float(ai_prob)) * 100, 2) if ai_prob is not None else "N/A"
        f_score = fa.get("forensic_score")
        f_pct = round(float(f_score) * 100, 1) if f_score is not None else "-"
        size_kb = round(float(r.get("size_bytes", 0)) / 1024.0, 2)

        pred = str(r.get("prediction") or "-")
        actual = str(r.get("ground_truth") or "Belum diisi")
        eval_status = str(r.get("eval_status") or "Belum Diverifikasi")

        row = [
            (idx, zebra_center),
            (r.get("evidence_id") or "-", zebra_center),
            (r.get("filename") or "-", zebra_left),
            (size_kb, zebra_center),
            (res_text, zebra_center),
            (m.get("bits_per_pixel") if m.get("bits_per_pixel") is not None else "-", zebra_center),
            (cam_text, zebra_left),
            (m.get("exif_completeness_score", 0), zebra_center),
            (gps_text, zebra_center),
            (c2pa_text, zebra_left),
            (fa.get("acquisition_profile") or "-", zebra_left),
            (ela_m.get("ela_mean") if ela_m.get("ela_mean") is not None else "-", zebra_center),
            (ela_m.get("ela_std") if ela_m.get("ela_std") is not None else "-", zebra_center),
            (ela_m.get("ela_block_cv") if ela_m.get("ela_block_cv") is not None else "-", zebra_center),
            (noise_m.get("noise_mean") if noise_m.get("noise_mean") is not None else "-", zebra_center),
            (noise_m.get("noise_std") if noise_m.get("noise_std") is not None else "-", zebra_center),
            (noise_m.get("noise_block_cv") if noise_m.get("noise_block_cv") is not None else "-", zebra_center),
            (noise_m.get("fft_high_freq_ratio") if noise_m.get("fft_high_freq_ratio") is not None else "-", zebra_center),
            (f_pct, zebra_center),
            ("Terenkripsi" if r.get("vault_encrypted") else "Tidak disimpan", zebra_center),
            (r.get("threshold", 0.5), zebra_center),
            (ai_pct, zebra_center),
            (norm_pct, zebra_center),
            (pred, _badge_style(pred)),
            (actual, _badge_style(actual) if actual in ("AI", "Normal") else zebra_center),
            (eval_status, _badge_style(eval_status)),
            (r.get("status_detail") or "-", zebra_left),
            (r.get("chain_index", "-"), zebra_center),
            (r.get("file_md5") or "-", zebra_left),
            (r.get("file_sha256") or "-", zebra_left),
            (r.get("timestamp") or "-", zebra_center),
        ]
        sheet1_rows.append(row)
        row_heights_1[idx + 1] = 24

    # Sheet 2: Ringkasan Evaluasi & Confusion Matrix
    sheet2_rows: List[List[tuple]] = [
        [("LENSINT WEB v3.6 — RINGKASAN EVALUASI MODEL (Positif = AI, Negatif = Normal)", 8), ("", 8), ("", 8)],
        [("", 0), ("", 0), ("", 0)],
        [("Metrik Performa", 1), ("Nilai", 1), ("Keterangan / Rumus", 1)],
        [("Sampel Terlabel", 0), (metrics.get("total", 0), 2), ("Jumlah sampel dengan Ground Truth AI/Normal", 0)],
        [("True Positive (TP)", 3), (metrics.get("tp", 0), 5), ("Aktual AI & Prediksi AI", 3)],
        [("True Negative (TN)", 0), (metrics.get("tn", 0), 5), ("Aktual Normal & Prediksi Normal", 0)],
        [("False Positive (FP)", 3), (metrics.get("fp", 0), 6), ("Aktual Normal salah diprediksi AI", 3)],
        [("False Negative (FN)", 0), (metrics.get("fn", 0), 6), ("Aktual AI salah diprediksi Normal", 0)],
        [("Akurasi (%)", 3), (f"{metrics.get('accuracy', '0.00')}%", 4), ("(TP + TN) / Total", 3)],
        [("Presisi AI (%)", 0), (f"{metrics.get('precision', '0.00')}%", 2), ("TP / (TP + FP)", 0)],
        [("Recall / Sensitivity AI (%)", 3), (f"{metrics.get('recall', '0.00')}%", 4), ("TP / (TP + FN)", 3)],
        [("Specificity Normal (%)", 0), (f"{metrics.get('specificity', '0.00')}%", 2), ("TN / (TN + FP)", 0)],
        [("F1-Score (%)", 3), (f"{metrics.get('f1', '0.00')}%", 4), ("2 * Precision * Recall / (Precision + Recall)", 3)],
        [("Balanced Accuracy (%)", 0), (f"{metrics.get('balancedAccuracy', '0.00')}%", 2), ("(Sensitivity + Specificity) / 2", 0)],
        [("False Positive Rate (%)", 3), (f"{metrics.get('fpr', '0.00')}%", 4), ("FP / (FP + TN)", 3)],
        [("False Negative Rate (%)", 0), (f"{metrics.get('fnr', '0.00')}%", 2), ("FN / (FN + TP)", 0)],
        [("", 0), ("", 0), ("", 0)],
        [("Confusion Matrix", 1), ("Prediksi: AI", 1), ("Prediksi: Normal", 1)],
        [("Aktual: AI", 9), (f"TP: {metrics.get('tp', 0)}", 5), (f"FN: {metrics.get('fn', 0)}", 6)],
        [("Aktual: Normal", 9), (f"FP: {metrics.get('fp', 0)}", 6), (f"TN: {metrics.get('tn', 0)}", 5)],
    ]
    col_widths_2 = [30, 22, 48]

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-package.styles+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        '<sheet name="Hasil Pengujian" sheetId="1" r:id="rId1"/>'
        '<sheet name="Ringkasan Metrik" sheetId="2" r:id="rId2"/>'
        "</sheets>"
        "</workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        "</Relationships>"
    )

    sheet1_xml = _build_sheet_xml(
        sheet1_rows,
        col_widths_1,
        freeze_header=True,
        auto_filter_cols=len(headers),
        row_heights=row_heights_1,
    )
    sheet2_xml = _build_sheet_xml(
        sheet2_rows,
        col_widths_2,
        freeze_header=False,
        auto_filter_cols=None,
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types.encode("utf-8"))
        zf.writestr("_rels/.rels", root_rels.encode("utf-8"))
        zf.writestr("xl/workbook.xml", workbook_xml.encode("utf-8"))
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels.encode("utf-8"))
        zf.writestr("xl/styles.xml", _styles_xml().encode("utf-8"))
        zf.writestr("xl/worksheets/sheet1.xml", sheet1_xml.encode("utf-8"))
        zf.writestr("xl/worksheets/sheet2.xml", sheet2_xml.encode("utf-8"))

    return buf.getvalue()
