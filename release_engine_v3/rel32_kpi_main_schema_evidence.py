"""REL3.2 — returned-file KPI main schema consistency evidence."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional

from release_engine_v3.rel32_preview_table_dom import (
    evaluate_preview_dom_binding_check,
    extract_table_dom_binding,
)
from release_engine_v3.rel32_table_schema_binding import (
    REL32_KPI_MAIN_EXPECTED_SCHEMA_AR,
    REL32_KPI_MAIN_EXPECTED_SCHEMA_EN,
    emit_rel32_kpi_main_schema_consistency_diag,
    emit_rel32_kpi_owner_consistency_diag,
    evaluate_kpi_main_schema_consistency,
    evaluate_kpi_owner_consistency,
    find_kpi_main_table,
    rebind_table_spec,
)


def _normalize_kpi_lang(lang: str) -> str:
    raw = str(lang or 'ar').strip().lower()
    if raw.startswith('en'):
        return 'en'
    return 'ar'


def _kpi_expected_schema(lang: str = 'ar') -> List[str]:
    if _normalize_kpi_lang(lang) == 'en':
        return list(REL32_KPI_MAIN_EXPECTED_SCHEMA_EN)
    return list(REL32_KPI_MAIN_EXPECTED_SCHEMA_AR)


def _lang_from_kpi_headers(headers: List[str], default: str = 'ar') -> str:
    blob = ' '.join(str(h) for h in (headers or []))
    if 'KPI Description' in blob or 'Source' in blob:
        return 'en'
    if 'وصف المؤشر' in blob or 'مصدر' in blob:
        return 'ar'
    return _normalize_kpi_lang(default)


def _cells_from_markdown_row(line: str) -> List[str]:
    return [c.strip() for c in line.strip('|').split('|')]


def _kpi_main_section_blob(blob: str) -> str:
    try:
        from release_engine.rel27_export_checks import _kpi_section_blob
        return _kpi_section_blob(blob or '')
    except Exception:  # noqa: BLE001
        return blob or ''


def _canonical_kpi_header_cells(cells: List[str]) -> bool:
    for expected in (
            list(REL32_KPI_MAIN_EXPECTED_SCHEMA_AR),
            list(REL32_KPI_MAIN_EXPECTED_SCHEMA_EN)):
        if len(cells) >= len(expected) and cells[:len(expected)] == expected:
            return True
        if cells == expected:
            return True
    blob = ' '.join(cells)
    return (
        len(cells) >= 8
        and (
            'وصف المؤشر' in blob
            or 'KPI Description' in blob)
        and cells[0] in ('#', 'رقم'))


def _locate_canonical_kpi_table_in_docx(doc: Any) -> tuple[List[str], List[List[str]]]:
    """Prefer the 8-column canonical KPI table over legacy KPI-like tables."""
    best: tuple[List[str], List[List[str]]] = ([], [])
    for table in doc.tables:
        for i, row in enumerate(table.rows):
            cells = [(c.text or '').strip() for c in row.cells]
            if not cells or not _canonical_kpi_header_cells(cells):
                continue
            expected = _kpi_expected_schema(_lang_from_kpi_headers(cells))
            headers = cells[:len(expected)]
            rows_out: List[List[str]] = []
            for j in range(i + 1, len(table.rows)):
                rcells = [(c.text or '').strip() for c in table.rows[j].cells]
                if not rcells or not rcells[0]:
                    continue
                if rcells[0] in ('#', 'رقم') or '---' in rcells[0]:
                    continue
                if rcells[0].replace('.', '').isdigit():
                    rows_out.append(
                        rcells[:len(expected)] if len(rcells) >= len(expected) else rcells)
            if rows_out:
                return headers, rows_out
            best = (headers, rows_out)
    return best


def extract_kpi_main_header_labels_from_docx(raw: bytes) -> List[str]:
    """Extract KPI main header from structured DOCX table cells."""
    try:
        from io import BytesIO
        from docx import Document
        doc = Document(BytesIO(raw))
        headers, _rows = _locate_canonical_kpi_table_in_docx(doc)
        if headers:
            return headers
        expected_ar = list(REL32_KPI_MAIN_EXPECTED_SCHEMA_AR)
        expected_en = list(REL32_KPI_MAIN_EXPECTED_SCHEMA_EN)
        for table in doc.tables:
            for row in table.rows:
                cells = [(c.text or '').strip() for c in row.cells]
                if not cells:
                    continue
                blob_ln = ' '.join(cells)
                blob_low = blob_ln.lower()
                if not any(k in blob_low for k in (
                        'مؤشر', 'kpi', 'indicator', 'وصف')):
                    continue
                if 'KPI Description' in blob_ln and len(cells) >= len(expected_en):
                    return cells[:len(expected_en)]
                if 'وصف المؤشر' in blob_ln and len(cells) >= len(expected_ar):
                    return cells[:len(expected_ar)]
                if cells[0] in ('#', 'رقم') and len(cells) >= len(expected_ar):
                    return cells[:len(expected_ar)]
        return []
    except Exception:  # noqa: BLE001
        return []


def extract_kpi_main_rows_from_docx(raw: bytes) -> List[List[str]]:
    """Extract KPI main data rows from structured DOCX tables."""
    try:
        from io import BytesIO
        from docx import Document
        doc = Document(BytesIO(raw))
        _headers, rows_out = _locate_canonical_kpi_table_in_docx(doc)
        if rows_out:
            return rows_out
    except Exception:  # noqa: BLE001
        pass
    rows_out = []
    try:
        from io import BytesIO
        from docx import Document
        doc = Document(BytesIO(raw))
        expected = list(REL32_KPI_MAIN_EXPECTED_SCHEMA_AR)
        for table in doc.tables:
            header_idx = -1
            for i, row in enumerate(table.rows):
                cells = [(c.text or '').strip() for c in row.cells]
                blob_ln = ' '.join(cells).lower()
                if header_idx < 0 and (
                        'وصف المؤشر' in blob_ln or 'KPI Description' in blob_ln):
                    header_idx = i
                    continue
                if header_idx >= 0 and i > header_idx:
                    if not cells or not cells[0]:
                        continue
                    if cells[0] in ('#', 'رقم') or '---' in cells[0]:
                        continue
                    if cells[0].replace('.', '').isdigit():
                        rows_out.append(cells)
            if rows_out:
                break
    except Exception:  # noqa: BLE001
        return []
    return rows_out


def evaluate_kpi_main_schema_from_docx_bytes(
        raw: bytes,
        *,
        route_name: str = 'docx',
        lang: str = 'ar',
) -> Dict[str, Any]:
    headers = extract_kpi_main_header_labels_from_docx(raw)
    rows = extract_kpi_main_rows_from_docx(raw)
    lang_n = _lang_from_kpi_headers(headers, lang)
    if headers:
        diag = evaluate_kpi_main_schema_consistency(
            route_name=route_name,
            header_labels=headers,
            rows=rows,
            lang=lang_n,
            repair_rows=False,
        )
        emit_rel32_kpi_main_schema_consistency_diag(diag)
        return diag
    text = ''
    try:
        from release_engine_v3.evidence.docx_text_extractor import (
            extract_docx_visible_text,
        )
        text = extract_docx_visible_text(raw)
    except Exception:  # noqa: BLE001
        pass
    return evaluate_kpi_main_schema_from_export_text(
        text, route_name=route_name, lang=lang_n)


def _emit_kpi_extractability(
        *,
        route_name: str,
        domain: str,
        document_type: str,
        table_render_mode: str,
        used_cards_fallback: bool,
        header_labels: List[str],
        row_count_rendered: int,
        row_count_extracted: int,
        kpi_pdf_extractable: bool,
        blocking_errors: List[str],
) -> Dict[str, Any]:
    """Emit the [REL33-PDF-KPI-MAIN-EXTRACTABILITY] diagnostic."""
    from release_engine_v3.rel33_pdf_evidence_norm import (
        emit_rel33_pdf_kpi_main_extractability,
    )
    diag = {
        'route_name': route_name,
        'domain': domain,
        'document_type': document_type,
        'table_render_mode': table_render_mode,
        'used_cards_fallback': used_cards_fallback,
        'header_labels': list(header_labels or []),
        'expected_header_labels': list(header_labels or REL32_KPI_MAIN_EXPECTED_SCHEMA_AR),
        'row_count_rendered': row_count_rendered,
        'row_count_extracted': row_count_extracted,
        'kpi_pdf_extractable': kpi_pdf_extractable,
        'blocking_errors': list(blocking_errors or []),
    }
    emit_rel33_pdf_kpi_main_extractability(diag)
    return diag


def _kpi_table_looks_like_main(rows: List[List[str]]) -> bool:
    if not rows:
        return False
    blob = ' '.join(' '.join(r) for r in rows[:4])
    ascii_tokens = (
        'KPI', 'KRI', 'SOC', 'SIEM', 'CISO', 'CDO', 'DPO', 'CSIRT',
    )
    if any(t.lower() in blob.lower() for t in ascii_tokens):
        return True
    try:
        from release_engine_v3.rel33_pdf_evidence_norm import arabic_token_present
    except Exception:  # noqa: BLE001
        return any(t in blob for t in ('مدير', 'مؤشر', 'مالك', 'مصدر', 'التكرار'))
    return any(
        arabic_token_present(blob, t)
        for t in ('مدير', 'مؤشر', 'مالك', 'مصدر', 'التكرار'))


_LAST_PDF_ROWS: Dict[str, List[List[str]]] = {}


def _kpi_rows_from_pdf_tables(raw: bytes) -> List[List[str]]:
    """The rows of ``_read_kpi_rows_from_pdf_tables``; the schema and the
    owner checks of one export read the same file, so it is parsed once."""
    global _LAST_PDF_ROWS
    key = hashlib.sha256(raw or b'').hexdigest()
    rows = _LAST_PDF_ROWS.get(key)
    if rows is None:
        rows = _read_kpi_rows_from_pdf_tables(raw)
        if rows:      # a file that gave nothing is read again
            _LAST_PDF_ROWS = {key: rows}
    return [list(r) for r in rows]


def _read_kpi_rows_from_pdf_tables(raw: bytes) -> List[List[str]]:
    """Aggregate canonical 8-column KPI data rows across all PDF pages.

    Aggregating across pages fixes the case where a dense KPI table spans a
    page break (header + first rows on page 1, remaining rows on page 2) and
    per-page structured detection would otherwise see too few rows.
    """
    from release_engine_v3.rel33_pdf_evidence_norm import (
        arabic_token_present,
        normalize_arabic_loose,
    )
    from release_engine_v3.pdf_tables import find_page_tables
    expected_ar = list(REL32_KPI_MAIN_EXPECTED_SCHEMA_AR)
    expected_en = list(REL32_KPI_MAIN_EXPECTED_SCHEMA_EN)
    expected = expected_ar
    expected_norm = [normalize_arabic_loose(h) for h in expected]
    expected_en_norm = [h.lower() for h in expected_en]
    rows: List[List[str]] = []
    try:
        import fitz
    except Exception:  # noqa: BLE001
        return rows
    try:
        doc = fitz.open(stream=raw, filetype='pdf')
    except Exception:  # noqa: BLE001
        return rows
    for page in doc:
        try:
            found = find_page_tables(page)
            tables = found.tables if hasattr(found, 'tables') else list(found)
        except Exception:  # noqa: BLE001
            continue
        for table in tables:
            extracted: List[List[str]] = []
            try:
                extracted = [
                    [str(c or '').strip().replace('\n', ' ') for c in row]
                    for row in (table.extract() or [])
                ]
            except Exception:  # noqa: BLE001
                try:
                    df = table.to_pandas()
                    extracted = [
                        [str(v).strip().replace('\n', ' ') for v in series.tolist()]
                        for _, series in df.iterrows()
                    ]
                except Exception:  # noqa: BLE001
                    continue
            if not extracted:
                continue
            # An Arabic PDF lays the table out right to left, so geometric
            # extraction returns each row with the "#" cell last. Read such
            # a table in its logical order.
            def _is_row_number(_c: str) -> bool:
                _c = str(_c or '').replace('.', '').strip()
                return bool(_c) and _c.isdigit()
            _num_first = sum(
                1 for r in extracted if r and _is_row_number(r[0]))
            _num_last = sum(
                1 for r in extracted if r and _is_row_number(r[-1]))
            if _num_last > _num_first:
                extracted = [list(reversed(r)) for r in extracted]
            ncol = max((len(r) for r in extracted), default=0)
            if ncol < len(expected_en):
                continue
            raw_rows: List[List[str]] = []
            for row in extracted:
                cells = [
                    str(c or '').strip().replace('\n', ' ')
                    for c in row[:len(expected)]
                ]
                if len(cells) < len(expected):
                    cells = cells + [''] * (len(expected) - len(cells))
                raw_rows.append(cells)
            if not raw_rows:
                continue
            header_idx = -1
            for i, cells in enumerate(raw_rows):
                hdr_norm = [normalize_arabic_loose(c) for c in cells]
                if hdr_norm[:len(expected)] == expected_norm:
                    header_idx = i
                    expected = expected_ar
                    break
                if [c.lower() for c in cells[:len(expected_en)]] == expected_en_norm:
                    header_idx = i
                    expected = expected_en
                    break
                first = (cells[0] or '').replace('\x00', '').strip()
                joined = ' '.join(cells)
                if (
                        arabic_token_present(joined, 'وصف المؤشر')
                        or 'KPI Description' in joined) and (
                            '#' in first or first in ('', '#')
                            or (cells[0] or '').startswith('#')):
                    header_idx = i
                    if 'KPI Description' in joined:
                        expected = expected_en
                    break
            data_rows: List[List[str]] = []
            start = header_idx + 1 if header_idx >= 0 else 0
            for cells in raw_rows[start:]:
                if not cells or not cells[0]:
                    continue
                if cells[0].replace('.', '').isdigit():
                    data_rows.append(cells[:len(expected)])
            if not data_rows and header_idx < 0 and ncol == len(expected):
                data_rows = [
                    r for r in raw_rows
                    if r and r[0].replace('.', '').isdigit()]
            if not data_rows or not _kpi_table_looks_like_main(data_rows):
                continue
            rows.extend(data_rows)
    return rows


def evaluate_kpi_main_schema_from_pdf_bytes(
        raw: bytes,
        *,
        route_name: str = 'pdf',
        lang: str = 'ar',
        domain: str = '',
        document_type: str = 'strategy',
) -> Dict[str, Any]:
    """Evaluate KPI main schema from PDF bytes via structured table extraction.

    Uses PyMuPDF structured table detection (aggregated across pages) as the
    primary returned-file evidence — this is the canonical 8-column KPI table
    the renderer emitted. Falls back to normalized visible-text extraction so a
    KPI table that IS present in the returned PDF is not falsely reported as
    header-not-found because Arabic glyphs did not survive naive extraction.
    """
    expected = _kpi_expected_schema(lang)
    rows = _kpi_rows_from_pdf_tables(raw)
    if rows:
        diag = evaluate_kpi_main_schema_consistency(
            route_name=route_name,
            header_labels=list(expected),
            rows=rows,
            lang=_normalize_kpi_lang(lang),
            repair_rows=False,
        )
        if diag.get('kpi_main_schema_passed'):
            emit_rel32_kpi_main_schema_consistency_diag(diag)
            _emit_kpi_extractability(
                route_name=route_name, domain=domain,
                document_type=document_type,
                table_render_mode='structured_table',
                used_cards_fallback=False,
                header_labels=diag.get('header_labels') or expected,
                row_count_rendered=len(rows),
                row_count_extracted=diag.get('row_count') or len(rows),
                kpi_pdf_extractable=True,
                blocking_errors=[],
            )
            return diag
    from release_engine_v3.evidence.pdf_text_extractor import extract_pdf_visible_text
    text = extract_pdf_visible_text(raw)
    norm = (text or '').replace('#وصف المؤشر', '# وصف المؤشر')
    text_diag = evaluate_kpi_main_schema_from_export_text(
        norm, route_name=route_name, lang=lang)
    _emit_kpi_extractability(
        route_name=route_name, domain=domain,
        document_type=document_type,
        table_render_mode=(
            'structured_table' if rows else 'text_fallback'),
        used_cards_fallback=False,
        header_labels=text_diag.get('header_labels') or [],
        row_count_rendered=len(rows),
        row_count_extracted=text_diag.get('row_count') or 0,
        kpi_pdf_extractable=bool(text_diag.get('kpi_main_schema_passed')),
        blocking_errors=text_diag.get('blocking_errors') or [],
    )
    return text_diag


def extract_kpi_main_header_labels_from_text(blob: str) -> List[str]:
    """Extract KPI main header labels from returned DOCX/PDF/preview text."""
    section = _kpi_main_section_blob(blob)
    expected_ar = list(REL32_KPI_MAIN_EXPECTED_SCHEMA_AR)
    expected_en = list(REL32_KPI_MAIN_EXPECTED_SCHEMA_EN)
    for ln in section.splitlines():
        if not ln.strip().startswith('|') or '---' in ln:
            continue
        cells = _cells_from_markdown_row(ln)
        if not cells:
            continue
        blob_ln = ' '.join(cells)
        blob_low = blob_ln.lower()
        if not any(k in blob_low for k in ('مؤشر', 'kpi', 'indicator', 'وصف')):
            continue
        if (
                cells[0] in ('#', 'رقم')
                or 'وصف المؤشر' in ln
                or 'KPI Description' in ln
                or 'المؤشر' in ln):
            return cells
    search = section if (
        section and any(
            h in section for h in (
                'وصف المؤشر', 'KPI Description', 'Calculation Formula',
                'صيغة الاحتساب'))
    ) else (blob or '')
    raw_lines = [ln.strip() for ln in search.splitlines() if ln.strip()]
    lines: List[str] = []
    i = 0
    while i < len(raw_lines):
        # Rejoin wrapped single-word headers (Frequency → Frequenc / y).
        if i + 1 < len(raw_lines) and len(raw_lines[i + 1]) <= 3:
            cand = raw_lines[i] + raw_lines[i + 1]
            if cand in expected_ar or cand in expected_en:
                lines.append(cand)
                i += 2
                continue
        lines.append(raw_lines[i])
        i += 1
    for expected in (expected_ar, expected_en):
        for i, ln in enumerate(lines):
            if ln != expected[0]:
                continue
            window = lines[i:i + len(expected)]
            if window == expected:
                return list(expected)
        # Card / one-label-per-line PDF extract: all visible labels present.
        text_labels = [h for h in expected if h != '#']
        if text_labels and all(
                any(h == ln or ln.startswith(h + ':') or h in ln for ln in lines)
                for h in text_labels):
            return list(expected)
        joined = ' '.join(lines)
        if text_labels and all(h in joined for h in text_labels):
            return list(expected)
    if search != (blob or '') and (blob or ''):
        blob_lines = [ln.strip() for ln in (blob or '').splitlines() if ln.strip()]
        blob_joined = ' '.join(blob_lines)
        for expected in (expected_ar, expected_en):
            text_labels = [h for h in expected if h != '#']
            if text_labels and all(h in blob_joined for h in text_labels):
                return list(expected)
    return []


def _extract_main_kpi_rows(blob: str) -> List[List[str]]:
    try:
        from release_engine.rel27_export_checks import _extract_kpi_main_rows
        return _extract_kpi_main_rows(blob or '')
    except Exception:  # noqa: BLE001
        return []


def evaluate_kpi_main_schema_from_model(
        model: Optional[Dict[str, Any]],
        *,
        route_name: str,
        lang: str = 'ar',
) -> Dict[str, Any]:
    tbl = find_kpi_main_table((model or {}).get('blocks') or {})
    if not tbl:
        diag = evaluate_kpi_main_schema_consistency(
            route_name=route_name,
            header_labels=[],
            rows=[],
            lang=lang,
        )
        diag['blocking_errors'] = ['rel32_kpi_main_table_missing']
        diag['kpi_main_schema_passed'] = False
        emit_rel32_kpi_main_schema_consistency_diag(diag)
        return diag
    rebound = rebind_table_spec(dict(tbl), lang=lang) or tbl
    diag = evaluate_kpi_main_schema_consistency(
        route_name=route_name,
        header_labels=rebound.get('header') or [],
        rows=rebound.get('rows') or [],
        bound_rows=rebound.get('bound_rows') or [],
        lang=lang,
    )
    emit_rel32_kpi_main_schema_consistency_diag(diag)
    return diag


def evaluate_kpi_main_schema_from_preview_html(
        html_text: str,
        *,
        route_name: str = 'preview',
) -> Dict[str, Any]:
    from release_engine_v3.rel32_kpi_owner_consistency_evidence import (
        _KpiTableRowsParser,
        _bound_rows_from_cells,
        evaluate_kpi_owner_consistency_from_preview_html,
    )
    dom_check = evaluate_preview_dom_binding_check(html_text or '', 'kpi_main')
    owner_diag = evaluate_kpi_owner_consistency_from_preview_html(
        html_text, route_name=route_name)
    parser = _KpiTableRowsParser()
    parser.feed(html_text or '')
    headers = parser.headers or list(_kpi_expected_schema('ar'))
    all_br = _bound_rows_from_cells(headers, parser.rows, repair=False)
    diag = evaluate_kpi_main_schema_consistency(
        route_name=route_name,
        header_labels=headers,
        bound_rows=all_br,
        lang='ar',
    )
    if dom_check.get('blocking_errors'):
        diag['blocking_errors'] = list(dict.fromkeys(
            (diag.get('blocking_errors') or [])
            + (dom_check.get('blocking_errors') or [])))
        diag['kpi_main_schema_passed'] = not diag['blocking_errors']
    if not owner_diag.get('kpi_owner_consistency_passed'):
        diag['blocking_errors'] = list(dict.fromkeys(
            (diag.get('blocking_errors') or [])
            + (owner_diag.get('blocking_errors') or [])))
        diag['kpi_main_schema_passed'] = not diag['blocking_errors']
    diag['kpi_owner_consistency'] = owner_diag
    emit_rel32_kpi_main_schema_consistency_diag(diag)
    return diag


def evaluate_kpi_main_schema_from_export_text(
        blob: str,
        *,
        route_name: str,
        lang: str = 'ar',
) -> Dict[str, Any]:
    headers = extract_kpi_main_header_labels_from_text(blob)
    rows = _extract_main_kpi_rows(blob)
    lang_n = _lang_from_kpi_headers(headers, lang)
    diag = evaluate_kpi_main_schema_consistency(
        route_name=route_name,
        header_labels=headers,
        rows=rows,
        lang=lang_n,
        repair_rows=False,
    )
    if not headers:
        diag['blocking_errors'] = list(dict.fromkeys(
            (diag.get('blocking_errors') or [])
            + ['rel32_kpi_main_header_not_found_in_export_text']))
        diag['kpi_main_schema_passed'] = False
    emit_rel32_kpi_main_schema_consistency_diag(diag)
    return diag


def merge_kpi_main_schema_blockers(
        gate: Dict[str, Any],
        diag: Dict[str, Any],
) -> Dict[str, Any]:
    if diag.get('kpi_main_schema_passed'):
        gate['rel32_kpi_main_schema_consistency'] = diag
        return gate
    gate['blocking_errors'] = list(dict.fromkeys(
        (gate.get('blocking_errors') or [])
        + (diag.get('blocking_errors') or [])))
    gate['rel32_kpi_main_schema_consistency'] = diag
    return gate
