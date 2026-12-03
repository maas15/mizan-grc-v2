"""Read returned trace rows from native table cells, without source authority.

Only tables inside the rendered traceability section are eligible. PDF cells
are located by their vector grid, so wrapping and RTL extraction cannot move
a gap into a different capability row. No reference or expected names enter
this module; callers compare the extracted cells with their retained source.
"""

from __future__ import annotations

from io import BytesIO
import inspect
import re
import unicodedata


_PREFIX = 'provider_source_traceability:'
_ARABIC = re.compile(r'[\u0600-\u06ff\ufb50-\ufdff\ufe70-\ufeff]')
_COMPARATOR = re.compile(r'(?:<=|>=|[<>≤≥])\s*[+\-]?\d+(?:[.,]\d+)*(?:\s*%)?')
_HEADER_ALIASES = {
    'framework': ('الإطار المرجعي', 'الإطار', 'الإطار المرتبط', 'Framework', 'Linked Framework'),
    'capability': ('مجال القدرة', 'القدرة', 'الضابط', 'مجال القدرة / الضابط', 'Capability', 'Control'),
    'gap': ('الفجوة', 'الفجوة المرتبطة', 'Gap', 'Linked Gap'),
    'initiative': ('المبادرة', 'Initiative'),
    'metric': ('المؤشر', 'Metric', 'KPI'),
    'risk': ('المخاطر', 'Risk', 'Risks'),
}


def _key(value):
    return ''.join(character.lower() for character in unicodedata.normalize('NFKC', str(value or ''))
                   if not character.isspace() and unicodedata.category(character) not in ('Mn', 'Cf'))


def _logical_cell(value):
    return ' '.join(unicodedata.normalize('NFKC', str(value or '')).split())


def _pdf_cell(value, *, visual):
    # Reorder each physical line before NFKC expands Arabic ligatures.
    # The header determines orientation; source names never do.
    from bidi.algorithm import get_display
    lines = []
    for line in str(value or '').splitlines():
        if visual and _ARABIC.search(line):
            line = _COMPARATOR.sub(lambda match: '\u202a' + match[0] + '\u202c', line)
            line = get_display(line, base_dir='R')
        lines.append(line)
    return _logical_cell(' '.join(lines))


def _header(cells):
    aliases = {_key(label): name for name, labels in _HEADER_ALIASES.items() for label in labels}
    names = [aliases.get(_key(cell)) for cell in cells]
    if None in names or len(set(names)) != len(names):
        return None, {}
    required = {'framework', 'capability', 'gap'}
    if set(names) in (required, set(_HEADER_ALIASES)):
        return 'gap', {name: names.index(name) for name in required}
    if set(names) == {'framework', 'initiative', 'metric', 'risk'}:
        return 'initiative', {}
    return None, {}


def _section_titles():
    from release_engine_v3.rel32_registries import REL32_CANONICAL_HEADINGS
    titles = {_key(title): key for key, title in REL32_CANONICAL_HEADINGS.items()}
    titles.update({_key(title): 'appendices' for title in ('الملاحق', 'ملاحق', 'المراجع', 'Appendices', 'References')})
    return titles


def _data_rows(rows, indices, width):
    extracted, errors = [], []
    for row in rows:
        if len(row) != width or any(not str(cell or '').strip() for cell in row):
            errors.append(_PREFIX + 'returned_trace_row_partial')
            continue
        extracted.append({key: row[index] for key, index in indices.items()})
    if not extracted:
        errors.append(_PREFIX + 'returned_trace_rows_missing')
    return extracted, errors


def _docx_rows(raw):
    from docx import Document
    from docx.oxml.ns import qn
    from docx.table import Table
    from docx.text.paragraph import Paragraph
    document = Document(BytesIO(raw))
    titles, active, seen, table_count = _section_titles(), False, False, 0
    extracted, errors = [], []
    for element in document.element.body.iterchildren():
        if element.tag == qn('w:p'):
            paragraph = Paragraph(element, document)
            section = titles.get(_key(paragraph.text))
            # The native renderer uses a bold 14pt Normal paragraph for its
            # section titles. Exact title matching excludes numbered TOC rows.
            if section is not None:
                active = section == 'traceability'
                seen = seen or active
            elif active and paragraph.text.strip():
                style = str(paragraph.style.style_id or '').lower()
                heading = re.fullmatch(r'heading([12])', style)
                large_bold = all(run.bold and run.font.size and run.font.size.pt >= 14
                                 for run in paragraph.runs if run.text.strip())
                if heading or (paragraph.runs and large_bold):
                    active = False
            continue
        if element.tag != qn('w:tbl') or not active:
            continue
        table = Table(element, document)
        if not table.rows:
            errors.append(_PREFIX + 'returned_trace_table_empty')
            continue
        header = list(table.rows[0].cells)
        kind, indices = _header([cell.text for cell in header])
        if kind == 'initiative':
            continue
        if kind is None or len({cell._tc for cell in header}) != len(header):
            errors.append(_PREFIX + 'returned_trace_table_schema_invalid')
            continue
        table_count += 1
        if table_count > 1:
            errors.append(_PREFIX + 'returned_trace_table_ambiguous')
        rows = []
        for row in table.rows[1:]:
            cells = list(row.cells)
            if len({cell._tc for cell in cells}) != len(cells):
                errors.append(_PREFIX + 'returned_trace_row_partial')
                continue
            rows.append([_logical_cell(cell.text) for cell in cells])
        values, issues = _data_rows(rows, indices, len(header))
        extracted.extend(values)
        errors.extend(issues)
    if not seen:
        errors.append(_PREFIX + 'returned_trace_section_missing')
    if not extracted:
        errors.append(_PREFIX + 'returned_trace_rows_missing')
    return extracted, errors


def _pdf_rows(raw):
    import fitz
    titles, active, seen = _section_titles(), False, False
    extracted, errors = [], []
    heading_size = 0.0
    options = {'strategy': 'lines'}
    # PyMuPDF 2.x wraps Page.find_tables; inspect the implementation to remain
    # compatible with the required 1.24+ releases that lack use_layout.
    if 'use_layout' in inspect.signature(fitz.table.find_tables).parameters:
        options['use_layout'] = False
    with fitz.open(stream=raw, filetype='pdf') as document:
        for page in document:
            tables = list(page.find_tables(**options).tables)
            events = [(float(table.bbox[1]), 1, table) for table in tables]
            for block in page.get_text('dict').get('blocks', []):
                for line in block.get('lines', []):
                    spans = line.get('spans', [])
                    text = ''.join(span.get('text', '') for span in spans)
                    bbox = line.get('bbox')
                    if not bbox or any(fitz.Rect(table.bbox).contains(fitz.Rect(bbox)) for table in tables):
                        continue
                    section = next((titles[key] for key in (
                        _key(_pdf_cell(text, visual=False)), _key(_pdf_cell(text, visual=True)))
                        if key in titles), None)
                    size = max((float(span.get('size', 0)) for span in spans), default=0)
                    events.append((float(bbox[1]), 0, (section, size, text)))
            page_gap_tables = 0
            for _, kind, value in sorted(events, key=lambda event: (event[0], event[1])):
                if kind == 0:
                    section, size, text = value
                    if section is not None:
                        active = section == 'traceability'
                        seen = seen or active
                        if active:
                            heading_size = size
                    elif active and text.strip() and size >= max(12.0, heading_size - .1):
                        active = False
                    continue
                if not active:
                    continue
                table = value
                physical = table.extract()
                if not physical:
                    errors.append(_PREFIX + 'returned_trace_table_empty')
                    continue
                choices = []
                for visual in (False, True):
                    header = [_pdf_cell(cell, visual=visual) for cell in physical[0]]
                    table_kind, indices = _header(header)
                    if table_kind:
                        choices.append((visual, header, table_kind, indices))
                if not choices:
                    errors.append(_PREFIX + 'returned_trace_table_schema_invalid')
                    continue
                if len(choices) > 1 and choices[0][1:] != choices[1][1:]:
                    errors.append(_PREFIX + 'returned_trace_table_ambiguous')
                    continue
                visual, header, table_kind, indices = choices[0]
                if table_kind == 'initiative':
                    continue
                page_gap_tables += 1
                if page_gap_tables > 1:
                    errors.append(_PREFIX + 'returned_trace_table_ambiguous')
                rows = [[_pdf_cell(cell, visual=visual) for cell in row] for row in physical[1:]]
                values, issues = _data_rows(rows, indices, len(header))
                extracted.extend(values)
                errors.extend(issues)
    if not seen:
        errors.append(_PREFIX + 'returned_trace_section_missing')
    if not extracted:
        errors.append(_PREFIX + 'returned_trace_rows_missing')
    return extracted, errors


def extract_returned_trace_rows(*, docx_bytes=b'', pdf_bytes=b''):
    """Return exact native cell associations from one DOCX or PDF document."""
    if bool(docx_bytes) == bool(pdf_bytes):
        return [], [_PREFIX + 'returned_trace_route_ambiguous']
    raw, route = (docx_bytes, 'docx') if docx_bytes else (pdf_bytes, 'pdf')
    if not isinstance(raw, (bytes, bytearray)) or not raw.startswith(b'PK' if route == 'docx' else b'%PDF-'):
        return [], [_PREFIX + 'returned_trace_' + route + '_unreadable']
    try:
        rows, errors = _docx_rows(raw) if route == 'docx' else _pdf_rows(raw)
    except Exception:
        return [], [_PREFIX + 'returned_trace_' + route + '_unreadable']
    return rows, list(dict.fromkeys(errors))
