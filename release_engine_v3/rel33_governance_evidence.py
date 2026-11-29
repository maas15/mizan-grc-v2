"""Compare governance source fields with the actual native export surfaces."""

from __future__ import annotations

from html.parser import HTMLParser
from io import BytesIO
import re
import unicodedata
from xml.etree import ElementTree
from zipfile import ZipFile

from release_engine_v3.rel33_governance_artifact import (
    governance_model_blockers,
    governance_model_markdown,
    governance_model_section_order,
)


def _normal(value):
    # Expand only Arabic presentation forms produced by shaping. Preserve
    # letters, marks, digits, punctuation, cell identity and assignment codes.
    text = ''.join(
        unicodedata.normalize('NFKC', char)
        if 0xfb50 <= ord(char) <= 0xfeff else char
        for char in str(value or ''))
    text = re.sub('[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]', '', text)
    return ' '.join(text.split())


class _Preview(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks = []
        self.table = self.row = self.cell = None
        self.text = None

    def handle_starttag(self, tag, attrs):
        if tag == 'table':
            self.table = []
        elif tag == 'tr' and self.table is not None:
            self.row = []
        elif tag in ('td', 'th') and self.row is not None:
            self.cell = []
        elif tag == 'br':
            active = self.cell if self.cell is not None else self.text
            if active is not None:
                active.append(' ')
        elif self.table is None and (tag == 'p' or re.fullmatch('h[1-6]', tag)):
            self.text = []

    def handle_data(self, value):
        active = self.cell if self.cell is not None else self.text
        if active is not None:
            active.append(value)

    def handle_endtag(self, tag):
        if tag in ('td', 'th') and self.cell is not None:
            self.row.append(''.join(self.cell))
            self.cell = None
        elif tag == 'tr' and self.row is not None:
            self.table.append(self.row)
            self.row = None
        elif tag == 'table' and self.table is not None:
            self.blocks.append(('table', self.table))
            self.table = None
        elif self.text is not None and (tag == 'p' or re.fullmatch('h[1-6]', tag)):
            self.blocks.append(('prose' if tag == 'p' else 'heading', ''.join(self.text)))
            self.text = None


def _source(sections):
    from release_engine_v3.canonical_document import parse_saved_markdown_structure
    expected = []
    for section in governance_model_section_order():
        blocks, error = parse_saved_markdown_structure(sections[section])
        if error or not blocks or blocks[0]['kind'] != 'heading':
            raise ValueError(f'{section}:section_heading_missing_or_invalid')
        for block in blocks:
            value = ([block['header'], *block['rows']] if block['kind'] == 'table'
                     else block['text'])
            expected.append((section, block['kind'], value))
    return expected


def _docx_surface(data):
    ns = {'w': 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'}
    with ZipFile(BytesIO(data)) as archive:
        body = ElementTree.fromstring(archive.read('word/document.xml')).find('w:body', ns)

    def paragraph_text(paragraph):
        parts = []
        for node in paragraph.iter():
            tag = node.tag.rsplit('}', 1)[-1]
            if tag == 't':
                parts.append(node.text or '')
            elif tag in ('br', 'tab'):
                parts.append(' ')
        return ''.join(parts)

    blocks = []
    for item in body:
        if item.tag.endswith('}tbl'):
            table = [
                ['\n'.join(paragraph_text(p) for p in cell.findall('w:p', ns))
                 for cell in row.findall('w:tc', ns)]
                for row in item.findall('w:tr', ns)
            ]
            blocks.append(('table', table))
        elif item.tag.endswith('}p'):
            text = paragraph_text(item).strip()
            if text:
                style = item.find('w:pPr/w:pStyle', ns)
                heading = style is not None and style.get('{%s}val' % ns['w'], '').startswith('Heading')
                blocks.append(('heading' if heading else 'prose', text))
    return blocks


def _check_surface(expected, actual, route):
    if route == 'docx':
        # Word adds a cover and static contents before the native body.
        headings = {_normal(value) for _, kind, value in expected if kind == 'heading'}
        start = next((i for i, (kind, value) in enumerate(actual)
                      if kind == 'heading' and _normal(value) in headings), len(actual))
        actual = actual[start:]
    cells = 0
    for index, (section, kind, value) in enumerate(expected):
        if index >= len(actual) or actual[index][0] != kind:
            raise ValueError(f'{section}:section_table_association:{kind}')
        observed = actual[index][1]
        if kind != 'table':
            if _normal(value) != _normal(observed):
                raise ValueError(f'{section}:section_table_association:{kind}')
        else:
            if len(observed) != len(value):
                raise ValueError(f'{section}:table_row_count')
            for number, (wanted, row) in enumerate(zip(value, observed)):
                if list(map(_normal, wanted)) != list(map(_normal, row)):
                    raise ValueError(f'{section}:table_cells:{number}')
                cells += len(row)
    if len(actual) != len(expected):
        raise ValueError('unexpected_native_content')
    return cells


def evaluate_governance_export_evidence(
        *, route, sections, preview_html='', docx_bytes=b'', pdf_bytes=b''):
    """Fail closed unless every native source table cell is actually present.

    DOCX cells are read from the delivered OOXML. PDF fields are checked by
    painted physical cell bounds, including continuation headers and rows.
    No other export's text or marker counter can stand in for actual PDF cells.
    """
    prefix = f'rel33_governance_export_mismatch:{route}:'
    blockers = governance_model_blockers(sections)
    result = {'passed': False, 'blocking_errors': list(blockers), 'checked_cells': 0}
    if blockers:
        return result
    try:
        if route == 'preview':
            if not preview_html:
                raise ValueError('actual_html_missing')
            surface = _Preview()
            surface.feed(preview_html)
            surface.close()
            cells = _check_surface(_source(sections), surface.blocks, route)
        elif route == 'docx':
            if not docx_bytes:
                raise ValueError('actual_bytes_missing')
            cells = _check_surface(_source(sections), _docx_surface(docx_bytes), route)
        elif route == 'pdf':
            if not pdf_bytes:
                raise ValueError('actual_bytes_missing')
            from release_engine_v3.exporters.saved_pdf_verification import verify_saved_pdf
            verification = verify_saved_pdf(
                pdf_bytes, governance_model_markdown(sections))
            cells = sum(
                item['cells'] for item in verification['checked']
                if item['role'] in ('header', 'row') and not item['repeat'])
            result['pdf_native_verification'] = verification
        else:
            raise ValueError('unsupported_route')
        result.update(passed=True, checked_cells=cells, checked_sections=list(governance_model_section_order()))
    except Exception as error:
        result['blocking_errors'] = [prefix + str(error)]
    return result
