"""Resolve a frozen environment-table size estimate against the actual PDF grid."""

import inspect
import re
import unicodedata

from release_engine_v3.pr146_source_traceability_rendered import _pdf_cell, _section_titles


def _visible_text(value):
    text = unicodedata.normalize('NFKC', str(value or ''))
    text = ''.join(char for char in text if unicodedata.category(char) not in ('Mn', 'Cf'))
    return ' '.join(text.split())


def _section_heading(line, titles):
    spans = line['spans']
    if not spans or max(span['size'] for span in spans) < 12:
        return None
    raw = ''.join(span['text'] for span in spans)
    for visual in (False, True):
        text = _visible_text(_pdf_cell(raw, visual=visual))
        # The visible RTL section number can precede or follow the title.
        key = re.sub(r'^[\d.\s]+|[\d.\s]+$', '', text).replace(' ', '').lower()
        if key in titles:
            return titles[key]
    return None


def _cell_lines_fit(rect, lines, max_lines):
    """Check painted type, actual line separation, padding and usable line width."""
    import fitz

    occupied = []
    for line in lines:
        spans = [span for span in line['spans'] if span['text'].strip()
                 and rect.intersects(fitz.Rect(span['bbox']))]
        if not spans:
            continue
        box = fitz.Rect()
        for span in spans:
            bounds = fitz.Rect(span['bbox'])
            if span['size'] < 8 or span.get('alpha', 255) == 0 or not rect.contains(bounds):
                return False
            box.include_rect(bounds)
        if min(box.x0 - rect.x0, rect.x1 - box.x1,
               box.y0 - rect.y0, rect.y1 - box.y1) < 1:
            return False
        painted_letters = sum(char.isalnum() for span in spans for char in span['text'])
        occupied.append((box, painted_letters))
    occupied.sort(key=lambda item: item[0].y0)
    if not 1 <= len(occupied) <= max_lines:
        return False
    # A narrow stack of letters can stay within the grid yet be unreadable.
    # Exclude the final line, which may naturally contain one short word.
    return all(count >= 4 and box.width >= 0.45 * rect.width and box.y1 <= following.y0 + 0.5
               for (box, count), (following, _) in zip(occupied, occupied[1:]))


def verified_environment_cells(pdf_bytes, table, requested, max_lines):
    """Return only warned cells backed by their native section, header and complete rows."""
    import fitz

    expected_header = [_visible_text(value) for value in table['header']]
    expected_rows = [[_visible_text(value) for value in row] for row in table['rows']]
    if len(expected_header) != 5 or not requested:
        return set()
    finder = {'strategy': 'lines'}
    if 'use_layout' in inspect.signature(fitz.table.find_tables).parameters:
        finder['use_layout'] = False
    titles = _section_titles()
    seen_rows = 0
    verified = set()
    active = False
    with fitz.open(stream=pdf_bytes, filetype='pdf') as document:
        for page in document:
            lines = [line for block in page.get_text('dict')['blocks'] for line in block.get('lines', ())]
            headings = [(line['bbox'][1], section) for line in lines
                        if (section := _section_heading(line, titles))]
            if not active and not any(section == 'environment' for _, section in headings):
                continue
            events = [(y, 0, section) for y, section in headings]
            events.extend((grid.bbox[1], 1, grid) for grid in page.find_tables(**finder).tables)
            for _, kind, entry in sorted(events, key=lambda event: event[:2]):
                if kind == 0:
                    active = entry == 'environment'
                    continue
                if not active:
                    continue
                rows = entry.extract()
                if not rows:
                    continue
                direction = next((visual for visual in (False, True)
                                  if [_visible_text(_pdf_cell(cell, visual=visual))
                                      for cell in rows[0]] == expected_header), None)
                if direction is None:
                    continue
                for index, row in enumerate(rows[1:], 1):
                    visible = [_visible_text(_pdf_cell(cell, visual=direction)) for cell in row]
                    if seen_rows >= len(expected_rows) or visible != expected_rows[seen_rows]:
                        return set()
                    native_row = entry.rows[index]
                    if not page.rect.contains(fitz.Rect(native_row.bbox)):
                        return set()
                    for col, bounds in enumerate(native_row.cells):
                        if ((seen_rows, col) in requested and bounds
                                and _cell_lines_fit(fitz.Rect(bounds), lines, max_lines)):
                            verified.add((seen_rows, col))
                    seen_rows += 1
    return verified if seen_rows == len(expected_rows) else set()
