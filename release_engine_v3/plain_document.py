"""Markdown clean-up for documents that are not strategies.

Policies, procedures, audits, risk analyses and the documents derived from
them come back from the model as ordinary Markdown whose tables may have any
shape. The strategy clean-up expects a small set of known tables and "repairs"
the others: it drops header rows (a RACI matrix), shifts cells (a risk score
row, a step whose table is not a five-column guide), glues neighbouring tables
together and turns a line of prose that contains "|" into a table.

This module holds the rules for all other documents: a table whose rows match
its header is data and is left exactly as written; only a row that really does
not fit its header is adjusted.
"""

from __future__ import annotations

import re

_SEP_CELL = re.compile(r'^:?-{1,}:?$')
_COMMENT = re.compile(r'<!--.*?-->', re.DOTALL)
_PLACEHOLDER = re.compile(
    r'^\[(?:insert|placeholder|tbd|todo|add here)[^\]]*\]$', re.IGNORECASE)
_NUMBER_HEADERS = {'#', 'م', 'no', 'no.', 'رقم', 'الرقم'}
_ESCAPED_PIPE = '\ue000'


def split_row(line):
    """Cells of one pipe row, without the outer borders."""
    s = str(line or '').strip().replace('\\|', _ESCAPED_PIPE)
    if s.startswith('|'):
        s = s[1:]
    if s.endswith('|'):
        s = s[:-1]
    return [c.strip().replace(_ESCAPED_PIPE, '/') for c in s.split('|')]


def is_separator(line):
    s = str(line or '').strip()
    if '-' not in s or '|' not in s:
        return False
    cells = [c for c in split_row(s) if c]
    return bool(cells) and all(_SEP_CELL.match(c) for c in cells)


def _is_row(line):
    s = str(line or '').strip()
    return s.startswith('|') and s.count('|') >= 2


def _fit(cells, header):
    """Return ``cells`` with exactly as many entries as ``header``."""
    n = len(header)
    cells = list(cells)
    while len(cells) > n and not cells[-1]:
        cells.pop()
    if len(cells) > n:
        # A stray "|" inside the last column's text.
        cells = cells[:n - 1] + [' / '.join(c for c in cells[n - 1:] if c)]
    return cells


def _table(rows):
    """Clean one table given as raw lines; returns markdown lines."""
    parsed = [split_row(r) for r in rows if not is_separator(r)]
    parsed = [r for r in parsed if any(r)]
    if not parsed:
        return []
    header = parsed[0]
    while len(header) > 1 and not header[-1] and all(
            len(r) < len(header) or not r[-1] for r in parsed[1:]):
        width = len(header) - 1
        parsed = [r[:width] for r in parsed]
        header = parsed[0]
    n = len(header)
    numbered = (re.sub(r'[*\s]', '', header[0]).lower() in _NUMBER_HEADERS)
    out = []
    pending = None
    for row in parsed[1:]:
        if len(row) == 1 and re.fullmatch(r'\d+(\.\d+)*', row[0] or ''):
            pending = row[0]
            continue
        if pending is not None:
            if len(row) < n:
                row = [pending] + row
            pending = None
        row = _fit(row, header)
        if len(row) == n - 1 and numbered and not re.fullmatch(
                r'\d+(\.\d+)*', re.sub(r'\*', '', row[0])):
            row = [str(len(out) + 1)] + row
        row += [''] * (n - len(row))
        row = ['—' if _PLACEHOLDER.match(c) else c for c in row]
        content = row[1:] if numbered else row
        if not any(c and not re.fullmatch(r'-{2,}', c) for c in content):
            continue
        out.append(row)
    if not out:
        return []
    fmt = lambda cells: '| ' + ' | '.join(cells) + ' |'
    return [fmt(header), '|' + '---|' * n] + [fmt(r) for r in out]


def tidy(markdown):
    """Clean a non-strategy document without changing what its tables say."""
    text = _COMMENT.sub('', str(markdown or '')).replace('\r\n', '\n')
    text = text.replace('[SECTION]', '')
    # A model sometimes wraps the whole answer in a code fence.
    text = re.sub(r'^\s*```(?:markdown|md)?[ \t]*\n', '', text)
    text = re.sub(r'\n```[ \t]*\s*$', '\n', text)
    lines = text.split('\n')
    out = []
    i = 0
    in_code = False
    while i < len(lines):
        raw = lines[i]
        s = raw.strip()
        if s.startswith('```'):
            in_code = not in_code
            out.append(s)
            i += 1
            continue
        if in_code:
            out.append(raw)
            i += 1
            continue
        if _is_row(s) or (s.startswith('|') and i + 1 < len(lines)
                          and _is_row(lines[i + 1])):
            block = []
            while i < len(lines) and lines[i].strip().startswith('|'):
                row = lines[i].strip()
                # The start of the next table, written with no blank line.
                if (len(block) >= 2 and not is_separator(row)
                        and i + 1 < len(lines) and is_separator(lines[i + 1])):
                    break
                block.append(row)
                i += 1
            table = _table(block)
            if table:
                if out and out[-1].strip():
                    out.append('')
                out.extend(table)
                out.append('')
            continue
        # Prose that uses "|" as a divider ("R = ... | A = ...").
        out.append(re.sub(r'\s*\|\s*', ' • ', raw).strip(' •')
                   if '|' in raw else raw.rstrip())
        i += 1
    cleaned = '\n'.join(out)
    return re.sub(r'\n{3,}', '\n\n', cleaned).strip() + '\n'


def plain_text(markdown):
    """Inline Markdown removed, for places that cannot draw bold or italic."""
    s = re.sub(r'\*\*(.+?)\*\*', r'\1', str(markdown or ''))
    s = re.sub(r'(?<![\w*])\*(?!\s)([^*\n]+?)(?<!\s)\*(?![\w*])', r'\1', s)
    return re.sub(r'`([^`\n]+)`', r'\1', s)


def looks_cut_off(markdown):
    """True when the text stops in the middle of a sentence, table or heading."""
    lines = [l.rstrip() for l in str(markdown or '').split('\n') if l.strip()]
    if not lines:
        return True
    last = lines[-1].strip()
    if last.startswith('#'):
        return True
    if last.startswith('|'):
        if not last.endswith('|') or is_separator(last):
            return True
        header = None
        for l in reversed(lines):
            if not l.strip().startswith('|'):
                break
            header = l
        return len(split_row(last)) < len(split_row(header))
    if last.count('**') % 2:
        return True
    return False


_TITLE_ANY = re.compile(r'^#\s+(.{3,160}?)\s*#*\s*$', re.MULTILINE)


def document_title(markdown):
    """The document's own level-1 title, or ''."""
    m = _TITLE_ANY.search(str(markdown or ''))
    return plain_text(m.group(1)).strip() if m else ''


_AR_MONTHS = ('يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو',
              'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر')


def cover_date(day, lang):
    """Cover date in the document's language."""
    if str(lang or '').lower().startswith('ar'):
        return f'{day.day} {_AR_MONTHS[day.month - 1]} {day.year}'
    return day.strftime('%d %B %Y')


def column_widths(rows, total, measure, padding):
    """Widths that suit the cells' text; they add up to ``total``.

    No column is narrower than its longest word, and the rest of the width
    goes to the columns with more text. ``measure(text)`` returns a length in
    the unit of ``total``.
    """
    n = len(rows[0]) if rows else 0
    if not n:
        return []
    floors, wants = [], []
    for i in range(n):
        cells = [plain_text(r[i]) if i < len(r) else '' for r in rows]
        words = [w for c in cells for w in c.split()] or ['']
        floors.append(max(measure(w) for w in words) + padding)
        longest = max(measure(c) for c in cells)
        average = sum(measure(c) for c in cells) / len(cells)
        wants.append(max(floors[-1], (longest + average) / 2 + padding))
    if sum(floors) >= total:
        return [f * total / sum(floors) for f in floors]
    if sum(wants) <= total:
        spare = total - sum(wants)
        return [w + spare * w / sum(wants) for w in wants]
    room = total - sum(floors)
    extra = [(w - f) ** 0.75 for w, f in zip(wants, floors)]
    scale = sum(extra) or 1
    return [f + room * e / scale for f, e in zip(floors, extra)]
