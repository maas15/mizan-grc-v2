"""Rows of a saved strategy that become tasks in the unified task register.

The extractors matched table cells by position, for one old layout. The
current tables (typed eight-column KPI table, Arabic pillar / gap / roadmap
tables) were read wrongly or not at all. Here every table is read by its own
header, for both languages and all domains.
"""
from __future__ import annotations

import re
from typing import Dict, Iterator, List, Sequence, Tuple

_COMMENT_RE = re.compile(r'<!--.*?-->', re.S)
_RULE_RE = re.compile(r'\|?[\s:\-|]*-[\s:\-|]*\|?')
_HEADING_RE = re.compile(r'#{2,6}\s+(.+)')
_PILLAR_PREFIX_RE = re.compile(
    r'^(?:Pillar|الركيزة)\s*[^\s:：]*\s*[:：]\s*', re.I)

_NUMBER = ('#', 'م', 'no', 'no.')
_KPI_NAME = ('وصف المؤشر', 'المؤشر', 'اسم المؤشر', 'kpi description', 'kpi',
             'kpi name', 'indicator')
_TARGET = ('القيمة المستهدفة', 'المستهدف', 'الهدف', 'target value', 'target')
_TYPE = ('النوع', 'type')
_FORMULA = ('صيغة الاحتساب', 'الصيغة', 'calculation formula', 'formula')
_FREQUENCY = ('التكرار', 'دورية القياس', 'frequency')
_TIME = ('الإطار الزمني', 'الفترة', 'الجدول الزمني', 'timeframe', 'timeline',
         'period')
_OWNER = ('المالك', 'المسؤول', 'owner', 'responsible')
_GAP = ('الفجوة', 'gap')
_DESCRIPTION = ('الوصف', 'description')
_PRIORITY = ('الأولوية', 'priority')
_ACTIVITY = ('المبادرة', 'النشاط', 'activity', 'initiative')
_OUTPUT = ('المخرج المتوقع', 'المخرج', 'المخرجات', 'expected deliverable',
           'deliverable', 'output')
_PHASE = ('المرحلة', 'phase')

_PRIORITY_VALUES = {
    'critical': 'critical', 'حرج': 'critical', 'حرجة': 'critical',
    'high': 'high', 'عالي': 'high', 'عالية': 'high', 'عالٍ': 'high',
    'medium': 'medium', 'متوسط': 'medium', 'متوسطة': 'medium',
    'low': 'low', 'منخفض': 'low', 'منخفضة': 'low',
}

Table = Tuple[str, List[str], List[List[str]]]


def _cells(line: str) -> List[str]:
    s = line.strip()
    s = s[1:] if s.startswith('|') else s
    s = s[:-1] if s.endswith('|') else s
    return [c.strip().strip('*').strip() for c in s.split('|')]


def _tables(text: str) -> Iterator[Table]:
    """(nearest heading above, header, rows) of each markdown table."""
    lines = [ln for ln in _COMMENT_RE.sub('', str(text or '')).split('\n')
             if ln.strip()]
    heading, i = '', 0
    while i < len(lines):
        s = lines[i].strip()
        m = _HEADING_RE.match(s)
        if m:
            heading = m.group(1).strip().strip('*').strip()
        elif (s.startswith('|') and i + 1 < len(lines)
              and _RULE_RE.fullmatch(lines[i + 1].strip())):
            header, rows, i = _cells(s), [], i + 2
            while i < len(lines) and lines[i].strip().startswith('|'):
                # blank lines are dropped above, so the next table can follow
                # directly: its header is the line before a separator row
                if (i + 1 < len(lines)
                        and _RULE_RE.fullmatch(lines[i + 1].strip())):
                    break
                rows.append(_cells(lines[i]))
                i += 1
            yield heading, header, rows
            continue
        i += 1


def _col(header: Sequence[str], names: Sequence[str]) -> int:
    low = [h.lower() for h in header]
    for n in names:
        if n in low:
            return low.index(n)
    return -1


def _get(row: Sequence[str], i: int) -> str:
    v = row[i].strip() if 0 <= i < len(row) else ''
    return '' if v in ('—', '–', '-') else v


def _usable(name: str) -> bool:
    return len(name) >= 3 and not name.startswith('[')


_LABEL_AR = {'Owner': 'المسؤول', 'Timeline': 'الإطار الزمني',
             'Timeframe': 'الإطار الزمني', 'Deliverable': 'المخرج',
             'Target': 'المستهدف', 'Formula': 'صيغة الاحتساب',
             'Frequency': 'التكرار', 'Steps': 'الخطوات'}
# The pillar and roadmap rows that close a gap of the organisation repeat the
# gap's own task, which carries the owner and the steps.
_CLOSES_A_GAP = re.compile(r'^(?:معالجة\s+فجوة\s*«|إغلاق\s+فجوة\s*:)')


def _task(title: str, lines: Sequence[Tuple[str, str]], priority: str,
          owner: str) -> Dict[str, str]:
    ar = bool(re.search('[\u0600-\u06ff]', title))
    desc = '\n'.join(f'{_LABEL_AR.get(k, k) if ar else k}: {v}' if k else v
                     for k, v in lines if v)
    return {'title': title[:200], 'description': desc[:500],
            'priority': priority, 'owner': owner[:100]}


def _unique(tasks: List[Dict[str, str]]) -> List[Dict[str, str]]:
    return list({t['title']: t for t in reversed(tasks)}.values())[::-1]


def kpi_tasks(text: str) -> List[Dict[str, str]]:
    """One task per row of the KPI table. The formula table and the
    assessment guides repeat the same indicators and are not tasks."""
    for _h, hdr, rows in _tables(text):
        i_name, i_target = _col(hdr, _KPI_NAME), _col(hdr, _TARGET)
        if hdr[0].lower() not in _NUMBER or i_name < 0 or i_target < 0:
            continue
        i_type, i_formula = _col(hdr, _TYPE), _col(hdr, _FORMULA)
        i_freq, i_time = _col(hdr, _FREQUENCY), _col(hdr, _TIME)
        typed = [r for r in rows
                 if len(r) > 3 and r[2].upper() in ('KPI', 'KRI')]
        if i_type < 0 and rows and len(typed) * 10 >= len(rows) * 6:
            # old six-column header over typed rows (see split_kpi_tables)
            i_type, i_target, i_formula, i_time = 2, 3, 4, -1
        out = []
        for r in rows:
            name = _get(r, i_name)
            if _usable(name):
                out.append(_task(name, (
                    ('', _get(r, i_type)), ('Target', _get(r, i_target)),
                    ('Formula', _get(r, i_formula)),
                    ('Frequency', _get(r, i_freq)),
                    ('Timeframe', _get(r, i_time))),
                    'medium', _get(r, _col(hdr, _OWNER))))
        return _unique(out)
    return []


def _gap_steps(text: str) -> Dict[str, List[Dict[str, str]]]:
    if not re.search('[\u0600-\u06ff]', text or ''):
        return {}
    from release_engine_v3.generated_gaps import parse_generated_gaps
    return {g['name']: g['steps'] for g in parse_generated_gaps(text)}


def gap_tasks(text: str) -> List[Dict[str, str]]:
    for _h, hdr, rows in _tables(text):
        i_gap, i_prio = _col(hdr, _GAP), _col(hdr, _PRIORITY)
        if i_gap < 0 or i_prio < 0:
            continue
        guides = _gap_steps(text)
        out = []
        for r in rows:
            name = _get(r, i_gap)
            if not _usable(name):
                continue
            steps = guides.get(re.sub(r'[*_`]', '', name).strip()) or ()
            owner = next((s['owner'] for s in steps if s['owner']), '')
            out.append(_task(name, (
                ('', _get(r, _col(hdr, _DESCRIPTION))[:300]),
                ('Owner', owner),
                ('Steps', '، ثم '.join(s['action'] for s in steps[:3]))),
                _PRIORITY_VALUES.get(_get(r, i_prio).lower(), 'medium'),
                owner))
        return _unique(out)
    return []


def _starts_first(phase: str, period: str) -> bool:
    return bool(re.match(r'(?:المرحلة|Phase)\s*1(?!\d)', phase, re.I)
                or re.match(r'(?:Month|الشهر|شهر)?\s*1(?!\d)\s*(?:[-–]|$)',
                            period, re.I))


def roadmap_tasks(text: str) -> List[Dict[str, str]]:
    out = []
    for _h, hdr, rows in _tables(text):
        i_act, i_time = _col(hdr, _ACTIVITY), _col(hdr, _TIME)
        if i_act < 0 or i_time < 0:
            continue
        for r in rows:
            name, period = _get(r, i_act), _get(r, i_time)
            owner = _get(r, _col(hdr, _OWNER))
            if _usable(name) and not _CLOSES_A_GAP.match(name):
                first = _starts_first(_get(r, _col(hdr, _PHASE)), period)
                out.append(_task(name, (
                    ('Owner', owner), ('Timeline', period),
                    ('Deliverable', _get(r, _col(hdr, _OUTPUT)))),
                    'high' if first else 'medium', owner))
    return _unique(out)


def initiative_tasks(text: str) -> List[Dict[str, str]]:
    out = []
    for heading, hdr, rows in _tables(text):
        i_name, i_desc = _col(hdr, _ACTIVITY), _col(hdr, _DESCRIPTION)
        if i_name < 0 or i_desc < 0:
            continue
        pillar = _PILLAR_PREFIX_RE.sub('', heading)
        for r in rows:
            name, desc = _get(r, i_name), _get(r, i_desc)
            if _usable(name) and not _CLOSES_A_GAP.match(name):
                out.append(_task(
                    f'{pillar}: {name}' if pillar else name,
                    (('', desc),
                     ('Deliverable', _get(r, _col(hdr, _OUTPUT)))),
                    'medium', _get(r, _col(hdr, _OWNER))))
    return _unique(out)


_LINKED = {
    'gap': _GAP, 'kpi': _KPI_NAME, 'activity': _ACTIVITY,
    'risk': ('الخطر', 'المخاطر', 'المخاطر الرئيسية', 'risk', 'key risk'),
}


def linked_names(text: str, kind: str) -> List[str]:
    """Names in the ``kind`` column of the tables of a section, each once.
    The second cell of any numbered row used to be taken: the confidence
    factors were listed as risks, and names over 60 letters were left out."""
    out: List[str] = []
    for _heading, header, rows in _tables(text):
        at = _col(header, _LINKED[kind])
        if at < 0:
            continue
        out.extend(n for n in (_get(r, at) for r in rows) if len(n) >= 5)
    return list(dict.fromkeys(out))
