"""Rows for a strategy whose repair request could not be answered.

They used to be five fixed objectives and five fixed indicators with the
domain's English name inside («إنشاء لجنة حوكمة Digital Transformation»), put
in place of what the model had written. The rows now come from the gaps of
the document itself.
"""
from __future__ import annotations

import re
from typing import List, Sequence, Tuple

from release_engine_v3 import strategy_task_rows as _rows

_UNIT = r'(?:months?|years?|weeks?|days?|أشهر|شهر|شهراً|سنوات|سنة|أسابيع|أيام|يوماً|يوم)'
_ONLY_TIME = re.compile(
    rf'^\s*(?:(?:within|خلال)\s+)?\d+(?:\s*[-–]\s*\d+)?\s*{_UNIT}?\s*$', re.I)
_OBJECTIVE = ('الهدف الاستراتيجي', 'الهدف', 'الأهداف الاستراتيجية',
              'objective', 'strategic objective')
_PRIORITY = ('الأولوية', 'priority')
_MONTHS = {'critical': 6, 'high': 12, 'medium': 18,
           'حرجة': 6, 'حرج': 6, 'عالية': 12, 'عالي': 12,
           'متوسطة': 18, 'متوسط': 18}


def only_a_time(cell: str) -> bool:
    """True for a cell that holds a period and nothing else."""
    return bool(_ONLY_TIME.match(cell or ''))


def sound_objectives(vision: str) -> List[List[str]]:
    """The complete rows of the objectives table in ``vision``."""
    for _heading, header, rows in _rows._tables(vision):
        if len(header) != 5 or _rows._col(header, _OBJECTIVE) != 1:
            continue
        good, seen = [], set()
        for row in rows:
            cells = [c.strip() for c in row]
            if (len(cells) != 5 or any(c in ('', '—', '-') for c in cells[1:])
                    or any(only_a_time(c) for c in cells[1:4])
                    or cells[1] in seen):
                continue
            seen.add(cells[1])
            good.append(cells)
        return good
    return []


def _gaps(text: str) -> List[Tuple[str, str, int]]:
    out = []
    for _heading, header, rows in _rows._tables(text):
        i_gap = _rows._col(header, _rows._GAP)
        i_desc = _rows._col(header, _rows._DESCRIPTION)
        if i_gap < 0 or i_desc < 0:
            continue
        i_prio = _rows._col(header, _PRIORITY)
        for row in rows:
            name = _rows._get(row, i_gap)
            if len(name) >= 5:
                out.append((name, _rows._get(row, i_desc),
                            _MONTHS.get(_rows._get(row, i_prio).lower(), 12)))
        break
    return out


def _table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    lines = ['| ' + ' | '.join(header) + ' |', '|' + '---|' * len(header)]
    lines += ['| ' + ' | '.join([str(n), *row]) + ' |'
              for n, row in enumerate(rows, 1)]
    return '\n'.join(lines)


def objectives_table(vision: str, gaps: str, lang: str) -> str:
    """The sound rows of ``vision``, then one per gap; '' when there are none."""
    ar = lang == 'ar'
    rows = [r[1:] for r in sound_objectives(vision)]
    for name, desc, months in _gaps(gaps):
        if len(rows) >= 6:
            break
        rows.append([
            f'إغلاق الفجوة: {name}' if ar else f'Close the gap: {name}',
            'إنجاز خطوات معالجتها مع دليل معتمد على الإغلاق' if ar
            else 'Its remediation steps completed, with approved evidence',
            desc or name,
            f'خلال {months} {"أشهر" if months <= 10 else "شهراً"}' if ar
            else f'Within {months} months'])
    if len(rows) < 3:
        return ''
    header = (('#', 'الهدف الاستراتيجي', 'المستهدف القابل للقياس', 'المبرر',
               'الإطار الزمني') if ar else
              ('#', 'Objective', 'Target Metric', 'Justification', 'Timeframe'))
    title = '### الأهداف الاستراتيجية' if ar else '### Strategic Objectives:'
    return f'{title}\n\n{_table(header, rows)}\n'


def kpi_table(gaps: str, lang: str) -> str:
    """One indicator per gap; '' when the document has no gaps table."""
    ar = lang == 'ar'
    rows = [[
        f'نسبة إنجاز معالجة: {name}' if ar else f'Remediation progress: {name}',
        '100%',
        '(الخطوات المنجزة ÷ خطوات المعالجة المعتمدة) × 100' if ar
        else '(Completed steps ÷ Approved remediation steps) × 100',
        desc or name,
        f'خلال {months} {"أشهر" if months <= 10 else "شهراً"}' if ar
        else f'Within {months} months'] for name, desc, months in _gaps(gaps)[:7]]
    if len(rows) < 3:
        return ''
    header = (('#', 'وصف المؤشر', 'القيمة المستهدفة', 'صيغة الاحتساب',
               'المبرر', 'الإطار الزمني') if ar else
              ('#', 'KPI Description', 'Target Value', 'Calculation Formula',
               'Justification', 'Timeframe'))
    return _table(header, rows) + '\n'
