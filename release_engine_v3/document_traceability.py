"""Traceability rows read from the document's own gap table.

The keyword search over the sections left capabilities without a gap, and
named a roadmap phase ("المرحلة 2") as the initiative; the fixed registry
rows it replaced listed ten catalogue gaps whatever the document says. Here
there is one row per gap of the document, linked to the initiative, the
indicator and the risk that the same document gives for it.

Arabic data, AI, risk, transformation and standards strategies. Cyber keeps
``document_gap_links.trace_tables``.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from release_engine_v3.generated_gaps import (
    ORG_INITIATIVE_PREFIX, _VAGUE, covered_families, org_initiative,
)

OWN_GAP = 'فجوة خاصة بالمنظمة'
_WORD = re.compile(r'[\u0621-\u064aA-Za-z]{3,}')
_COMMON = _VAGUE | {
    'نسبة', 'معتمد', 'معتمدة', 'معتمدين', 'اعتماد', 'تفعيل', 'تأسيس', 'بناء',
    'برنامج', 'وفق', 'لكل', 'إنجاز', 'معالجة', 'استمرار', 'فجوة', 'دورية',
    'الدورية', 'موثقة', 'موثق', 'توثيق', 'مخاطر', 'المخاطر', 'البيانات',
    'النماذج', 'للنماذج', 'الاصطناعي', 'الذكاء', 'الرقمية', 'الرقمي'}


def _tables(text: str) -> List[List[List[str]]]:
    out: List[List[List[str]]] = [[]]
    for line in str(text or '').split('\n'):
        line = line.strip()
        if not line.startswith('|'):
            if out[-1]:
                out.append([])
            continue
        cells = [c.strip() for c in line.strip('|').split('|')]
        if not all(re.fullmatch(r':?-+:?', c) for c in cells if c):
            out[-1].append(cells)
    return [t for t in out if len(t) > 1]


def _column(text: str, *names: str) -> Tuple[List[List[str]], int]:
    """Rows of the first table with a column whose name starts so."""
    for table in _tables(text):
        for name in names:
            for i, head in enumerate(table[0]):
                if head.startswith(name):
                    return [r for r in table[1:] if len(r) > i], i
    return [], -1


def _stems(text: str) -> set:
    words = (re.sub(r'^(?:وال|بال|لل|ال)', '', w)
             for w in _WORD.findall(str(text or '')) if w not in _COMMON)
    return {w.rstrip('ةهي')[:5] for w in words}


def _closest(names: Sequence[str], gap: str, about: str = '') -> str:
    """The name that quotes the gap, else the one closest in subject."""
    for name in names:
        if gap in name:
            return name
    want = _stems(gap) | _stems(about)
    best, score = '', 0.0
    for name in names:
        # a name written for another gap is not evidence for this one
        if name.startswith((ORG_INITIATIVE_PREFIX, 'استمرار فجوة',
                            'نسبة إنجاز معالجة', 'متطلب ')):
            continue
        have = _stems(name)
        shared = len(want & have)
        rate = shared / (len(have) or 1)
        if shared and rate >= 0.5 and (shared, rate) > (score, 0):
            best, score = name, shared
    return best


def _latin(text: str) -> set:
    return set(re.findall(r'[A-Z]{2,}|\d{4,}', str(text or '').upper()))


def _framework(name: str, selected: Sequence[str]) -> str:
    """``name`` as one of the selected frameworks, or ''."""
    want = _latin(name)
    return next((s for s in selected if want and want <= _latin(s)), '')


def matrix_from_document(matrix: Dict[str, Any], sections: Dict[str, str],
                         domain: str) -> Dict[str, Any]:
    """``matrix`` with one row per gap of ``sections``; unchanged when the
    document has no gap table or no framework."""
    base = [list(r) for r in (matrix or {}).get('rows') or [] if len(r) >= 6]
    selected = list(dict.fromkeys(str(r[0]) for r in base))
    gaps, i_gap = _column((sections or {}).get('gaps', ''), 'الفجوة')
    if not selected or not gaps:
        return matrix
    from release_engine_v3.rel32_registries import resolve_trace_registry
    _order, registry = resolve_trace_registry(domain)
    road, i_init = _column(sections.get('roadmap', ''), 'المبادرة')
    kpis, i_kpi = _column(sections.get('kpis', ''), 'وصف المؤشر', 'المؤشر')
    risks, i_risk = _column(sections.get('confidence', ''), 'المخاطر', 'الخطر')
    by_init = {r[i_init]: r for r in road}
    kpi_names = [r[i_kpi] for r in kpis]
    risk_names = [r[i_risk] for r in risks]

    def cell(row: Optional[List[str]], i: int) -> str:
        return row[i] if row and len(row) > i else ''

    rows = []
    for g in gaps:
        gap = g[i_gap]
        if not gap or gap in ('—', '-'):
            continue
        spec = next((s for s in registry.values()
                     if s.get('expected_gap') == gap), None)
        if spec is None:
            fams = covered_families(gap, domain)
            spec = registry.get(fams[0]) if fams else None
        own = next((r for r in base if r[2] == gap), None)
        about = (spec or {}).get('initiative', '')
        init = org_initiative(gap)
        if init not in by_init:
            init = _closest(list(by_init), gap, about) or about
        output = cell(by_init.get(init), 4)
        kpi = _closest(kpi_names, gap, (spec or {}).get('metric', ''))
        risk = _closest(risk_names, gap, (spec or {}).get('risk', ''))
        priority = cell(g, i_gap + 2)
        rows.append([
            _framework(cell(by_init.get(init), 5), selected)
            or (own[0] if own else '')
            or _framework((spec or {}).get('framework', ''), selected)
            or selected[0],
            (spec or {}).get('capability') or (own[1] if own else OWN_GAP),
            gap,
            init or OWN_GAP,
            kpi or (f'إنجاز: {output}' if output else 'إغلاق الفجوة في موعدها'),
            risk or (f'استمرار فجوة ذات أولوية {priority}' if priority
                     else 'استمرار الفجوة'),
        ])
    from release_engine_v3.framework_requirements import (
        is_requirement_initiative,
    )
    for name, row in by_init.items():
        if is_requirement_initiative(name):
            fw = cell(row, 5)
            rows.append([
                _framework(fw, selected) or selected[0],
                f'متطلب {fw}', f'عدم استيفاء متطلب {fw}', name,
                f'إنجاز: {cell(row, 4)}', f'عدم استيفاء متطلب {fw}'])
    if not rows:
        return matrix
    rows.sort(key=lambda r: selected.index(r[0]))
    return dict(matrix, rows=rows, informative_rows=rows)


_HEAD = ('| الإطار المرجعي | مجال القدرة / الضابط | الفجوة المرتبطة | '
         'المبادرة / النشاط | المؤشر | الخطر المرتبط |')


def section_from_document(sections: Dict[str, Any], domain: str,
                          selected: Optional[Sequence[Any]], lang: str) -> str:
    """The traceability section of a compiled strategy, or '' to keep the
    one it has. Its rows were the ten catalogue gaps of the domain, also when
    the document names other gaps."""
    if domain not in ('data', 'ai', 'erm', 'global', 'dt') or not str(
            lang or 'ar').lower().startswith('ar'):
        return ''
    texts = {k: v for k, v in (sections or {}).items() if isinstance(v, str)}
    names = [n.strip() for s in selected or [] for n in str(s).split(',')
             if n.strip()]
    if not names:
        rows, i = _column(texts.get('traceability', ''), 'الإطار')
        names = list(dict.fromkeys(r[i] for r in rows))
    base = {'rows': [[n, '', '', '', '', ''] for n in names]}
    try:
        out = matrix_from_document(base, texts, domain)
    except Exception:  # noqa: BLE001
        return ''
    if out is base:
        return ''
    return '\n'.join(
        ['## مصفوفة تتبع الأطر المرجعية', '', _HEAD, '|---' * 6 + '|']
        + ['| ' + ' | '.join(r) + ' |' for r in out['rows']])


def traces_every_gap(sections: Optional[Dict[str, Any]]) -> bool:
    """True when the traceability section has a row for each gap of the gap
    table. The check for the ten catalogue gaps would refuse a document that
    traces its own."""
    texts = {k: v for k, v in (sections or {}).items() if isinstance(v, str)}
    gaps, i = _column(texts.get('gaps', ''), 'الفجوة', 'Gap')
    rows, j = _column(texts.get('traceability', ''), 'الفجوة', 'Related Gap',
                      'Gap')
    traced = {r[j] for r in rows}
    return bool(gaps) and all(g[i] in traced for g in gaps)
