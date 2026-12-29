"""The level a risk analysis arrives at.

The form asks for no level, and three by three was assumed: the report said
the user had entered "medium", and an analysis that ended at "critical" was
saved as medium, without the task that a critical risk opens.
"""
from __future__ import annotations

import re
from typing import Any, Dict

_WORDS = (
    ('CRITICAL', r'critical|حرجة?|كارثية?'),
    ('HIGH', r'very high|high|مرتفعة? جداً|عالية? جداً|عالية?|عالٍ|عال|مرتفعة?'),
    ('MEDIUM', r'medium|moderate|متوسطة?'),
    ('LOW', r'very low|low|منخفضة?'),
)
_ANY = '|'.join(f'(?P<{k}>{w})' for k, w in _WORDS)
_LEVEL = re.compile(rf'(?<![A-Za-z\u0600-\u06FF])(?:{_ANY})(?![A-Za-z\u0600-\u06FF])', re.I)
# the level before controls first, then a level with no further word
_LABELS = (
    r'مستوى الخطر (?:المتأصل|الكامن|الأصلي)|(?:inherent|gross) risk (?:level|rating)',
    r'مستوى الخطر(?! (?:المتبقي|الأولي|المستهدف))|(?<!residual )(?<!initial )(?<!target )risk (?:level|rating)',
)
_SCORE = re.compile(
    r'(?:درجة الخطر (?:المتأصل|الكامن)|الدرجة المتأصلة|inherent (?:risk )?score)'
    r'[^\n]{0,40}?(?<!\d)(\d{1,2})(?!\d)\s*(?:/\s*25)?', re.I)


def of_score(score: float) -> str:
    return ('CRITICAL' if score >= 20 else 'HIGH' if score >= 12
            else 'MEDIUM' if score >= 6 else 'LOW')


def stated(data: Dict[str, Any]) -> str:
    """The level the user gave, or '' when the form gave none."""
    given = str(data.get('risk_level') or '').strip().upper()
    if given in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
        return given
    if data.get('likelihood') in (None, '') or data.get('impact') in (None, ''):
        return ''
    try:
        return of_score(float(data['likelihood']) * float(data['impact']))
    except (TypeError, ValueError):
        return ''


def _worst_row(body: str):
    """``(likelihood, impact, score)`` of the highest inherent score in a
    table with a column for each, or ``None``."""
    worst, cols = None, None
    for line in body.split('\n'):
        s = line.strip()
        if not s.startswith('|'):
            cols = None
            continue
        cells = [c.strip() for c in s.strip('|').split('|')]
        if cols is None:
            def at(words):
                return next((i for i, c in enumerate(cells) if re.search(
                    words, c, re.I) and not re.search(
                    r'متبق|مستهدف|residual|target', c, re.I)), None)
            cols = (at(r'^(?:ال)?احتمالية|likelihood|probability'),
                    at(r'^(?:ال)?(?:تأثير|أثر)|impact|severity'),
                    at(r'درجة|score|rating'))
            if cols[0] is None or cols[1] is None:
                cols = ()
            continue
        if not cols or len(cells) <= max(c for c in cols if c is not None):
            continue
        pair = [re.match(r'([1-5])(?!\d)', cells[c]) for c in cols[:2]]
        if not all(pair):
            continue
        a, b = (int(m.group(1)) for m in pair)
        if worst is None or a * b > worst[2]:
            worst = (a, b, a * b)
    return worst


def concluded(text: str) -> str:
    """The inherent level the analysis states, or ''."""
    body = str(text or '').replace('*', '')
    for label in _LABELS:
        for m in re.finditer(label, body, re.I):
            rest = body[m.end():].split('\n', 1)[0][:80]
            hit = _LEVEL.search(rest)
            if not hit:
                continue
            # "… المحسوب: حرج" / "… | حرج": at most a word or two, then a mark
            between = rest[:hit.start()]
            if re.fullmatch(r'[^|:–—\n]{0,25}[|:–—][\s|:–—-]*', between) \
                    and not re.search(r'متبق|أولي|مستهدف|residual|initial|target',
                                      between, re.I):
                return hit.lastgroup or ''
    row = _worst_row(body)
    if row:
        return of_score(row[2])
    m = _SCORE.search(body)
    return of_score(int(m.group(1))) if m else ''


def likelihood_and_impact(text: str) -> tuple:
    """Both on a scale of five as the analysis scores them; from its level
    when it gives no figures; ``None`` when it gives neither."""
    body = str(text or '').replace('*', '')

    def first(words: str):
        m = re.search(rf'(?im)^\s*\|?\s*(?:{words})[^|:\n]{{0,25}}[|:]\s*([1-5])'
                      r'(?:\s*/\s*5)?\s*(?:[|(–—-]|$)', body)
        return int(m.group(1)) if m else None

    level = concluded(body)
    a = first(r'الاحتمالية|احتمالية|likelihood|probability')
    b = first(r'التأثير|الأثر|impact|severity')
    if a and b and (not level or of_score(a * b) == level):
        return a, b
    row = _worst_row(body)
    if row and of_score(row[2]) == level:
        return row[:2]
    return {'CRITICAL': (5, 5), 'HIGH': (4, 4), 'MEDIUM': (3, 3),
            'LOW': (2, 2)}.get(level)
