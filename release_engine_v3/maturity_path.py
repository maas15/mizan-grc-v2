"""The maturity statement of a strategy: one path on the screen and in files.

The maturity section states the level reached at the end of the roadmap
(one step up), and the vision often states a higher level over a longer
period. Read apart they look like two different targets, so the maturity
section names both steps in order. The exported files did not carry the
statement at all.
"""
from __future__ import annotations

import re
from typing import Tuple

_DIACRITICS = re.compile(r'[\u064b-\u0652\u0670\u0640]')
_LEVELS = (
    ('initial', ('ابتدائي', 'اولي', 'مبدئي', 'initial')),
    ('developing', ('تطويري', 'نامي', 'نام', 'developing')),
    ('defined', ('محدد', 'معرف', 'defined')),
    ('managed', ('مدار', 'managed')),
    ('optimized', ('محسن', 'امثل', 'optimized', 'optimised')),
)
_ORDER = [code for code, _ in _LEVELS]

_AR_TO = re.compile(
    r'(?:إلى|الى|بلوغ|تحقيق|نحو)\s+(?:(?:مستوى|مرحلة|درجة)\s+)?(?:ال)?نضج\s+'
    r'(?:المؤسسي\s+|السيبراني\s+)?["«(]?([\w\u064b-\u0652]+)')
_AR_TO_LEVEL = re.compile(
    r'(?:إلى|الى|بلوغ|تحقيق)\s+(?:ال)?مستوى\s+["«(]?([\w\u064b-\u0652]+)')
_EN_TO = re.compile(
    r'\bto\s+(?:an?\s+|the\s+)?["\'(]?(\w+)["\')]?\s+(?:maturity|level)', re.I)
_AR_WHEN = re.compile(
    r'خلال\s+(?:\d+|عام|سنة|عامين|سنتين|ثلاث|ثلاثة|أربع|أربعة|خمس|خمسة)'
    r'(?:\s+(?:سنوات|أعوام|سنة|عاماً|شهراً|أشهر|شهر))?')
_EN_WHEN = re.compile(
    r'within\s+(?:\d+|one|two|three|four|five)\s+(?:years?|months?)', re.I)

_CURRENT = re.compile(
    r'(?m)^\s*((?:مستوى النضج الحالي|Current maturity level)\s*:[^\n]*?)'
    r'(?=\s*(?:مستوى النضج المستهدف|Target maturity level|\n|$))')
_TARGET = re.compile(
    r'((?:مستوى النضج المستهدف|Target maturity level)\s*:[ \t]*)([^\n]*)')


def level_code(word: str) -> str:
    w = _DIACRITICS.sub('', str(word or '')).strip().lower()
    w = re.sub('[أإآ]', 'ا', w)
    w = re.sub(r'^ال', '', w) if len(w) > 4 else w
    for code, names in _LEVELS:
        if w in names:
            return code
    return ''


def vision_target(vision: str) -> Tuple[str, str]:
    """(level code, period) the vision prose states, or ('', '')."""
    prose = str(vision or '').split('\n|', 1)[0]
    for rx in (_AR_TO, _AR_TO_LEVEL, _EN_TO):
        for m in reversed(list(rx.finditer(prose))):
            code = level_code(m.group(1))
            if code:
                when = (_AR_WHEN.search(prose) or _EN_WHEN.search(prose))
                return code, when.group(0) if when else ''
    return '', ''


def with_vision_target(text: str, vision: str) -> str:
    """``text`` with the vision's level added to its target line."""
    text = str(text or '')
    m = _TARGET.search(text)
    if not m or 'الرؤية' in m.group(2) or 'vision' in m.group(2).lower():
        return text
    code, when = vision_target(vision)
    first = re.match(r'[\w\u064b-\u0652]+', m.group(2))
    stated = level_code(first.group(0)) if first else ''
    if not code or not stated or _ORDER.index(code) <= _ORDER.index(stated):
        return text
    from release_engine_v3.rel32_compiler import (
        _MATURITY_LABEL_AR, _MATURITY_LABEL_EN,
    )
    if m.group(1).startswith('Target'):
        extra = (f', then {_MATURITY_LABEL_EN[code]}'
                 + (f' {when.lower()}' if when else '')
                 + ' as the vision states')
    else:
        extra = (f'، ثم {_MATURITY_LABEL_AR[code]}'
                 + (f' {when}' if when else '') + ' وفق الرؤية')
    end = m.end(2)
    head = text[:end].rstrip()
    return head + extra + text[end:]


def document_with_vision_target(text: str) -> str:
    """Same, for a whole document whose first section is the vision."""
    text = str(text or '')
    m = _TARGET.search(text)
    return with_vision_target(text, text[:m.start()]) if m else text


def maturity_sentence(confidence: str, vision: str = '') -> str:
    """The current and target level on one line, for the current-state
    summary of the exported files. '' when the document states none."""
    text = with_vision_target(confidence, vision)
    cur, tgt = _CURRENT.search(text), _TARGET.search(text)
    if not cur or not tgt:
        return ''
    now = re.sub(r'\s*\((?:%s)\)' % '|'.join(_ORDER), '', cur.group(1))
    return (now.strip(' .') + '. '
            + (tgt.group(1) + tgt.group(2)).strip(' .') + '.')
