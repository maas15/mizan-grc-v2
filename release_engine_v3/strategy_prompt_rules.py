"""What the strategy prompt asks for up front.

The gates that decide whether a strategy may be saved used to ask for more
than the prompt did: six objectives and six risks where it asked for five and
four, a topic of the framework it never named. Every such difference cost a
repair call, or the user's strategy.
"""
from __future__ import annotations

from typing import List, Sequence, Tuple

Topics = Sequence[Tuple[str, Sequence[Tuple[str, str]]]]


def must_haves(lang: str, topics: Topics, no_structure: bool = False) -> str:
    """The requirements every answer has to meet, in the prompt's language."""
    ar = lang == 'ar'
    lines: List[str] = [
        'متطلبات لا تُقبل الوثيقة بدونها:' if ar
        else 'REQUIREMENTS THE DOCUMENT IS REFUSED WITHOUT:']
    lines.append(
        '- ستة أهداف استراتيجية على الأقل، أحدها هدف مستقل للامتثال يذكر الأطر المختارة بأسمائها.'
        if ar else
        '- At least six strategic objectives, one of them a separate compliance '
        'objective that names the selected frameworks.')
    if no_structure:
        lines.append(
            '- هدف مستقل آخر لإنشاء الوحدة المختصة وتعيين مسؤولها.' if ar else
            '- Another separate objective: establishing the specialised unit '
            'and appointing its head.')
    lines.append(
        '- ستة مخاطر رئيسية على الأقل، وخمسة عوامل نجاح.' if ar else
        '- At least six key risks and five success factors.')
    lines.append(
        '- دليل تنفيذ لكل فجوة بخطوات تخصها، ودليل تقييم لكل مؤشر.' if ar else
        '- Steps of its own for every gap, and an assessment guide for every KPI.')
    for name, items in topics:
        words = [a if ar else e for a, e in items]
        text = ('، ' if ar else ', ').join(words)
        lines.append(
            f'- يتناول {name} هذه الموضوعات: {text}. عالج كل موضوع منها بعبارته '
            'هذه حيث يخص المنظمة: في الفجوات أو الركائز أو خارطة الطريق أو المؤشرات.'
            if ar else
            f'- {name} deals with: {text}. Deal with each of these, in these '
            'words, where it concerns the organisation: in the gaps, pillars, '
            'roadmap or KPIs.')
    return '\n'.join(lines)


# The provider stops an answer at about 8,000 tokens; a whole Arabic strategy
# is three times that. Asked for in one go it ended inside the gap section and
# every later section was rebuilt by a call of its own, one after the other,
# without the prompt that describes the organisation. These parts are asked
# for side by side, each with the full prompt.
PARTS: Tuple[Tuple[str, ...], ...] = (
    ('vision', 'pillars', 'environment'),
    ('gaps',),
    ('roadmap',),
    ('kpis',),
    ('confidence',),
)
_ORDER = ('vision', 'pillars', 'environment', 'gaps', 'roadmap', 'kpis',
          'confidence')


def part_prompt(prompt: str, keys: Sequence[str], lang: str) -> str:
    """``prompt`` with the request to write only the sections ``keys``."""
    numbers = [str(_ORDER.index(k) + 1) for k in keys]
    if lang == 'ar':
        which = ' و'.join(numbers)
        return (f'{prompt}\n\nالمطلوب الآن: اكتب من هذه الوثيقة القسم {which} فقط'
                if len(numbers) == 1 else
                f'{prompt}\n\nالمطلوب الآن: اكتب من هذه الوثيقة الأقسام {which} فقط'
                ) + ('، بعناوينها وأرقامها وجداولها كما وردت أعلاه، وبينها [SECTION]. '
                     'تُكتب بقية الأقسام في طلب آخر، فلا تكتبها ولا تلخصها. '
                     'استخدم أسماء الفجوات كما وردت في جدول النتائج التشخيصية.')
    which = ' and '.join(numbers)
    word = 'section' if len(numbers) == 1 else 'sections'
    return (f'{prompt}\n\nNOW: write only {word} {which} of this document, with '
            'the headings, numbers and tables given above and [SECTION] between '
            'them. The other sections are written by another request: neither '
            'write nor summarise them. Use the gap names exactly as they stand '
            'in the diagnostic table.')


def join_parts(answers: Sequence[Tuple[Sequence[str], str]], section_of) -> str:
    """One document from the parts. A section that a part was not asked for is
    left out; ``section_of`` names the section of a heading line."""
    import re
    found = {}
    for keys, text in answers:
        chunks = re.split(r'(?m)^\s*\[SECTION\]\s*$|(?=^##[ \t]+(?!#))',
                          str(text or ''), flags=re.MULTILINE)
        current = None
        for chunk in chunks:
            if not (chunk or '').strip():
                continue
            key = section_of(chunk.strip().split('\n', 1)[0])
            if key:
                current = key
            if current in keys and (key or current in found):
                found[current] = (found.get(current, '') + '\n\n'
                                  + chunk.strip()).strip()
    return '\n\n[SECTION]\n\n'.join(found[k] for k in _ORDER if k in found)
