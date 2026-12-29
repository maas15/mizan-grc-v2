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
