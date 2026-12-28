"""What the user entered about the organisation, for section repair prompts.

A strategy section that fails a quality check is written again by a separate AI
call. That call knew the organisation's name, sector and maturity only, so the
rewritten section ignored the stated challenges and listed as missing the
controls the user had marked as in place.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, Optional

from flask import g, has_app_context

_EMPTY = {'', 'none', 'none specified', 'not specified', 'غير محدد',
          'لا يوجد', 'n/a'}
_MAX_CHALLENGES = 1200


def _text(value: Any) -> str:
    text = re.sub(r'\s+', ' ', str(value or '')).strip()
    return '' if text.lower() in _EMPTY else text


def whole_sentences(value: Any, limit: int = 900) -> str:
    """The text on one line, shortened after a sentence or a word, without
    its closing full stop. It used to be cut in the middle of a word."""
    text = re.sub(r'\s+', ' ', str(value or '')).strip()
    if len(text) > limit:
        cut = text[:limit]
        end = max(cut.rfind(m) for m in ('. ', '؛ ', '؟ '))
        text = cut[:end] if end > limit // 2 else cut.rsplit(' ', 1)[0]
    return text.rstrip(' .،؛')


def _items(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        value = re.split(r'[,،;\n]', value)
    return list(dict.fromkeys(t for t in map(_text, value or []) if t))


def build(*, challenges: Any = '', technologies: Any = (),
          additional_tech: Any = (), size: Any = '',
          budget: Any = '', frameworks: Any = (),
          maturity: Any = '', org_name: Any = '',
          structure: Any = '') -> Dict[str, Any]:
    return {'challenges': _text(challenges)[:_MAX_CHALLENGES],
            'technologies': _items(list(_items(technologies))
                                   + list(_items(additional_tech))),
            'frameworks': [t for t in map(_text, frameworks or []) if t],
            'maturity': _text(maturity),
            'org_name': _text(org_name),
            'structure': str(structure or '').strip(),
            'size': _text(size), 'budget': _text(budget)}


def remember(**fields: Any) -> None:
    """Keep the facts for the rest of the current request only."""
    if has_app_context():
        g.strategy_org_facts = build(**fields)


def remember_draft(content: Any) -> None:
    """Keep the vision paragraphs of the first AI draft: later passes rewrite
    the section around its table."""
    facts = current()
    if facts is not None:
        from release_engine_v3.org_sections import draft_vision_paragraphs
        facts['draft_vision'] = draft_vision_paragraphs(str(content or ''))


def current() -> Optional[Dict[str, Any]]:
    return g.get('strategy_org_facts') if has_app_context() else None


def prompt_block(facts: Any, section_key: str, lang: str) -> str:
    """Prompt text for ``facts``; empty when the user entered no
    challenges, technologies or frameworks."""
    facts = facts or {}
    challenges, tech = facts.get('challenges'), facts.get('technologies')
    frameworks = facts.get('frameworks')
    if not challenges and not tech and not frameworks:
        return ''
    ar = lang == 'ar'
    out = ['حقائق المنظمة كما أدخلها المستخدم (إلزامية):' if ar else
           "Organisation facts as entered by the user (MANDATORY):"]
    if facts.get('size'):
        out.append(('- الحجم: ' if ar else '- Size: ') + facts['size'])
    if facts.get('budget'):
        out.append(('- الميزانية: ' if ar else '- Budget: ') + facts['budget'])
    if facts.get('maturity'):
        out.append(('- مستوى النضج: ' if ar else '- Maturity: ')
                   + facts['maturity'])
    if frameworks:
        out.append(('- الأطر المختارة: ' if ar else
                    '- Selected frameworks: ') + '; '.join(frameworks))
        out.append(
            '- لا تذكر أي إطار أو معيار أو ضابط أو نظام آخر غير الأطر '
            'المختارة، إلا إذا ورد اسمه في التحديات المُعلنة.' if ar else
            '- Do not name any other framework, standard, control set or '
            'regulation unless the stated challenges name it.')
    if challenges:
        out.append(('- التحديات المُعلنة: ' if ar else
                    '- Stated challenges: ') + challenges)
        if section_key == 'gaps':
            out.append(
                '- اكتب لكل تحدٍّ مُعلن صف فجوة مستقلاً يسمّي التحدي نفسه '
                '(النظام أو القناة أو الجهة المذكورة)، في أول الجدول وبأولوية '
                'حرجة أو عالية، مع دليل معالجته. ثم أضف بقية الفجوات اللازمة '
                'لتغطية الأطر المختارة.' if ar else
                '- Write one gap row per stated challenge, naming the system, '
                'channel or unit it mentions, first in the table and with '
                'Critical or High priority, with its guide. Then add the other '
                'gaps the selected frameworks need.')
        else:
            out.append('- عالج هذه التحديات صراحةً في هذا القسم حيث ينطبق.'
                       if ar else '- Address these challenges explicitly in '
                       'this section where they apply.')
    if tech:
        out.append(('- تقنيات قائمة بالفعل: ' if ar else
                    '- Already in place: ') + ', '.join(tech))
        out.append(
            '- لا تصف أياً منها بأنه غائب أو غير موجود، ولا توصِ بشرائه؛ '
            'يجوز أن تكون الفجوة في تغطيته أو تشغيله أو تكامله. هذه القاعدة '
            'تعلو على أي قائمة قدرات أخرى في هذا الطلب.' if ar else
            '- Do not describe any of them as missing and do not recommend '
            'buying them; a gap may concern their coverage, operation or '
            'integration. This rule overrides any other capability list in '
            'this request.')
    return '\n'.join(out)


def with_facts(prompt: str, section_key: str, lang: str) -> str:
    """``prompt`` followed by the current request's facts, if there are any."""
    block = prompt_block(current(), section_key, lang)
    return f'{prompt}\n\n{block}' if block else prompt
