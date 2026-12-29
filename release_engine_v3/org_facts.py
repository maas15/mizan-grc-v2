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
          structure: Any = '', topics: Iterable[str] = ()
          ) -> Dict[str, Any]:
    return {'challenges': _text(challenges)[:_MAX_CHALLENGES],
            'technologies': _items(list(_items(technologies))
                                   + list(_items(additional_tech))),
            'frameworks': [t for t in map(_text, frameworks or []) if t],
            'maturity': _text(maturity),
            'org_name': _text(org_name),
            'structure': str(structure or '').strip(),
            'topics': list(topics or ()),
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
        facts['draft'] = str(content or '')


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


# ── The user's sector in the environment section ─────────────────────────────
# Any of these names the sector. The form's own label ("رعاية صحية",
# "بنوك/مالي") is rarely how a text writes it, and a finished strategy about
# "القطاع الصحي" used to be refused for not containing the label.
_SECTOR_WORDS = (
    (('صحي', 'health'), 'قطاع الرعاية الصحية', 'the healthcare sector',
     ('صحي', 'الصحة', 'مستشفى', 'مستشفيات', 'health', 'hospital')),
    (('بنوك', 'مالي', 'bank', 'financ'), 'القطاع المالي والمصرفي',
     'the banking and financial sector',
     ('بنوك', 'بنك', 'البنوك', 'القطاع المالي', 'المالية', 'مصرف',
      'bank', 'financial')),
    (('طاق', 'energy'), 'قطاع الطاقة', 'the energy sector',
     ('الطاقة', 'طاقة', 'كهرباء', 'النفط', 'energy', 'utilit')),
    (('اتصالات', 'telecom'), 'قطاع الاتصالات', 'the telecommunications sector',
     ('اتصالات', 'telecom')),
    (('تجزئة', 'retail'), 'قطاع التجزئة', 'the retail sector',
     ('تجزئة', 'التجارة الإلكترونية', 'retail', 'e-commerce')),
    (('تصنيع', 'manufactur'), 'قطاع التصنيع', 'the manufacturing sector',
     ('تصنيع', 'الصناعي', 'صناعي', 'المصنع', 'manufactur', 'industrial')),
    (('حكومي', 'government'), 'القطاع الحكومي', 'the government sector',
     ('حكومي', 'الجهات الحكومية', 'government', 'public sector')),
)


def _sector_row(sector):
    low = str(sector or '').strip().lower()
    for keys, ar, en, words in _SECTOR_WORDS:
        if low and any(k in low for k in keys):
            return ar, en, words
    return None


def sector_is_named(text, sector):
    """True when the text names the sector, in the form's words or its own."""
    sector = str(sector or '').strip()
    low = str(text or '').lower()
    if not sector or sector.lower() in low:
        return True
    row = _sector_row(sector)
    return bool(row and any(w in low for w in row[2]))


def name_sector(text, sector, lang, org_name=''):
    """Open the section with the user's sector when nothing in it says so."""
    text = str(text or '')
    if not text.strip() or sector_is_named(text, sector):
        return text
    row = _sector_row(sector)
    org = str(org_name or '').strip()
    if str(lang or '').startswith('ar'):
        who = org if org and org != 'The Organization' else 'المنظمة'
        where = row[0] if row else f'قطاع {str(sector).strip()}'
        line = f'تعمل {who} في {where}.'
    else:
        who = org if org and org != 'The Organization' else 'The organisation'
        where = row[1] if row else f'the {str(sector).strip()} sector'
        line = f'{who} operates in {where}.'
    lines = text.split('\n')
    at = next((i + 1 for i, ln in enumerate(lines)
               if ln.lstrip().startswith('#')), 0)
    return '\n'.join(lines[:at] + ['', line, ''] + lines[at:]).lstrip('\n')
