"""The gaps a strategy is asked to close, taken from what the user entered.

The strategy prompt used to carry five fixed gaps per domain («غياب السياسات»,
"Policy Gap") as the findings about the organisation, whatever it had written
in the form. A short request now names its gaps first, so that the sections
written side by side deal with the same ones. When that request fails, the
challenges the user stated are the gaps; there is no ready-made list.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Sequence

_EMPTY = re.compile(
    r'^\s*(?:none(?: specified| stated)?|not specified|n/?a|غير محدد[ةه]?'
    r'|لا يوجد|-|—)?\s*[.،]?\s*$', re.I)
# names that would fit any organisation
_GENERIC = re.compile(
    r'^(?:غياب|ضعف|نقص|عدم وجود)\s+(?:ال)?(?:سياسات|توعية|مراقبة|تدريب|حوكمة'
    r'|إدارة المخاطر|خطة الاستمرارية)$'
    r'|^(?:policy|awareness|monitoring|continuity|training|governance'
    r'|risk management)(?: (?:&|and) \w+)? gap$', re.I)
# the «و» that joins an item to the one before it, not the first letter of a
# word such as «وثائق»
_AND = re.compile(
    r'^و(?=[\u0621-\u064a]{3})(?!ثائق|ثيق|حد|قت|سائل|سيل|ظائف|ظيف|صول|صف|جود|رق'
    r'|عي|ضع|ضوح|زن|كال|كيل|لاء|رش|سط|زار|صلات|فر|اجهة)')
_PRIORITIES = ('critical', 'high', 'medium')


def challenges_of(text: Any) -> List[str]:
    """The stated challenges, one per item."""
    text = str(text or '')
    if _EMPTY.match(text):
        return []
    parts = re.split(r'[\n;؛•]+|\.\s+|،\s*|,\s+(?:and\s+)?', text)
    out: List[str] = []
    for part in parts:
        part = re.sub(r'\s+', ' ', part).strip(' .،,؛-–—|')
        part = _AND.sub('', part.replace('|', '/'))
        if len(part) < 4:
            continue
        # «في العيادات، والمختبر»: a word or two belongs to the item before it
        if out and len(part.split()) < 3:
            out[-1] += ('، و' if re.search('[\u0600-\u06ff]', part) else ', ') + part
        else:
            out.append(part)
    return list(dict.fromkeys(out))[:8]


def request(profile: Dict[str, Any], domain: str, frameworks: str,
            lang: str, topics: Sequence = ()) -> str:
    """The prompt that asks for the gaps as JSON. ``topics`` are the subjects
    of the selected frameworks: ``[(name, [(arabic, english), ...]), ...]``."""
    ar = lang == 'ar'
    none = 'لم تُذكر' if ar else 'not stated'
    tech = ('، ' if ar else ', ').join(
        str(t) for t in profile.get('technologies') or []) or none
    stated = challenges_of(profile.get('challenges'))
    listed = '\n'.join(f'{i}. {c}' for i, c in enumerate(stated, 1)) or none
    subjects = '\n'.join(
        f"- {name}: {('، ' if ar else ', ').join(a if ar else e for a, e in items)}"
        for name, items in topics) or none
    if ar:
        return f"""حدد فجوات منظمة في مجال {domain} قبل كتابة استراتيجيتها.

المنظمة: {profile.get('org_name')} | القطاع: {profile.get('sector')} | الحجم: {profile.get('size')} | النضج: {profile.get('maturity_level')} | الهيكل: {profile.get('org_structure') or none} | الميزانية: {profile.get('budget') or none}
القائم لديها فعلاً: {tech}
الأطر التي اختارتها: {frameworks}
موضوعات هذه الأطر:
{subjects}
التحديات التي ذكرتها:
{listed}

اكتب من 5 إلى 7 فجوات:
- أولاً فجوة لكل تحدٍّ مذكور، باسم يصفه بكلمات المنظمة (الوحدة أو النظام أو العملية التي سمّتها).
- ثم ما يكمل العدد من موضوعات الأطر المختارة وحدها، حيث يدل عليه القطاع أو النضج أو الهيكل.
- لا تذكر إطاراً أو جهة تنظيمية غير المختارة. ولا تعدّ ما هو قائم لديها غائباً؛ يمكن أن تكون الفجوة في استخدامه أو تغطيته إن ذكرت ذلك.
- لا تخترع أرقاماً أو حوادث أو أنظمة لم تُذكر.
- الاسم جملة اسمية لا تزيد على 70 حرفاً. أسماء تصلح لأي منظمة مثل «غياب السياسات» أو «ضعف التوعية» مرفوضة.
- الوصف جملة واحدة: ما الناقص، وأين، وما أثره.

أعد مصفوفة JSON فقط، بلا أي نص آخر:
[{{"name": "...", "description": "...", "priority": "critical|high|medium"}}]"""
    return f"""Name the gaps of an organisation in {domain} before its strategy is written.

Organisation: {profile.get('org_name')} | Sector: {profile.get('sector')} | Size: {profile.get('size')} | Maturity: {profile.get('maturity_level')} | Structure: {profile.get('org_structure') or none} | Budget: {profile.get('budget') or none}
Already in place: {tech}
Frameworks it selected: {frameworks}
Subjects of these frameworks:
{subjects}
Challenges it stated:
{listed}

Write 5 to 7 gaps:
- First one gap for each stated challenge, named in the organisation's own words (the unit, system or process it mentioned).
- Then complete the number from the subjects of the selected frameworks only, where the sector, maturity or structure points to them.
- Name no framework or regulator that was not selected. Do not call something that is in place missing; the gap may be in its use or coverage if that was stated.
- Invent no figures, incidents or systems.
- The name is a noun phrase of at most 70 characters. Names that fit any organisation, such as "Policy Gap" or "Awareness Gap", are refused.
- The description is one sentence: what is missing, where, and its effect.

Return a JSON array only, with no other text:
[{{"name": "...", "description": "...", "priority": "critical|high|medium"}}]"""


def parse(answer: Any) -> List[Dict[str, str]]:
    """The gaps in the answer; an empty list when it cannot be used."""
    text = str(answer or '')
    start, end = text.find('['), text.rfind(']')
    try:
        items = json.loads(text[start:end + 1]) if 0 <= start < end else []
    except ValueError:
        return []
    out, seen = [], set()
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        clean = {k: re.sub(r'\s+', ' ', str(item.get(k) or '')).replace(
            '|', '/').strip() for k in ('name', 'description', 'priority')}
        name = clean['name'].strip(' .،')
        if (len(name) < 6 or len(clean['description']) < 15 or name in seen
                or _GENERIC.match(name)):
            continue
        seen.add(name)
        prio = clean['priority'].lower()
        out.append({'name': name, 'description': clean['description'],
                    'priority': prio if prio in _PRIORITIES else 'high'})
    return out[:7] if len(out) >= 3 else []


def from_challenges(profile: Dict[str, Any], lang: str) -> List[Dict[str, str]]:
    """One gap per stated challenge, in the user's words."""
    return [{'name': c[:110], 'priority': 'high', 'description': (
        '(تحدٍّ ذكرته المنظمة: اكتب هنا في القسم 4 ما الناقص وأثره)' if lang == 'ar'
        else '(A challenge the organisation stated: in section 4 write here what '
             'is missing and its effect)')}
        for c in challenges_of(profile.get('challenges'))]


def complete_rule(lang: str, frameworks: str, count: int) -> str:
    """What to do about the table when fewer than five gaps are known."""
    if count >= 5:
        return ''
    if lang == 'ar':
        return (f'أكمل الجدول في القسم 4 إلى خمس فجوات على الأقل من موضوعات '
                f'{frameworks} وحدها، بأسماء تصف حال هذه المنظمة (الوحدة أو '
                'النظام أو العملية). أسماء تصلح لأي منظمة مثل «غياب السياسات» '
                'أو «ضعف التوعية» مرفوضة.')
    return (f'Complete the table in section 4 to at least five gaps from the '
            f'subjects of {frameworks} only, with names that describe this '
            'organisation (the unit, system or process). Names that fit any '
            'organisation, such as "Policy Gap" or "Awareness Gap", are refused.')
