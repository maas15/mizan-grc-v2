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
    # that gap is the first row of the table already
    structure = '' if not profile.get('org_structure_is_none') else (
        '- غياب إدارة مختصة وهيكل حوكمة مسجّل فجوةً أولى (الأشهر 1-3): لا تكرره '
        'بأي اسم.\n' if ar else
        '- The missing department and governance structure is recorded as the '
        'first gap (months 1-3): do not repeat it under any name.\n')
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
- action هو العمل الرئيسي الذي يغلق الفجوة، في عشر كلمات على الأكثر.
- المنصب الشاغر يُغلق بتعيين شاغله الدائم لا المؤقت، ومن يتولاه مؤقتاً يُذكر في الوصف.
- months أول شهر وآخر شهر لذلك العمل بين 1 و24، مثل "2-5": الأشد أثراً أولاً، وبما يحتمله الحجم والميزانية. وآخر شهر هو الذي يبلغ فيه المؤشر مستهدفه: ما مستهدفه تطبيق في الوحدات كلها يمتد حتى تطبيقه فيها، لا حتى اعتماده. وما يعتمد على ناتج عمل آخر في القائمة يبدأ بعد آخر شهر لذلك العمل.
- after رقم الفجوة في قائمتك التي يحتاج هذا العمل إلى ناتجها المكتمل، مثل خطة تُبنى على تحليل، أو ربط بين أنظمة يلتزم بنموذج بيانات أو معيار مشترك. إن ضمّت القائمة تحليلاً أو تقييماً أو جرداً وعملاً يُبنى عليه، فالعمل يحتاج إليه ولو كان أشد إلحاحاً، وما لا يحتمل الانتظار يُذكر في الوصف إجراءً مؤقتاً. وعمل يتولاه أصحاب أدوار تُعيّن في فجوة أخرى، كتحديث سجل أو تطبيق منهجية في الوحدات، يحتاج إلى تلك الفجوة، ويكون التعيين من أول الأعمال. اكتب 0 إن لم يحتج.
- measure مؤشر واحد يثبت إغلاق الفجوة، ومستهدفه بعد نقطتين، مثل "نسبة كذا: 90%". المستهدف بوحدة المؤشر نفسه، ومما تبلغه منظمة بهذا النضج والحجم.
{structure}
أعد مصفوفة JSON فقط، بلا أي نص آخر:
[{{"name": "...", "description": "...", "priority": "critical|high|medium", "action": "...", "months": "2-5", "after": 0, "measure": "..."}}]"""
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
- action is the main work that closes the gap, in at most ten words.
- A vacant post is closed by appointing its permanent holder, not an interim one; who stands in until then is named in the description.
- months are the first and last month of that work between 1 and 24, such as "2-5": the most serious first, and no more at once than the size and budget allow. The last month is the one in which the measure reaches its target: work whose target is use in every unit lasts until it is used there, not until it is approved. Work that needs the output of other work in the list starts after the last month of that work.
- after is the number, in your list, of the gap whose finished output this work needs, such as a plan built on an analysis, or a link between systems that follows a shared data model or standard. When the list holds an analysis, assessment or inventory and work that is built on it, that work needs it even when it is more urgent; what cannot wait is named in the description as an interim measure. Work carried out by people whose roles another gap appoints, such as keeping a register or applying a method in the units, needs that gap, and the appointment is among the first work. Write 0 when it needs none.
- measure is the one indicator that proves the gap closed, with its target after a colon, such as "Share of X that are Y: 90%". The target is in the unit of the indicator, and one that an organisation of this maturity and size can reach.
{structure}
Return a JSON array only, with no other text:
[{{"name": "...", "description": "...", "priority": "critical|high|medium", "action": "...", "months": "2-5", "after": 0, "measure": "..."}}]"""


def parse(answer: Any) -> List[Dict[str, str]]:
    """The gaps in the answer; an empty list when it cannot be used."""
    text = str(answer or '')
    start, end = text.find('['), text.rfind(']')
    try:
        items = json.loads(text[start:end + 1]) if 0 <= start < end else []
    except ValueError:
        return []
    out, seen, needs, place = [], set(), {}, {}
    for number, item in enumerate(items if isinstance(items, list) else [], 1):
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
        gap = {'name': name, 'description': clean['description'],
               'priority': prio if prio in _PRIORITIES else 'high'}
        action = re.sub(r'\s+', ' ', str(item.get('action') or '')).replace(
            '|', '/').strip(' .،')
        months = re.match(r'^\s*(\d{1,2})\s*[-–]\s*(\d{1,2})\s*$',
                          str(item.get('months') or ''))
        if action and months:
            first, last = map(int, months.groups())
            if 1 <= first <= last <= 24:
                gap.update(action=action[:110], months=f'{first}-{last}')
                measure = re.sub(r'\s+', ' ', str(item.get('measure') or '')
                                 ).replace('|', '/').strip(' .،')
                if 8 <= len(measure) <= 160 and re.search(
                        r'[:：]\s*\S', measure):
                    gap['measure'] = measure
        _room_for_two(gap)
        out.append(gap)
        place[number] = gap
        after = re.match(r'\s*(\d+)\s*$', str(item.get('after') or ''))
        if after:
            needs[number] = int(after.group(1))
    built = _on_the_analysis(place)
    needs = {n: b for n, b in needs.items() if built.get(b) != n}
    for order in (needs, built, needs):
        _in_order(place, order)
    return out[:7] if len(out) >= 3 else []


_TWICE = re.compile(
    r'(?:مرتين|مرتان|اثنان|اثنتان|تمرينين|تمرينان|مراجعتين|مراجعتان|اختبارين|twice|two\b).*(?:سنوي|السنة|year|annual)'
    r'|(?:سنوي|السنة|year|annual).*(?:مرتين|مرتان|اثنان|اثنتان|تمرينين|تمرينان|مراجعتين|مراجعتان|اختبارين|twice|two\b)'
    r'|نصف سنوي|semi-?annual', re.I)


_HELD = re.compile(
    r'تقرير|تقارير|اجتماع|مراجع(?:ة|ات)|تمرين|تمارين|اختبار|تدقيق|جلس(?:ة|ات)'
    r'|report|meeting|review|exercise|\btests?\b|audit|session', re.I)
_A_YEAR = re.compile(r'سنوي|السنة|year|annual', re.I)
_TIMES = re.compile(
    r'[:：][^:：]*?(?<![\d.])(?:(?P<n>3|4|6|12|٣|٤|٦|١٢)(?![\d.٠-٩]|\s*[%٪])'
    r'|(?P<three>ثلاث|three)|(?P<four>أربع|four))', re.I)


def _in_a_year(measure: str) -> int:
    """How many reports, reviews or exercises a year the target counts."""
    if _TWICE.search(measure):
        return 2
    if not (_HELD.search(measure) and _A_YEAR.search(measure)) or '%' in measure or '٪' in measure:
        return 0
    times = _TIMES.search(measure)
    if not times:
        return 0
    return int(times.group('n') or (3 if times.group('three') else 4))


_IN_EVERY_UNIT = re.compile(
    r'نسبة\s+(?:ال)?(?:وحدات|إدارات|أقسام|مواقع|فروع|كليات|مصانع)(?!\w)'
    r'|(?:share|percentage|proportion|%)\s+of\s+(?:\w+\s+)?(?:units|departments|sites|branches|plants)\b', re.I)


_IN_USE = re.compile(r'طبق|تطبيق|أكملت|المكتمل|ملتزم|appl(?:y|ied)|us(?:e|ing)\b|complet|implement|adopt', re.I)


def _room_for_two(gap: Dict[str, str]) -> None:
    """Two reviews a year are not held in months 8-10, nor four quarterly
    reports in 8-11: they were dated there to close the gap in time. The work
    lasts until the last of them."""
    times = _in_a_year(gap['measure']) if 'measure' in gap else 0
    said = re.sub('[\u064b-\u0652]', '', gap.get('measure', ''))
    if _IN_EVERY_UNIT.search(said) and _IN_USE.search(said):
        # a method adopted in month 7 was due in 100% of the units that month,
        # and the roadmap applied it until month 12
        first, last = map(int, gap['months'].split('-'))
        if last - first < 5:
            gap['months'] = f'{min(first, 19)}-{min(first, 19) + 5}'
    if times:
        need = 12 - 12 // times
        first, last = map(int, gap['months'].split('-'))
        if last - first < need:
            gap['months'] = f'{min(first, 24 - need)}-{min(first, 24 - need) + need}'


_ANALYSIS = re.compile(
    r'تحليل\s+(?:الأثر|أثر|تأثير)|business impact analysis|\bBIA\b', re.I)
_PLAN = re.compile(
    r'خط(?:ة|ط)\s+(?:\S+\s+)?(?:ال)?(?:استمرارية|تعافي|بديلة)'
    r'|(?:continuity|recovery|contingency) (?:\w+ )?plans?', re.I)


def _on_the_analysis(place: Dict[int, Dict[str, str]]) -> Dict[int, int]:
    """Continuity plan -> the impact analysis it is built on. The model names
    one thing a plan waits for, and that was the manager to be appointed: the
    plan was dated 3-8 and the analysis 3-5."""
    first = next((n for n, g in place.items() if _ANALYSIS.search(g['name'])), None) \
        or next((n for n, g in place.items() if _ANALYSIS.search(g.get('action', ''))
                 and not _PLAN.search(g['name'] + ' ' + g.get('action', ''))), None)
    if first is None:
        return {}
    return {n: first for n, g in place.items() if n != first and _PLAN.search(
        g['name'] + ' ' + g.get('action', ''))}


def _in_order(place: Dict[int, Dict[str, str]], needs: Dict[int, int]) -> None:
    """Move work that needs the output of other work behind it. The model
    names what a plan is built on and still dates the two side by side."""
    def span(gap):
        return [int(x) for x in gap['months'].split('-')]

    for _round in range(len(needs)):
        moved = False
        for number, before in needs.items():
            gap, first = place.get(number), place.get(before)
            if number == before or not gap or not first or \
                    'months' not in gap or 'months' not in first:
                continue
            start, end = span(gap)
            ready = span(first)[1]
            # the last month is kept; two gaps that need each other stop here
            if start > ready or ready >= 24:
                continue
            gap['months'] = f'{ready + 1}-{min(24, end + ready + 1 - start)}'
            moved = True
        if not moved:
            break


_NO_STRUCTURE = re.compile(
    r'^(?:غياب|انعدام|عدم وجود|لا يوجد|الافتقار إلى)\s+(?:'
    r'(?:ال)?هيكل(?:ية)?\s+(?:ال)?(?:حوكم|تنظيم|إدار|مؤسس|رسم)'
    r'|(?:ال)?(?:إدارة|وحدة|جهة)\s+(?:ال)?(?:مختص|متخصص)'
    r'|مكتب\s+(?:حوكمة|إدارة البيانات|(?:ال)?تحول))'
    r'|^(?:no|absence of|lack of|missing)\s+(?:an?\s+)?'
    r'(?:(?:formal|dedicated|defined|clear|central|accountable)\s+)*'
    r'(?:[\w-]+\s+){0,3}?(?:governance (?:structure|body|office|function)'
    r'|department|(?:management|transformation) office)(?![\w-])', re.I)


def without_structure(gaps: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """The gaps without the missing department, which the table already has as
    its first row; the model repeats it in other words when told not to."""
    left = [g for g in gaps if not _NO_STRUCTURE.match(g['name'])]
    return left if len(left) >= 3 else gaps


def from_challenges(profile: Dict[str, Any], lang: str) -> List[Dict[str, str]]:
    """One gap per stated challenge, in the user's words."""
    return [{'name': c[:110], 'priority': 'high', 'description': (
        '(تحدٍّ ذكرته المنظمة: اكتب هنا في القسم 4 ما الناقص وأثره)' if lang == 'ar'
        else '(A challenge the organisation stated: in section 4 write here what '
             'is missing and its effect)')}
        for c in challenges_of(profile.get('challenges'))]


def lead_rule(domain: str, lang: str) -> str:
    """Who leads the work, where the model tends to name the wrong role: the
    data protection officer was given the whole data governance programme."""
    if domain != 'data':
        return ''
    return ('\nيقود حوكمة البيانات مدير مكتب إدارة البيانات (CDO). أما مسؤول حماية '
            'البيانات (DPO) فعمله حماية البيانات الشخصية وحدها، ولا يُسند إليه غيرها.\n'
            if lang == 'ar' else
            '\nData governance is led by the head of the data management office '
            '(CDO). The data protection officer (DPO) deals with the protection '
            'of personal data only; give that role no other work.\n')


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


_MEASURE_AR = (
    'والمؤشر المذكور لكل فجوة ومستهدفه معتمدان في الوثيقة كلها: اكتبهما كما هما '
    'في هدف الفجوة وفي جدول المؤشرات، ولا تضع للمؤشر نفسه مستهدفاً آخر. وصيغة الاحتساب تعطي النتيجة بوحدة المستهدف. ولا يبدأ '
    'قياس مؤشر قبل أن توجد بياناته.\n')
_MEASURE_EN = (
    'The indicator named for each gap and its target hold for the whole '
    'document: write both as they are in the objective for that gap and in the '
    'KPI table, and give the same indicator no other target. The formula gives its result in the unit of the target. An indicator is '
    'not measured before its data exists.\n')


def schedule_rule(gaps: Sequence[Dict[str, str]], lang: str,
                  structure: str = '') -> str:
    """One timetable for the sections, which are written side by side and
    otherwise date the same work differently. ``structure`` names the
    missing-department gap when it is the first row of the table."""
    ar = lang == 'ar'
    rows = []
    if structure:
        rows.append((structure, 'إنشاء الإدارة وتعيين مديرها وتشكيل لجنتها '
                     'التوجيهية' if ar else 'set up the department, appoint its '
                     'head and form its steering committee', '1-3',
                     'نسبة المناصب المعتمدة المشغولة: 100%' if ar else
                     'Share of approved positions filled: 100%'))
    rows += [(g['name'], g.get('action'), g.get('months'), g.get('measure'))
             for g in gaps]
    lines = [
        (f'- الفجوة {i} ({name}): {action} — الأشهر {months}' if ar else
         f'- Gap {i} ({name}): {action} — months {months}')
        + ('' if not measure else f' — المؤشر والمستهدف: {measure}' if ar else
           f' — indicator and target: {measure}')
        for i, (name, action, months, measure) in enumerate(rows, 1) if months]
    measured = any(m for _n, _a, months, m in rows if months)
    if len(lines) < 2:
        return ''
    return '\n' + (
        'المواعيد المعتمدة للوثيقة كلها:\n' if ar else
        'The timetable of the whole document:\n') + '\n'.join(lines) + (
        '\nالأشهر محسوبة من بداية البرنامج لا من بداية المرحلة: ضع كل عمل في '
        'المرحلة التي يبدأ فيها، وانقل أشهره كما هي دون إعادة حساب.'
        '\nهذه مواعيد العمل نفسه في الأهداف وأدلة المعالجة وخارطة الطريق '
        'والمؤشرات وعوامل النجاح والمخاطر: لا تكتب له موعداً آخر في أي قسم، ولا '
        'تنقل عبارة «المواعيد المعتمدة» إلى الوثيقة. وما يلزم قبل موعده يُكتب '
        'إجراءً مؤقتاً صريحاً، بمن يتولاه وشهر بدئه. ومراجعة العمل وقياسه يأتيان بعد انتهائه. ولا '
        'تُسند عملاً إلى دور قبل شهر تعيينه؛ سمِّ من يتولاه إلى ذلك الحين. ومن '
        'يتولى منصباً مؤقتاً ينتهي دوره بآخر شهر من فجوة ذلك المنصب، وما يبدأ بعده '
        'يُسند إلى شاغله الدائم. ومالك كل مؤشر دور تعيّنه الوثيقة أو تسند إليه عملاً.'
        '\nولكل فجوة مبادرة واحدة على الأقل في الركائز تنفّذ عملها المذكور. '
        'ويُكتب كل عمل في صف واحد من خارطة الطريق ولو امتد إلى المرحلة التالية. '
        'وأول اختبار لخطة أو إجراء يقع ضمن أشهر عمله، وما بعده يُكتب إعادة اختبار.\n'
        + (_MEASURE_AR if measured else '')
        if ar else
        '\nMonths count from the start of the programme, not of a phase: put '
        'each piece of work in the phase where it begins and copy its months '
        'as they are.'
        '\nThese dates hold for the same work in the objectives, remediation '
        'guides, roadmap, KPIs, success factors and risks: give it no other '
        'date in any section, and do not copy this list into the document. What '
        'is needed earlier is written as an interim measure, with who takes it and the month it starts. Review and '
        'measurement of the work come after it ends. Give no work to a role '
        'before the month it is appointed; name who carries it until then. '
        'An interim holder of a post stands down in the last month of the gap of '
        'that post; work that begins later belongs to the permanent holder. The '
        'owner of an indicator is a role this document appoints or gives work to.'
        '\nEach gap has at least one initiative in the pillars that does the '
        'work named for it. Each piece of work has one row in the roadmap, even '
        'when it runs into the next phase. The first test of a plan or procedure '
        'falls within the months of its own work; a later one is written as a '
        'repeat test.\n' + (_MEASURE_EN if measured else ''))
