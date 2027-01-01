"""The board executive summary: a short paper of six sections, in the language
of the page, saved as it was written.

It used to go through the pipeline of the detailed strategy. The Arabic one
was written with the prompt of the detailed strategy and got English board
tables added to it, and neither language was saved. The prompt follows the
rules of the other documents: the user's frameworks only, no invented facts,
no ready-made rows.
"""
from __future__ import annotations

import re
from difflib import SequenceMatcher
from typing import Dict, Sequence

from release_engine_v3.plain_document import looks_cut_off, tidy
from release_engine_v3.supporting_prompts import numbered_sections
from release_engine_v3.written_strategy import _rows, _stems, months_in

KEYS = ('vision', 'pillars', 'gaps', 'roadmap', 'kpis', 'confidence')

HEADINGS = {
    'ar': ('الرؤية والقرار المطلوب من المجلس', 'الركائز الاستراتيجية الثلاث',
           'المخاطر الاستراتيجية والخيارات أمام المجلس',
           'خارطة التنفيذ خلال 24 شهراً', 'لوحة الأداء ومصفوفة المسؤوليات',
           'المخاطر على التنفيذ والتوصية'),
    'en': ('Vision and Decision Requested', 'Three Strategic Pillars',
           'Strategic Risks and Options for the Board',
           '24-Month Implementation Roadmap',
           'Performance Dashboard and Accountability',
           'Execution Risks and Recommendation'),
}
# section -> (words of a table's header, least number of rows)
_NEEDED = {
    'ar': {'vision': (('الهدف', 3),), 'pillars': (('المبادرة', 6),),
           'gaps': (('الأثر على الأعمال', 3), ('الخيار', 2)),
           'roadmap': (('النشاط', 5),),
           'kpis': (('الوضع الحالي', 4), ('مسار العمل', 3)),
           'confidence': (('الخطر', 3),)},
    'en': {'vision': (('objective', 3),), 'pillars': (('initiative', 6),),
           'gaps': (('business impact', 3), ('option', 2)),
           'roadmap': (('activity', 5),),
           'kpis': (('current state', 4), ('workstream', 3)),
           'confidence': (('risk', 3),)},
}
_MODE = {
    'ar': {'drafting': 'مسودة موجزة: جملتان لكل فقرة.',
           'consulting': 'ورقة استشارية: اشرح في كل قسم القرار الذي يترتب عليه وما يخسره المجلس إن تأخر.',
           'assurance': 'ورقة قابلة للتدقيق: اذكر في كل قسم الافتراض الذي يقوم عليه وما لم يتوفر عليه دليل.'},
    'en': {'drafting': 'A concise draft: two sentences to a paragraph.',
           'consulting': 'An advisory paper: say in each section which decision follows from it and what a delay costs.',
           'assurance': 'An auditable paper: state in each section the assumption it rests on and what is not yet evidenced.'},
}


def lang_of(lang: object) -> str:
    return 'ar' if str(lang or '').startswith('ar') else 'en'


def title(domain_label: str, lang: str) -> str:
    return (f'ملخص مجلس الإدارة: {domain_label}' if lang_of(lang) == 'ar'
            else f'Board Executive Summary: {domain_label}')


def prompt(lang: str, *, domain: str, profile: str, gaps: str,
           frameworks: Sequence[str], mode: str = 'drafting') -> str:
    code = lang_of(lang)
    h = HEADINGS[code]
    how = _MODE[code].get(mode, _MODE[code]['drafting'])
    if code == 'ar':
        fw = '، '.join(frameworks) or 'لم يختر المستخدم إطاراً'
        return f"""اكتب «ملخص مجلس الإدارة» في مجال {domain}، بالعربية الفصحى، لأعضاء مجلس الإدارة لا للفريق التقني.

{profile}

الفجوات المشخّصة (اجمع المتقارب منها في محاور، ولا تكررها واحدة واحدة):
| # | الفجوة | الوصف | الأولوية | الحالة |
|---|---|---|---|---|
{gaps}

الأطر المختارة: {fw}

القواعد:
- اذكر الأطر المختارة وحدها، ولا تذكر أي إطار أو جهة تنظيمية أخرى ولا رقم بند لست متأكداً منه.
- لا تخترع أرقاماً أو وقائع عن المنظمة. ما لم يُذكر أعلاه اكتبه «غير مقاس حالياً» أو «يحتاج إلى تأكيد الإدارة».
- كل صف خاص بهذه المنظمة وبالفجوات أعلاه، ولا خلايا فارغة.
- لا خطوات تقنية ولا أسماء منتجات.
- مستويات النضج: 1 ابتدائي، 2 تطويري، 3 محدد، 4 مُدار، 5 محسّن. إن ذكرت مستوى فباسمه ورقمه هنا.
- سمِّ الفجوة بكلماتها لا برقمها: لا يرى المجلس جدول الفجوات أعلاه.
- المستهدف نفسه للمؤشر نفسه وللشهر نفسه في الأهداف ولوحة الأداء وخارطة التنفيذ. وعدد التقارير أو الاجتماعات واحد فيها كلها، وتتسع له أشهر رفعها.
- في كل صف من مصفوفة المسؤوليات خلية A واحدة، ومعها R واحدة على الأقل. ومن ينفذ العمل فيها هو نفسه مالكه التنفيذي في الخارطة.
- كل خطر قائم الآن يُوصف بأنه حرج أو لا يحتمل التأجيل، ولا يكتمل علاجه في الشهر الأول، له إجراء مؤقت فوري يخصه في القرار المطلوب والتوصية: ما الذي يُعلَّق أو يُقيَّد من يوم الاعتماد، ومن يتولاه، وإلى أي شهر.
- موعد واحد لكل عمل في الأقسام كلها. لا تُسند عملاً إلى دور لم يُعيَّن بعد قبل شهر تعيينه؛ اذكر من يتولاه إلى ذلك الحين.
- {how}

اكتب الأقسام الستة التالية بعناوينها وترتيبها، ولا تكتب شيئاً قبلها أو بعدها، ولا تنسخ التعليمات التي بين القوسين:

## 1. {h[0]}

**الرؤية:** (فقرة: أين ستكون المنظمة بعد 24 شهراً)

**القرار المطلوب من المجلس:** (فقرة: ما الذي يُطلب اعتماده الآن، ولماذا، ومنه الخيار الموصى به من القسم 3 باسمه وبمستوى استثماره نفسه)

### الأهداف الاستراتيجية

| # | الهدف الاستراتيجي | المستهدف القابل للقياس | المبرر | الإطار الزمني |
|---|---|---|---|---|
(4 إلى 6 صفوف)

## 2. {h[1]}

(ثلاث ركائز فقط. لكل ركيزة عنوان «### الركيزة 1: اسمها» ثم جملتان عن نتيجتها ثم جدول من صفين إلى 3 صفوف)

| # | المبادرة | الفجوات التي تعالجها | النتيجة التي يراها المجلس |
|---|---|---|---|

## 3. {h[2]}

### المخاطر الاستراتيجية

| # | مجال الخطر | الأثر على الأعمال | الالتزام التنظيمي المتأثر | الأولوية |
|---|---|---|---|---|
(4 إلى 6 صفوف)

### الخيارات أمام المجلس

| الخيار | النهج | المدة | مستوى الاستثمار | ما يترتب على اختياره |
|---|---|---|---|---|
(3 خيارات مختلفة فعلاً، كل منها مبني على فجوات هذه المنظمة)

## 4. {h[3]}

| # | المرحلة | النشاط | المالك التنفيذي | المدة | ما يراجعه المجلس |
|---|---|---|---|---|---|
(6 إلى 9 صفوف موزعة على ثلاث مراحل: 0-6 أشهر، 6-18 شهراً، 18-24 شهراً)

## 5. {h[4]}

### لوحة الأداء

| # | المؤشر | الوضع الحالي | المستهدف بعد 12 شهراً | المستهدف بعد 24 شهراً | دورية الرفع |
|---|---|---|---|---|---|
(5 صفوف)

### مصفوفة المسؤوليات (RACI)

| مسار العمل | مجلس الإدارة | الإدارة التنفيذية | قائد المجال | المالية | الشؤون القانونية والامتثال |
|---|---|---|---|---|---|
(4 إلى 5 صفوف بمسارات عمل هذه الوثيقة، والخلايا A أو R أو C أو I)

## 6. {h[5]}

### المخاطر على التنفيذ

| # | الخطر | الأثر على المجلس | الاحتمالية | الاستجابة على مستوى المجلس |
|---|---|---|---|---|
(4 صفوف)

**التوصية:** (فقرة: الخيار الموصى به من القسم 3 باسمه وسبب ترجيحه، وعليه بُنيت الخارطة، ثم القرار الواحد الذي يبدأ التنفيذ، ومن يتولاه، وخلال أي مدة)
"""
    fw = ', '.join(frameworks) or 'the user selected none'
    return f"""Write a "Board Executive Summary" for {domain}, in English, for the members of the board and not for the technical team.

{profile}

DIAGNOSED GAPS (group the related ones into themes; do not repeat them one by one):
| # | Gap | Description | Priority | Status |
|---|---|---|---|---|
{gaps}

Selected frameworks: {fw}

Rules:
- Name the selected frameworks only. Name no other framework or regulator, and no clause number you are not certain of.
- Invent no figures or facts about the organisation. Where nothing above says it, write "Not measured yet" or "To be confirmed by management".
- Every row is specific to this organisation and to the gaps above. No empty cells.
- No technical steps and no product names.
- Maturity levels: 1 Initial, 2 Developing, 3 Defined, 4 Managed, 5 Optimized. A level you mention has its name and number from here.
- Name a gap in words, never by its number: the board does not see the table of gaps above.
- The same indicator has the same target for the same month in the objectives, the dashboard and the roadmap.
- Every row of the RACI table has exactly one A and at least one R, and the one who does the work there is its executive owner in the roadmap.
- Every risk that exists now and is called critical or urgent, and whose full treatment is not finished in the first month, has an immediate interim measure of its own in the decision requested and the recommendation: what is suspended or restricted from the day of approval, who does it, and until which month.
- One date for the same work in every section. Give no work to a role before the month it is appointed; name who carries it until then.
- {how}

Write these six sections with their headings and in this order, nothing before or after them, and do not copy the instructions in brackets:

## 1. {h[0]}

**Vision:** (one paragraph: where the organisation stands in 24 months)

**Decision requested:** (one paragraph: what the board is asked to approve now, and why, with the option of section 3 that is recommended, by its name and with the same level of investment)

### Strategic Objectives

| # | Objective | Target Metric | Justification | Timeframe |
|---|---|---|---|---|
(4 to 6 rows)

## 2. {h[1]}

(exactly three pillars. Each has the heading "### Pillar 1: its name", two sentences on its outcome, then a table of 2 to 3 rows)

| # | Initiative | Gaps Addressed | Outcome the Board Will See |
|---|---|---|---|

## 3. {h[2]}

### Strategic Risks

| # | Risk Area | Business Impact | Obligation Affected | Priority |
|---|---|---|---|---|
(4 to 6 rows)

### Options for the Board

| Option | Approach | Duration | Investment Level | Consequence of Choosing It |
|---|---|---|---|---|
(3 genuinely different options, each built on this organisation's gaps)

## 4. {h[3]}

| # | Phase | Activity | Executive Owner | Duration | What the Board Reviews |
|---|---|---|---|---|---|
(6 to 9 rows over three phases: months 0-6, 6-18, 18-24)

## 5. {h[4]}

### Performance Dashboard

| # | Indicator | Current State | 12-Month Target | 24-Month Target | Reporting |
|---|---|---|---|---|---|
(5 rows)

### Accountability (RACI)

| Workstream | Board | Executive Management | Domain Lead | Finance | Legal and Compliance |
|---|---|---|---|---|---|
(4 to 5 rows with the workstreams of this paper; cells are A, R, C or I)

## 6. {h[5]}

### Execution Risks

| # | Risk | Board Impact | Likelihood | Board-Level Response |
|---|---|---|---|---|
(4 rows)

**Recommendation:** (one paragraph: the option of section 3 that is recommended, by its name and with the reason, which is the one the roadmap follows; then the one decision that starts the work, who carries it, and by when)
"""


def split(text: str) -> Dict[str, str]:
    """Section key -> its text, tidied."""
    found = numbered_sections(text)
    out = {}
    for n, key in enumerate(KEYS, 1):
        body = tidy(found.get(n) or '').strip()
        if body:
            out[key] = body
    return out


def problems(sections: Dict[str, str], lang: str) -> Dict[str, str]:
    """Section -> why it cannot be used as written."""
    code, out = lang_of(lang), {}
    for key in KEYS:
        body = str(sections.get(key) or '')
        letters = len(re.findall(r'[A-Za-z\u0600-\u06FF]', body)) or 1
        arabic = len(re.findall(r'[\u0600-\u06FF]', body)) / letters
        if len(body) < 150:
            out[key] = 'missing'
        elif looks_cut_off(body):
            out[key] = 'cut off'
        elif (arabic < .6) if code == 'ar' else (arabic > .05):
            out[key] = 'not in the language of the document'
        else:
            for words, least in _NEEDED[code].get(key, ()):
                n = _rows(body, words)
                if n < least:
                    out[key] = f'table "{words}" has {n} of {least} rows'
                    break
    return out


def section_prompt(base: str, number: int, why: str, lang: str) -> str:
    if lang_of(lang) == 'ar':
        return (f'{base}\n\nالمطلوب الآن: القسم {number} وحده، كاملاً بعنوانه وجداوله. '
                f'لم تصلح إجابة سابقة له ({why}).')
    return (f'{base}\n\nNOW: write only section {number}, complete with its '
            f'heading and tables. An earlier answer could not be used ({why}).')


def align_prompt(sections: Dict[str, str], lang: str) -> str:
    """Ask for sections 1, 5 and 6 again, in agreement with the roadmap.

    The paper is written from top to bottom: the objectives promise a month and
    a target before the roadmap and the dashboard exist, and the rule against
    it in the first prompt was not enough."""
    paper = '\n\n'.join(sections[k] for k in (
        'vision', 'roadmap', 'kpis', 'confidence'))
    option, risks = _recommended(sections), _critical(sections)
    ar = lang_of(lang) == 'ar'
    told = ''
    if option:
        told += (f'\n- اسم الخيار الموصى به ومدته واستثماره من القسم 3، يُكتب بلفظه في القسمين 1 و6: '
                 f'{option}.' if ar else
                 '\n- The recommended option with its duration and investment in section 3, written in '
                 f'these words in sections 1 and 6: {option}.')
    if risks:
        listed = '\n'.join(f'  {n}. {r}' for n, r in enumerate(risks, 1))
        told += ('\n- هذه مخاطر القسم 3 الحرجة القائمة الآن. لكل واحد منها، لا لأولها وحده، إجراء مؤقت '
                 'يخصه في القرار المطلوب وفي التوصية: ما الذي يُفعل أو يُعلَّق من يوم الاعتماد، ومن '
                 'يتولاه ممن يشغلون مناصبهم اليوم، وإلى أي شهر. ولا يُكتب أن عملاً منها لا يبدأ قبل '
                 f'التعيينات:\n{listed}' if ar else
                 '\n- These are the critical risks of section 3 that exist now. Each of them, not only '
                 'the first, has an interim measure of its own in the decision requested and in the '
                 'recommendation: what is done or suspended from the day of approval, who does it among '
                 'those already in post, and until which month. Do not write that this work waits for '
                 f'the appointments:\n{listed}')
    if ar:
        return f"""هذه أربعة أقسام من ملخص مجلس الإدارة نفسه:

{paper}

راجعها معاً، ثم أعد كتابة الأقسام 1 و5 و6 كاملة بعناوينها وجداولها وأرقامها ولغتها، ولا تكتب القسم 4 ولا شرحاً لما غيّرته أو لطريقة ملء الجداول. غيّر ما يتعارض وحده:
- الخارطة هي المرجع في المواعيد: الإطار الزمني لكل هدف هو الشهر الذي ينتهي فيه عمله في الخارطة.
- إن حدد هدف مستهدفاً لشهر، فاللوحة تحمل المستهدف نفسه للشهر نفسه: ما مستهدفه 95% في الشهر 12 يُكتب 95% في عمود 12 شهراً، ولا يقل عنه في عمود 24 شهراً.
- إن انتهى الهدف بعد الشهر 12، فمستهدفه في عمود 24 شهراً، ويحمل عمود 12 شهراً مستهدفاً مرحلياً أدنى منه أو «خط أساس مقاس»، لا المستهدف النهائي ولا صفراً ولا عبارة مثل «قيد التنفيذ». وما ينتهي في الشهر 12 أو قبله يحمل مستهدفه في العمودين.
- كل مهلة في القسم 6، في الاستجابات والتوصية، توافق موعد العمل نفسه في الخارطة: عمل ينتهي في الشهر 6 لا يُطلب إكماله خلال 90 يوماً. وما يُطلب قبله يُسمى إجراءً مؤقتاً يختلف عن العمل الكامل.
- كل خطر قائم الآن يُوصف بأنه حرج أو لا يحتمل التأجيل، ولا يكتمل علاجه في الشهر الأول، له إجراء مؤقت فوري يخصه في القرار المطلوب والتوصية: ما الذي يُعلَّق أو يُقيَّد من يوم الاعتماد، ومن يتولاه، وإلى أي شهر.
- عدد التقارير أو الاجتماعات في هدف أو مؤشر لا يزيد على ما ترفعه الخارطة أو تعقده حتى ذلك الشهر: إن رفعت «أول تقريرين» فالمستهدف تقريران لا أربعة. وهدف رفع التقارير ينتهي بانتهاء نشاط رفعها، لا باعتماد قالبها.
- الخيار الموصى به ومستوى استثماره يبقيان كما وردا في القسمين 1 و6.
- الوضع الحالي لا يُكتب رقماً إلا إن ذُكر في الأقسام أعلاه أنه مقاس، ويُكتب بالوحدة التي ورد بها دون تحويل.
- كل صف في مصفوفة المسؤوليات فيه A واحدة، ومعها R واحدة على الأقل، وR لعمود مالك العمل في الخارطة.{told}"""
    return f"""These are four sections of one board summary:

{paper}

Read them together, then write sections 1, 5 and 6 again, complete with their headings, numbers and tables and in the same language. Do not write section 4 or explain what you changed or how the tables are filled. Change only what conflicts:
- The roadmap decides the dates: the timeframe of an objective is the month its work ends in the roadmap.
- When an objective sets a target for a month, the dashboard has the same target for that month: 95% by month 12 is 95% in the 12-month column, and no less in the 24-month column.
- When an objective ends after month 12, its target stands in the 24-month column, and the 12-month column has a lower interim target or "Measured baseline", not the final target, zero or words such as "In progress". What ends in month 12 or before has its target in both columns.
- Every deadline in section 6, in the responses and the recommendation, agrees with the date of the same work in the roadmap: work that ends in month 6 is not asked for within 90 days. What is wanted sooner is named as an interim measure that differs from the full work.
- Every risk that exists now and is called critical or urgent, and whose full treatment is not finished in the first month, has an immediate interim measure of its own in the decision requested and the recommendation: what is suspended or restricted from the day of approval, who does it, and until which month.
- The number of reports or meetings in an objective or indicator is no more than the roadmap delivers by that month: when it delivers "the first two reports" the target is two, not four. An objective of reporting ends with the activity that sends the reports, not with the approval of their template.
- The option recommended and its level of investment stay as sections 1 and 6 name them.
- The current state is a figure only where the sections above say it was measured, in the unit they give it in and not converted.
- Every row of the RACI table has exactly one A and at least one R, and the R stands in the column of the owner of the work in the roadmap.{told}"""


def _recommended(sections: Dict[str, str]) -> str:
    """«الخيار الثاني: اسمه، 24 شهراً، 2 – 3 ملايين ريال» from the table."""
    for line in str(sections.get('gaps') or '').split('\n'):
        cells = [c.strip(' *') for c in line.strip().strip('|').split('|')]
        if line.lstrip().startswith('|') and len(cells) == 5 and re.search(
                r'\(\W*(?:الخيار )?(?:(?:ال)?موصى|recommended)', cells[0], re.I):
            ar = re.search('[\u0600-\u06ff]', cells[0])
            name = re.sub(r'[\s*_]*\(\W*(?:الخيار )?(?:(?:ال)?موصى|recommended)[^)]*\)[\s*_]*', '',
                          cells[0], flags=re.I).strip()
            if not re.match(r'الخيار|option', name, re.I):
                name = ('الخيار ' if ar else 'Option ') + name
            return ('، ' if ar else ', ').join((name, cells[2], cells[3]))
    return ''


def _critical(sections: Dict[str, str]) -> list:
    """The risks of section 3 that are called critical or urgent."""
    return [c[1] for _n, c in _table(sections.get('gaps'), 5)
            if re.search(r'حرج|لا [يت]حتمل|critical|urgent', c[4], re.I)]


def _parted(body: str):
    """A section up to its last table row, and what comes after it."""
    lines = str(body or '').rstrip().split('\n')
    last = max((i for i, x in enumerate(lines) if x.lstrip().startswith('|')),
               default=len(lines) - 1)
    return '\n'.join(lines[:last + 1]), '\n'.join(lines[last + 1:]).strip()


def aligned(sections: Dict[str, str], answer: str, lang: str) -> Dict[str, str]:
    """``sections`` with the rewritten ones that are usable.

    What followed the last table stays as it was first written: the model adds
    a list of its corrections there, told not to, and the board would read it."""
    got = split(answer)
    for key in ('vision', 'kpis'):
        if got.get(key):
            after = _parted(sections[key])[1]
            got[key] = _parted(got[key])[0] + (f'\n\n{after}' if after else '')
    if got.get('kpis'):
        # and explains above the table how it filled the columns
        before = set(sections['kpis'].split('\n'))
        got['kpis'] = re.sub(r'\n{3,}', '\n\n', '\n'.join(
            x for x in got['kpis'].split('\n')
            if x in before or not x.strip() or x.lstrip()[:1] in '#|'))
    if got.get('confidence'):
        table, after = _parted(got['confidence'])
        advice = re.search(r'(?ms)^\W*(?:التوصية|Recommendation)\b.*', after)
        # up to a rule or a list of corrections
        text = re.split(r'(?mi)^\s*-{3,}\s*$|^\W*(?:ملاحظات|ما تم تعديله|التعديلات'
                        r'|notes?\b|corrections?\b|changes?\b)',
                        advice.group() if advice else '')[0].strip()
        got['confidence'] = f'{table}\n\n{text}' if len(text) > 40 else ''
    out = dict(sections)
    for key in ('vision', 'kpis', 'confidence'):
        if got.get(key) and key not in problems(
                dict(out, **{key: got[key]}), lang):
            out[key] = got[key]
    return out


def with_a_doer(body: str) -> str:
    """A RACI row with nobody responsible or nobody accountable: the one who is
    named has both."""
    out = []
    for line in str(body or '').split('\n'):
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        marks = [c.upper() for c in cells[1:]]
        if (line.strip().startswith('|') and len(marks) > 2
                and all(m in ('A', 'R', 'C', 'I') for m in marks)
                and marks.count('A') == 1 and 'R' not in marks):
            cells[1 + marks.index('A')] = 'A/R'
            line = '| ' + ' | '.join(cells) + ' |'
        elif (line.strip().startswith('|') and len(marks) > 2
                and all(m in ('R', 'C', 'I') for m in marks) and 'R' in marks):
            cells[1 + marks.index('R')] = 'A/R'
            line = '| ' + ' | '.join(cells) + ' |'
        out.append(line)
    return '\n'.join(out)


_WEEKS = ((14, r'أسبوع(?:ين|ان)', 'أسبوعان'), (14, r'two weeks', 'two weeks'),
          (7, r'(?<!\S)أسبوع(?!\S)', 'أسبوع'), (7, r'(?:one|a) week', 'one week'))


def as_told(sections: Dict[str, str], challenges: object) -> Dict[str, str]:
    """«أسبوعين» of the user came back as «14 يوم عمل», which is nearly three
    weeks: a period of whole weeks is given in the user's own word."""
    said, out = str(challenges or ''), dict(sections)
    for days, word, name in _WEEKS:
        if not re.search(word, said, re.I) or re.search(rf'(?<!\d){days}(?!\d)', said):
            continue
        # with or without the user's word after it in brackets
        wrong = re.compile(
            rf'(?<!\d){days}\s*(?:(?:يوم|أيام)\s*عمل|(?:working|business) days)'
            rf'(?:\s*\((?:{word})\))?', re.I)
        out = {k: wrong.sub(name, v) for k, v in out.items()}
    return out


_PLACES = (('الأول', '1', 'أ', 'A', 'one'), ('الثاني', '2', 'ب', 'B', 'two'),
           ('الثالث', '3', 'ج', 'C', 'three'), ('الرابع', '4', 'د', 'D', 'four'))
_OPTION = re.compile(
    r'^\W*(?:(?:الخيار|Option)\s+)?(?P<no>' + '|'.join(
        w for place in _PLACES for w in place)
    + r')\s*[:：.)–—-]\s*(?P<name>[^|]+)$', re.I)


def one_option(sections: Dict[str, str]) -> Dict[str, str]:
    """The decision and the recommendation call an option by the name it has in
    the table: the board was asked for «بناء الحوكمة» and advised to take
    «الإصلاح الموجَّه», both «الخيار الثاني»."""
    names = {}
    for line in str(sections.get('gaps') or '').split('\n'):
        cells = line.strip().strip('|').split('|') if line.lstrip().startswith('|') else []
        m = _OPTION.match(cells[0].strip(' *')) if len(cells) == 5 else None
        if m:
            place = next(i for i, p in enumerate(_PLACES)
                         if m.group('no').lower() in [w.lower() for w in p])
            names[place] = re.sub(
                r'[\s*_]*\(\W*(?:الخيار )?(?:(?:ال)?موصى|recommended)[^)]*\)[\s*_]*', '',
                m.group('name'), flags=re.I).strip(' *_«»"')
    out = dict(sections)
    for key in ('vision', 'roadmap', 'confidence'):
        text = str(out.get(key) or '')
        for place, name in names.items():
            head = (r'(?<!\w)((?:الخيار|Option)\s+(?:' + '|'.join(_PLACES[place]) + r'))(?!\w)')

            def named(m, name=name):
                # without bold or quotation marks the sentence may run on
                if not m.group(4).strip(' ،,.؛;(') and len(m.group(3).split()) > 5:
                    return m.group()
                return m.group(1) + m.group(2) + name + m.group(4)
            # in quotation marks, or after a colon up to the end of the bold
            # words, a comma or a full stop
            text = re.sub(rf'(?i){head}(\W{{0,6}}?[«"“])([^«»"“”|\n]{{4,120}})([»"”])',
                          named, text)
            text = re.sub(rf'(?i){head}(\*{{0,2}}\s*[:：]\s*\*{{0,2}}\s*)(?!\s*{re.escape(name)})'
                          r'([^\W\d][^«»"“”|*\n،,.؛;:()]{3,70})(\*\*|[،,.؛;(]|$)',
                          named, text, flags=re.M)
            # «الخيار الثاني — التحوّل المرحلي خلال 24 شهراً باستثمار …»
            text = re.sub(rf'(?i){head}(\*{{0,2}}\s+[—–-]\s+\*{{0,2}})(?!\s*{re.escape(name)})'
                          # a reason or a remark is not a name
                          r'(?!(?:و?هو|و?هي|ل?أن|لأنه|لأنها|لكونه|الذي|التي|أي|مع|إذ|بما|دون|و?ذلك'
                          r'|which|that|because|since|as|it|with|the one)\b)'
                          r'([^\W\d][^«»"“”|*\n،,.؛;:()—–]{3,80}?)(\*\*|\s+(?:خلال|على مدى|بمدة|لمدة|باستثمار'
                          r'|بميزانية|over|with an?|at an?|for)\s|\s+[—–]\s|[،,.؛;(]|$)', named, text, flags=re.M)
        # «مسؤولة اسمياً» says that the duty is in name only
        text = re.sub(r'(المسؤولية) الاسمية', r'\1', text)
        text = re.sub(r'((?:مسؤول|تدير|يدير|تتولى|يتولى)[^\s|]*) اسمياً', r'\1', text)
        if text:
            out[key] = text
    return out


def _table(body: str, columns: int):
    """(line number, cells) of the counted rows with that many columns."""
    for n, line in enumerate(str(body or '').split('\n')):
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        if line.lstrip().startswith('|') and len(cells) == columns and cells[0].isdigit():
            yield n, cells


def _initiatives(sections: Dict[str, str]) -> Dict[int, str]:
    """The initiatives of the pillars, counted on from the last objective."""
    first = max((int(c[0]) for _n, c in _table(sections.get('vision'), 5)), default=0) + 1
    return {n: f'{c[1]} ({c[3]})' for n, (_line, c) in enumerate(
        _table(sections.get('pillars'), 4), first)}


def cover_prompt(sections: Dict[str, str], lang: str) -> str:
    """Ask which roadmap activity completes each objective.

    A university was promised that no message leaves unencrypted by month 9,
    and no activity in its roadmap put the encryption in place."""
    paper = f"{sections['vision']}\n\n{sections['roadmap']}"
    signs = '\n'.join(f'{c[0]}. {c[1]}: {c[4]}' for _n, c in _table(sections.get('kpis'), 6))
    # one list with one count: two tables that both begin at 1 were mixed up
    works = '\n'.join([f'{int(c[0])}. {c[1]} ({c[2]})' for _n, c in _table(sections['vision'], 5)]
                      + [f'{n}. {w}' for n, w in _initiatives(sections).items()])
    aims = len(list(_table(sections['vision'], 5)))
    if lang_of(lang) == 'ar':
        return f"""هذان قسما الأهداف وخارطة التنفيذ من ملخص مجلس الإدارة نفسه:

{paper}

لكل هدف في جدول الأهداف: ما آخر نشاط في الخارطة يكتمل به كل ما ورد في اسم الهدف ومستهدفه، ولو في شهر غير شهر الهدف؟ إن كان جزء من الهدف لا ينفذه أي نشاط، فاكتب 0، واكتب في بقية الأعمدة العمل نفسه الذي ينفذ ذلك الجزء، لا التحقق منه ولا قياسه ولا إعداد تقرير عنه: مالكه دور ورد أعلاه وعُيّن قبل بدء العمل، وشهره هو شهر الهدف. وتعليق العمل مؤقتاً ليس تنفيذاً لحله الدائم، وإنشاء جهة أو تعيين شاغليها ليس اعتماداً لميثاق أو سياسة. وما ينفذه نشاط قائم، ولو بصياغة أخرى أو في شهر آخر، ليس ناقصاً. وإن لم ينقص شيء فاكتب رقم ذلك النشاط، ثم «-» في الأعمدة الخمسة بعده؛ ولا يُترك رقم النشاط فارغاً أبداً.
وهذه قائمة الأعمال بأرقامها: أولها الأهداف وعددها {aims}، وتليها مبادرات الركائز، ومع كل منها النتيجة التي وُعد بها المجلس. أجب عن كل عمل برقمه في هذه القائمة وحدها، والمبادرة كأنها هدف: حظر قناة قديمة لا يُنشئ البديل عنها، فإن كان في اسم المبادرة عمل كهذا لا ينفذه أي نشاط فهو ناقص. وشهر العمل الناقص هو الشهر الوارد في نتيجتها، وإلا فشهر الهدف الذي تخدمه:
{works}

| رقم الهدف | رقم النشاط | رقم المرحلة | النشاط الناقص | المالك التنفيذي | الشهر | ما يراجعه المجلس |
|---|---|---|---|---|---|---|

ثم لكل مؤشر من مؤشرات لوحة الأداء التالية، ومعه مستهدفه النهائي: ما آخر نشاط في الخارطة يبلغ به مستهدفه؟ واكتب 0 إن لم يوجد.
{signs}

| رقم المؤشر | رقم النشاط |
|---|---|

أجب بالجدولين وحدهما، بصف واحد لكل هدف ولكل مبادرة ولكل مؤشر، والأرقام بالأرقام لا بالحروف."""
    return f"""These are the objectives and the roadmap of one board summary:

{paper}

For each objective in the table: which is the last activity of the roadmap with which everything in its name and target is complete, even in another month than the objective's? When no activity carries out a part of the objective, write 0, and in the other columns the very work that carries out that part, not a check, measurement or report of it: its owner is a role named above and appointed before the work begins, and its month is the month of the objective. Suspending something for the time being is not its lasting solution, and setting up an office or filling its posts does not adopt a charter or a policy. What an activity already does, in other words or in another month, is not missing. When nothing is missing write the number of that activity, then "-" in the five columns after it; the activity number is never left out.
This is the list of the work with its numbers: first the {aims} objectives, then the initiatives of the pillars, each with the result the board was promised. Answer for each by its number in this list only, an initiative as if it were an objective: banning an old channel does not build the one that replaces it, so when the name of an initiative holds such work and no activity does it, it is missing. The month of missing work is the one its result names, or else that of the objective it serves:
{works}

| Objective no. | Activity no. | Phase no. | Missing activity | Executive owner | Month | What the board reviews |
|---|---|---|---|---|---|---|

Then for each of these indicators of the dashboard, given with its final target: which is the last activity of the roadmap with which it reaches the target? Write 0 when there is none.
{signs}

| Indicator no. | Activity no. |
|---|---|

Answer with the two tables only, one row per objective, per initiative and per indicator, numbers in figures."""


_PAPERS = re.compile(
    r'(?<!\w)(?:ال)?(?P<ar>ميثاق|سياس(?=ة|ات)|لائحة)|\b(?P<en>charter|polic(?=y|ies))', re.I)


def covered(sections: Dict[str, str], answer: str, lang: str):
    """(sections with the missing activities in the roadmap, objective -> the
    number of the activity that completes it). An indicator stands there by
    its name."""
    ar = lang_of(lang) == 'ar'
    lines = str(sections.get('roadmap') or '').split('\n')
    rows = [(n, c) for n, c in _table(sections.get('roadmap'), 6)]
    goals = {int(c[0]) for _n, c in _table(sections.get('vision'), 5)}
    if not rows or not goals:
        return sections, {}
    promises = dict(enumerate(((c[1], c[3]) for _n, c in _table(
        sections.get('pillars'), 4)), max(goals) + 1))
    initiatives = {n: name for n, (name, _result) in promises.items()}
    goals |= set(initiatives)
    phases = list(dict.fromkeys(c[1] for _n, c in rows))
    ends = [max(months_in(c[4]) or [0]) for _n, c in rows]
    paper = f"{sections['vision']} {sections['roadmap']} {sections.get('kpis')}"
    # each row with the objectives it completes
    table = [(line, end, set()) for (n, _c), end in zip(rows, ends) for line in [lines[n]]]
    text = str(answer or '').translate(str.maketrans('٠١٢٣٤٥٦٧٨٩', '0123456789'))
    seen = set()
    signs = {int(c[0]): c[1] for _n, c in _table(sections.get('kpis'), 6)}
    for line in text.split('\n'):
        cells = [c.strip(' *`') for c in line.strip().strip('|').split('|')]
        # «7 و8»: the last of them
        done = max(map(int, re.findall(r'\d+', cells[-1])), default=0)
        if len(cells) == 2 and cells[0].isdigit() and int(cells[0]) in signs and 0 < done <= len(rows):
            own = lines[rows[done - 1][0]]
            next(t for t in table if t[0] == own)[2].add(signs[int(cells[0])])
            continue
        if len(cells) != 7 or not (cells[0].isdigit() and cells[1].isdigit()):
            continue
        goal, done = int(cells[0]), int(cells[1])
        if goal not in goals or goal in seen:
            continue
        seen.add(goal)
        promised = initiatives.get(goal, '')
        paper_of = _PAPERS.search(promised)
        if 0 < done <= len(rows) and paper_of and not re.search(
                paper_of.group('ar') or paper_of.group('en'),
                str(sections['roadmap']), re.I):
            # a charter no row names is not adopted by setting up the office
            own = rows[done - 1][1]
            cells = [cells[0], '0', str(phases.index(own[1]) + 1), *promises[goal][:1],
                     own[3], str(ends[done - 1]), promises[goal][1]]
            done = 0
        if 0 < done <= len(rows):
            table[next(i for i, t in enumerate(table) if t[0] == lines[rows[done - 1][0]])][2].add(goal)
            continue
        # the phase follows from the month where the phases name theirs
        spans = [re.search(r'(\d+)\s*[-–—]\s*(\d+)', p) for p in phases]
        phase, month = (re.search(r'\d+', cells[i]) for i in (2, 5))
        number = int(phase.group()) if phase else 0
        label = phases[number - 1] if 0 < number <= len(phases) else ''
        if all(spans) and month:
            label = next((p for p, m in zip(phases, spans)
                          if int(month.group()) <= int(m.group(2))), label)
        roles = re.split(r'\s*(?:[،,/]|\s[—–-]\s)\s*', cells[4])
        if done or not label or not month or not 1 <= int(month.group()) <= 24 \
                or len(cells[3]) < 10 \
                or len(cells[6]) < 4 or not all(r and r in paper for r in roles):
            continue
        # the same work in other words is there already
        words, first = _stems(cells[3]), _stems(' '.join(cells[3].split()[:2]))
        there = [[c.strip() for c in t[0].strip().strip('|').split('|')] for t in table]
        # «تعيين أمناء البيانات في الوحدات» is not «رسم خريطة البيانات في الوحدات»
        same = next((t for t, c in zip(table, there) if c[5] == cells[6]
                     or first <= _stems(c[2])
                     and len(words & _stems(c[2])) >= .6 * max(1, len(words))), None)
        if same is not None:
            same[2].add(goal)
            continue
        month = int(month.group())
        row = '| ' + ' | '.join(('0', label, cells[3], cells[4],
                                 f'الشهر {month}' if ar else f'Month {month}', cells[6])) + ' |'
        near = [i for i, t in enumerate(table) if t[0].split('|')[2] == row.split('|')[2]]
        at = next((i for i in near if table[i][1] > month), near[-1] + 1)
        table.insert(at, (row, month, {goal}))
    first, last = rows[0][0], rows[-1][0]
    if last - first + 1 != len(rows):
        return sections, {}
    link = {g: i for i, t in enumerate(table, 1) for g in t[2]}
    new = [re.sub(r'(\|\s*)\d+', rf'\g<1>{i}', t[0], count=1) for i, t in enumerate(table, 1)]
    return dict(sections, roadmap='\n'.join(lines[:first] + new + lines[last + 1:])), link


def on_the_day(sections: Dict[str, str], link: Dict[int, int], lang: str) -> Dict[str, str]:
    """An objective is due in the month its activity ends, and the 12-month
    column promises nothing that is due after month 12."""
    ar = lang_of(lang) == 'ar'
    out = dict(sections)
    ends = {int(c[0]): max(months_in(c[4]) or [0]) for _n, c in _table(out.get('roadmap'), 6)}
    lines = str(out.get('vision') or '').split('\n')
    for n, cells in _table(out.get('vision'), 5):
        end, due = ends.get(link.get(int(cells[0]), 0), 0), months_in(cells[4])
        # «أربعة تقارير خلال الشهر الثاني عشر إلى الرابع والعشرين» is not due in 18
        until = re.findall(r'(?:إلى|حتى|بحلول|to|until|by)\s+(?:(?:ال)?شهر\s+|month\s+)?'
                           r'(\d{1,2}(?![\d%٪])|ال\w+(?:\s+(?:عشر|وال\w+))?)', cells[2], re.I)
        if until and re.search(r'شهر|month', cells[2], re.I):
            end = max([end, *(m for u in until for m in months_in('الشهر ' + u) if m <= 24)])
        if end and len(due) == 1 and due[0] != end:
            cells[4] = f'الشهر {end}' if ar else f'Month {end}'
            lines[n] = '| ' + ' | '.join(cells) + ' |'
    out['vision'] = '\n'.join(lines)
    lines = str(out.get('kpis') or '').split('\n')
    for n, cells in _table(out.get('kpis'), 6):
        late = max(months_in(cells[3]) or [0])
        # work of month 21 cannot be shown as done, or at its final share, by
        # month 12; a baseline or a lower share can
        end = next((ends.get(at, 0) for name, at in link.items() if isinstance(name, str)
                    and SequenceMatcher(None, name.split(), cells[1].split(), False).ratio() >= .6), 0)
        share, final = (re.findall(r'\d+(?=\s*[%٪])', cells[i]) for i in (3, 4))
        if end > 12 and late <= 12 and not re.search(
                r'خط (?:ال)?أساس|مرحلي|بدء|baseline|interim|start', cells[3], re.I) \
                and not (share and final and int(share[0]) < int(final[0])):
            late = end
        if late > 12:
            cells[3] = (f'لم يحن موعده: يكتمل في الشهر {late}' if ar else
                        f'Not due yet: completed in month {late}')
            lines[n] = '| ' + ' | '.join(cells) + ' |'
    out['kpis'] = '\n'.join(lines)
    return out
