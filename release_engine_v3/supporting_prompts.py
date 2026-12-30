"""Prompts and checks for the documents around the four main ones.

The integrated plan, the diagnostic, the handoff pack, the educational
dialogue and the awareness content. Same rules as ``document_prompts``: only
what the user chose or entered, no other frameworks, no invented facts, and
the language of the page.
"""

from __future__ import annotations

import json
import re


def _ar(lang):
    return str(lang or '').startswith('ar')


# ── JSON answers ─────────────────────────────────────────────────────────────

def parse_json_answer(text):
    """The JSON object in an AI answer, or None."""
    raw = re.sub(r'^\s*```(?:json)?\s*|\s*```\s*$', '', str(text or '').strip())
    start, end = raw.find('{'), raw.rfind('}')
    if start < 0 or end <= start:
        return None
    try:
        value = json.loads(raw[start:end + 1], strict=False)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def clean_quiz(value, at_least=4):
    """Questions that can really be answered: options and a valid answer."""
    out, seen = [], set()
    for item in (value or {}).get('quiz') or []:
        if not isinstance(item, dict):
            continue
        question = str(item.get('q') or '').strip()
        options = [str(o).strip() for o in item.get('options') or []]
        try:
            answer = int(item.get('answer'))
        except (TypeError, ValueError):
            continue
        if (question and question not in seen and len(options) >= 2
                and all(options) and len(set(options)) == len(options)
                and 0 <= answer < len(options)):
            seen.add(question)
            out.append({'q': question, 'options': options, 'answer': answer})
    return {'quiz': out} if len(out) >= at_least else None


def clean_lesson(value):
    points = [str(p).strip() for p in (value or {}).get('learning_points') or []
              if str(p or '').strip()]
    scenario = (value or {}).get('scenario')
    if len(points) < 4 or not isinstance(scenario, dict):
        return None
    scenario = {k: str(scenario.get(k) or '').strip()
                for k in ('title', 'text', 'correct_action')}
    if not scenario['text'] or not scenario['correct_action']:
        return None
    return {'learning_points': points, 'scenario': scenario}


def clean_dialogue(value, at_least=10):
    out = []
    for line in (value or {}).get('dialogue') or []:
        if not isinstance(line, dict):
            continue
        speaker = str(line.get('speaker') or '').strip().upper()
        text = re.sub(r'[*#`<>]', '', str(line.get('text') or '')).strip()
        if speaker in ('A', 'B') and text:
            out.append({'speaker': speaker, 'text': text})
    return {'dialogue': out} if len(out) >= at_least else None


EDUCATION_RULES_AR = '''
- الأمثلة والسيناريوهات افتراضية: قدّمها بصيغة «لنفترض أن جهة…» ولا تنسب حادثة أو رقماً أو إحصائية إلى جهة حقيقية.
- لا تذكر أرقام بنود أو ضوابط أو غرامات أو مهل نظامية؛ وإن لزم فأحل القارئ إلى النص الرسمي.
- لا تقل إن نظاماً أو استراتيجية وطنية أو جهة تنظيمية «تُلزم» أو «تشترط» أو «توجّه إلى» شيء بعينه؛ اشرح الممارسة نفسها، وأحل إلى النص الرسمي لمعرفة ما يلزم.
- التزم بالموضوع، ولا تذكر إطاراً أو معياراً لا يخصه.'''
EDUCATION_RULES_EN = '''
- Examples and scenarios are hypothetical: introduce them as "Suppose an organisation..." and attribute no incident, figure or statistic to a real one.
- State no clause or control numbers, fines or legal deadlines; where one matters, refer the reader to the official text.
- Do not say that a law, a national strategy or a regulator "requires" or "directs" something specific; explain the practice itself and refer to the official text for what is mandatory.
- Keep to the topic and name no framework or standard that does not belong to it.'''


def education_rules(lang):
    return EDUCATION_RULES_AR if _ar(lang) else EDUCATION_RULES_EN


# ── Diagnostic ───────────────────────────────────────────────────────────────

_ANSWER_AR = {'yes': 'نعم', 'partial': 'جزئياً', 'no': 'لا'}


def score_answers(answers, total):
    """Coverage and grade from the user's own answers, not from the model.

    Coverage is the share of questions answered. The grade needs at least half
    of them, otherwise it would describe the gaps in the form.
    """
    values = {'yes': 1.0, 'partial': 0.5, 'no': 0.0}
    given = [values[a] for a in (
        str(v or '').lower() for v in (answers or {}).values()) if a in values]
    given = given[:total] if total else given
    coverage = round(100 * len(given) / total) if total else 0
    if not given or coverage < 50:
        return coverage, '—'
    share = sum(given) / len(given)
    return coverage, ('A' if share >= .85 else 'B' if share >= .65
                      else 'C' if share >= .4 else 'D')


def diagnostic_prompt(lang, *, domain, org_name='', sector='', maturity='',
                      frameworks='', challenges='', memory='', questions=(),
                      answers=None):
    answers = answers or {}
    lines = []
    for i, q in enumerate(questions):
        a = str(answers.get(str(i), '') or '').lower()
        if _ar(lang):
            a = _ANSWER_AR.get(a, 'لم يُجب')
        elif a not in ('yes', 'partial', 'no'):
            a = 'not answered'
        lines.append(f'{i + 1}. {q} ← {a}' if _ar(lang) else f'{i + 1}. {q} -> {a}')
    qa = '\n'.join(lines)
    if _ar(lang):
        given = '\n'.join(x for x in (
            f'المجال: {domain}',
            f'المنظمة: {org_name}' if org_name else '',
            f'القطاع: {sector}' if sector else '',
            f'مستوى النضج الذي اختاره المستخدم: {maturity}' if maturity else '',
            f'الأطر المختارة: {frameworks}' if frameworks else '',
            f'التحديات المذكورة: {challenges}' if challenges else '',
            f'معلومات سابقة محفوظة:\n{memory}' if memory else '') if x)
        return f'''أنت مستشار حوكمة ومخاطر وامتثال. شخّص الوضع الراهن اعتماداً على المدخلات التالية وحدها.

{given}

إجابات المستخدم:
{qa}

القواعد:
- الفجوة هي ما أجاب عنه المستخدم بـ«لا» أو «جزئياً» أو ما ذكره في التحديات. اكتبها بصيغة نتيجة محددة ولا تضف فجوة لم تُذكر.
- السؤال الذي لم يُجب عنه مجهول وليس فجوة: ضعه في key_unknowns.
- لا تذكر إطاراً غير الأطر المختارة، ولا رقم ضابط، ولا نسبة أو تاريخاً لم يرد أعلاه.
- الملخص من 3 إلى 5 جمل: أهم ما يعمل، وأهم الفجوات، وما يجب البدء به ولماذا.
- اكتب كل القيم بالعربية.

أجب بـ JSON فقط:
{{"summary":"","key_gaps":[""],"key_assumptions":[""],"key_unknowns":[""],"missing_evidence":["وثيقة أو سجل يثبت إجابة"],"recommended_next_questions":[""],"urgency":"high أو medium أو low"}}'''
    given = '\n'.join(x for x in (
        f'Domain: {domain}',
        f'Organisation: {org_name}' if org_name else '',
        f'Sector: {sector}' if sector else '',
        f'Maturity the user chose: {maturity}' if maturity else '',
        f'Selected frameworks: {frameworks}' if frameworks else '',
        f'Stated challenges: {challenges}' if challenges else '',
        f'Saved earlier:\n{memory}' if memory else '') if x)
    return f'''You are a GRC consultant. Diagnose the current state from the following input only.

{given}

The user's answers:
{qa}

Rules:
- A gap is something the user answered "no" or "partial" to, or named among the challenges. Word it as a specific finding and add no gap that was not given.
- An unanswered question is an unknown, not a gap: put it in key_unknowns.
- Name no framework other than the selected ones, no control number, and no percentage or date that is not above.
- The summary has 3 to 5 sentences: what works, the main gaps, what to start with and why.

Answer with JSON only:
{{"summary":"","key_gaps":[""],"key_assumptions":[""],"key_unknowns":[""],"missing_evidence":["a document or record that would prove an answer"],"recommended_next_questions":[""],"urgency":"high or medium or low"}}'''


# ── Handoff pack ─────────────────────────────────────────────────────────────

_STATED = (
    ('size', 'حجم المنظمة', 'Size'), ('budget', 'نطاق الميزانية', 'Budget range'),
    ('structure', 'الهيكل الحالي', 'Current structure'),
    ('maturity', 'مستوى النضج الذي قدّرته', 'Maturity it rated itself at'),
    ('technologies', 'التقنيات والضوابط القائمة', 'Existing tools and controls'),
    ('frameworks', 'الأطر المختارة', 'Selected frameworks'),
    ('challenges', 'التحديات بكلماتها', 'Challenges in its own words'))


_WORDS = {
    'structure': {
        'centralized': ('فريق مركزي', 'one central team'),
        'distributed': ('فرق موزعة في الأقسام', 'teams in each department'),
        'hybrid': ('فريق مركزي مع منسقين', 'central team with coordinators'),
        'outsourced': ('مزود خدمات خارجي', 'managed service provider'),
        'none': ('لا يوجد هيكل محدد', 'no defined structure')},
    'maturity': {
        'initial': ('ابتدائي (1)', 'initial (1)'),
        'developing': ('تطويري (2)', 'developing (2)'),
        'defined': ('محدد (3)', 'defined (3)'),
        'managed': ('مُدار (4)', 'managed (4)'),
        'optimized': ('محسّن (5)', 'optimized (5)')}}


def stated_inputs(inputs, lang):
    """What the organisation entered itself, one line per field."""
    out = []
    for key, ar, en in _STATED:
        value = (inputs or {}).get(key)
        if isinstance(value, (list, tuple)):
            value = '، '.join(str(v) for v in value) if _ar(lang) \
                else ', '.join(str(v) for v in value)
        value = re.sub(r'\s+', ' ', str(value or '')).strip()
        words = _WORDS.get(key, {}).get(value.lower())
        value = words[0 if _ar(lang) else 1] if words else value
        if value:
            out.append(f'- {ar if _ar(lang) else en}: {value[:1500]}')
    return '\n'.join(out)


def handoff_prompt(lang, *, domain, org_name='', sector='', evidence='',
                   document='', stated=''):
    if _ar(lang):
        given = '\n'.join(x for x in (
            f'المجال: {domain}',
            f'المنظمة: {org_name}' if org_name else '',
            f'القطاع: {sector}' if sector else '') if x)
        return f'''أنت مستشار حوكمة ومخاطر وامتثال. اكتب «حزمة تسليم» ينتقل بها العمل إلى مستشار بشري، اعتماداً على المدخلات التالية وحدها.

{given}

ما أدخلته المنظمة بنفسها:
{stated or 'غير متاح.'}

نتائج التشخيص والمراجعة المحفوظة:
{evidence or 'لا يوجد.'}

الاستراتيجية المولّدة:
<<<
{document or 'لم تُولّد استراتيجية بعد.'}
>>>

القواعد:
- لا تكتب قراراً أو اجتماعاً أو موافقة أو دليلاً لم يرد أعلاه. القسم الذي لا مدخلات له يُكتب فيه ما يجب جمعه ومن أين.
- فرّق بين ما أدخلته المنظمة بنفسها، ومصدره «إفادة المنظمة» ويُطلب له دليل يؤكده، وما استنتجته الاستراتيجية ومصدره «استنتاج الوثيقة». لا تصف ما أدخلته بأنه استنتاج أو غير معروف.
- لا تذكر إطاراً غير ما ورد أعلاه، ولا رقم ضابط، ولا نسبة لم ترد.
- أدوار لا أسماء أشخاص. جمل قصيرة وجداول مكتملة الأعمدة، ولا تستخدم الرمز | خارج الجداول.

الهيكل، ابدأ بعنوان في سطر يبدأ بعلامة #:
## 1. ملخص الوضع الراهن
## 2. ما يمكن الاعتماد عليه وما لا يمكن (جدول: البند / المصدر / درجة الاعتماد)
## 3. القضايا المفتوحة (جدول: # / القضية / أثرها / من يحسمها)
## 4. الافتراضات التي بُنيت عليها الوثيقة (جدول: # / الافتراض / كيف يُتحقق منه)
## 5. الأدلة المطلوبة (جدول: # / الدليل / الجهة المالكة / لماذا)
## 6. المقابلات وأسئلة ورشة العمل (جدول: الدور / الأسئلة)
## 7. خطة عمل المستشار (جدول: الخطوة / المخرج / المدة المقترحة / يعتمد على)
## 8. ما لا يصح اعتماده دون مراجعة بشرية'''
    given = '\n'.join(x for x in (
        f'Domain: {domain}',
        f'Organisation: {org_name}' if org_name else '',
        f'Sector: {sector}' if sector else '') if x)
    return f'''You are a GRC consultant. Write a handoff pack that passes the work to a human consultant, from the following input only.

{given}

What the organisation entered itself:
{stated or 'Not available.'}

Saved diagnostic and review results:
{evidence or 'None.'}

The generated strategy:
<<<
{document or 'No strategy has been generated yet.'}
>>>

Rules:
- State no decision, meeting, approval or evidence that is not above. Where a section has no input, write what must be collected and from whom.
- Separate what the organisation entered itself (source "Organisation's statement", with evidence still to be collected) from what the strategy concluded (source "Document's inference"). Never call what it entered an inference or unknown.
- Name no framework that is not above, no control number, and no percentage that was not given.
- Roles, not people's names. Short sentences, tables with every cell filled, and never use the | character outside tables.

Structure, starting with a title on a line beginning with #:
## 1. Current state in brief
## 2. What can and cannot be relied on (table: Item / Source / Reliability)
## 3. Open issues (table: # / Issue / Effect / Who decides)
## 4. Assumptions behind the document (table: # / Assumption / How to verify)
## 5. Evidence needed (table: # / Evidence / Owner / Why)
## 6. Interviews and workshop questions (table: Role / Questions)
## 7. Consultant workplan (table: Step / Output / Suggested duration / Depends on)
## 8. What must not be approved without human review'''


# ── Integrated plan ──────────────────────────────────────────────────────────

MASTER_SECTIONS = ('executive', 'dashboard', 'governance', 'roadmap', 'risks')


def master_title(lang):
    return ('الخطة المتكاملة للحوكمة والمرونة' if _ar(lang)
            else 'Integrated Governance and Resilience Plan')


def master_prompt(lang, *, org_name='', sector='', domains=()):
    """``domains``: dicts with label, frameworks (list) and material (text)."""
    blocks = []
    for d in domains:
        fw = '، '.join(d.get('frameworks') or []) if _ar(lang) else ', '.join(
            d.get('frameworks') or [])
        if _ar(lang):
            blocks.append(f"### مجال: {d['label']}\nالأطر المختارة: "
                          f"{fw or 'لم تُحدد'}\n{d.get('material') or ''}")
        else:
            blocks.append(f"### Domain: {d['label']}\nSelected frameworks: "
                          f"{fw or 'none recorded'}\n{d.get('material') or ''}")
    material = '\n\n'.join(blocks)
    names = ('، ' if _ar(lang) else ', ').join(d['label'] for d in domains)
    if _ar(lang):
        who = ' '.join(x for x in (
            f'المنظمة: {org_name}.' if org_name else '',
            f'القطاع: {sector}.' if sector else '') if x)
        return f'''أنت مستشار حوكمة ومخاطر وامتثال. ادمج الاستراتيجيات التالية في خطة واحدة تعرض على الإدارة العليا.
{who}
المجالات المشمولة، وهي وحدها نطاق الخطة: {names}.

<<<
{material}
>>>

القواعد:
- لا تضف مجالاً خارج القائمة، ولا إطاراً غير الأطر المختارة المذكورة تحت كل مجال، ولا رقم ضابط.
- الفجوات والمؤشرات والمبادرات والمخاطر من النصوص أعلاه. اذكر المستهدفات والمدد كما وردت فيها، وما لم يرد له رقم اكتب «يُحدد بعد قياس خط الأساس».
- لا تنسب إلى المنظمة واقعة لم ترد في النصوص (كأن يكون المورد واحداً في المجالين)، ولا تصف فجوة بأنها مخالفة قانونية.
- قيمة الخطة في الربط: ما يتكرر بين المجالات فيُنفذ مرة واحدة، وما يعتمد على غيره، وما يتعارض وكيف يُحسم.
- اكتب بالعربية، بجمل قصيرة، دون شعارات. كل صف في الجدول بعدد أعمدة العنوان، ولا تستخدم الرمز | خارج الجداول.

اكتب خمسة أقسام يفصل بينها سطر فيه [SECTION] وحده، دون عنوان للوثيقة ودون مقدمة:
## 1. الملخص التنفيذي (الوضع الحالي عبر المجالات، ولماذا خطة واحدة، وأهم 3 إلى 5 قرارات مطلوبة من الإدارة)
## 2. مؤشرات الأداء المتكاملة (جدول: المجال / المؤشر / المستهدف / الموعد / ما يعتمد عليه من مجال آخر)
## 3. الحوكمة والمسؤوليات (الهيكل المشترك، ثم جدول RACI لأنشطة مشتركة بين مجالين أو أكثر؛ في كل صف A واحدة وR واحدة على الأقل)
## 4. خارطة الطريق (ثلاث مراحل، ولكل مرحلة عنوان فرعي ### وجدول: # / النشاط / المجالات / المالك / المدة / المخرج / يعتمد على)
## 5. المخاطر المشتركة وعوامل النجاح (جدول المخاطر: # / الخطر / المجالات المتأثرة / الأثر / المعالجة / المالك، ثم جدول عوامل النجاح: # / العامل / السبب / الإجراء خلال 90 يوماً)'''
    who = ' '.join(x for x in (
        f'Organisation: {org_name}.' if org_name else '',
        f'Sector: {sector}.' if sector else '') if x)
    return f'''You are a GRC consultant. Merge the following strategies into one plan for senior management.
{who}
Domains covered, and the plan's whole scope: {names}.

<<<
{material}
>>>

Rules:
- Add no domain outside the list, no framework other than the selected ones under each domain, and no control number.
- Gaps, indicators, initiatives and risks come from the texts above. Give targets and durations as they appear there; where no figure is given, write "to be set after baseline".
- State no fact about the organisation that the texts do not give (for example that two domains share one supplier), and do not call a gap a breach of law.
- The value of the plan is in the links: what repeats across domains and can be done once, what depends on what, what conflicts and how to settle it.
- Short sentences, no slogans. Every table row has as many cells as the header, and never use the | character outside tables.

Write five sections separated by a line holding only [SECTION], with no document title and no introduction:
## 1. Executive Summary (current state across the domains, why one plan, the 3 to 5 decisions management must take)
## 2. Integrated Performance Indicators (table: Domain / Indicator / Target / Due / Depends on another domain)
## 3. Governance and Accountability (shared structure, then a RACI table of activities shared by two or more domains; one A and at least one R in every row)
## 4. Roadmap (three phases, each with a ### sub-heading and a table: # / Activity / Domains / Owner / Duration / Output / Depends on)
## 5. Shared Risks and Success Factors (risk table: # / Risk / Domains affected / Effect / Treatment / Owner, then success factors: # / Factor / Why / Action within 90 days)'''


def handoff_title(lang, org_name=''):
    name = 'حزمة تسليم' if _ar(lang) else 'Handoff pack'
    return f'# {name} — {org_name}' if org_name else f'# {name}'


def master_part_prompt(prompt, numbers, lang, total=5):
    """``prompt`` with the request to write only the sections ``numbers``."""
    if _ar(lang):
        which = ' و'.join(map(str, numbers))
        return (f'{prompt}\n\nاكتب الآن من أقسام الوثيقة '
                + (f'القسم {which} فقط' if len(numbers) == 1
                   else f'القسمين {which} فقط')
                + ' بعنوانه ورقمه. تُكتب بقية الأقسام في طلب آخر، فلا تكتبها.')
    which = ' and '.join(map(str, numbers))
    return (f'{prompt}\n\nNow write only section{"s" * (len(numbers) > 1)} '
            f'{which} of the {total}, with heading and number. The others are '
            'written by another request: do not write them.')


def numbered_sections(text):
    """Number -> text of each level-two section («## 3. ...»)."""
    body = re.sub(r'(?m)^\s*\[SECTION\]\s*$', '', str(text or ''))
    marks = list(re.finditer(r'(?m)^##\s+([1-9])[.)]', body))
    return {int(m.group(1)): body[m.start():(
        marks[i + 1].start() if i + 1 < len(marks) else len(body))].strip()
        for i, m in enumerate(marks)}


def split_master(text):
    """The five sections, by separator or, when it is missing, by heading."""
    text = str(text or '').strip()
    parts = [p.strip() for p in re.split(r'(?m)^\s*\[SECTION\]\s*$', text)
             if p.strip()]
    if len(parts) != len(MASTER_SECTIONS):
        body = re.sub(r'(?m)^\s*\[SECTION\]\s*$', '', text)
        marks = list(re.finditer(r'(?m)^##\s+([1-5])[.)]', body))
        parts = [''] * len(MASTER_SECTIONS)
        for i, m in enumerate(marks):
            end = marks[i + 1].start() if i + 1 < len(marks) else len(body)
            parts[int(m.group(1)) - 1] = body[m.start():end].strip()
    return dict(zip(MASTER_SECTIONS, parts))
