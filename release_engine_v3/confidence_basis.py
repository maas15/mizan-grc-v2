"""Confidence factors graded from what the user entered.

Every factor used to get the same grade, worked back from one overall figure
the model wrote. The six factors are now graded 1-5 from the user's inputs and
the compiled plan, and the overall figure is their weighted sum. The grades and
their reasons are written in the justification paragraph, which is where the
exported files (compiled from the text alone) read them again.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, NamedTuple, Optional, Sequence

LABELS_AR = ('اكتمال المدخلات', 'تغطية الأطر المرجعية', 'جدوى خارطة الطريق',
             'جاهزية الموارد', 'نضج الحوكمة', 'جاهزية حماية البيانات')
LABELS_EN = ('Input completeness', 'Framework coverage',
             'Roadmap feasibility', 'Resource readiness',
             'Governance maturity', 'Data protection readiness')
WEIGHTS = (20, 20, 20, 15, 15, 10)

_URGENT = ('حرجة', 'عالية', 'Critical', 'High')
_CRITICAL = ('حرجة', 'Critical')
_LEVELS = ('initial', 'developing', 'defined', 'managed', 'optimized')
_LEVEL_AR = ('ابتدائي', 'تطويري', 'محدد', 'مُدار', 'محسّن')
_DATA_CONTROLS = (
    (r'\bDLP\b|تسرب', 'DLP', 'DLP'),
    (r'encrypt|تشفير', 'التشفير', 'encryption'),
    (r'classif|تصنيف', 'تصنيف البيانات', 'data classification'),
    (r'backup|نسخ\s+احتياط|النسخ\s+الاحتياط', 'النسخ الاحتياطي', 'backup'))
_DATA_GAP = re.compile(r'بيانات|خصوصية|تشفير|\bDLP\b|\bdata\b|privacy', re.I)
_GOVERNANCE_GAP = re.compile(r'حوكمة|CISO|governance', re.I)


class Grade(NamedTuple):
    label: str
    weight: int
    grade: int
    reason: str = ''

    @property
    def contribution(self) -> int:
        return self.weight * self.grade // 5


def total(grades: Sequence[Grade]) -> int:
    return sum(g.contribution for g in grades)


def _clamp(n: int) -> int:
    return max(1, min(5, n))


def budget_tier(budget: str) -> int:
    """1 (under 1M SAR) to 4 (20M and more); 0 when not stated."""
    s = str(budget or '').replace(',', '')
    m = re.search(r'\d+(?:\.\d+)?', s)
    if not m:
        return 0
    n = float(m.group(0))
    if n >= 1000:
        n /= 1e6
    if n < 1 or re.match(r'\s*(?:<|أقل|less|under)', s, re.I):
        return 1 if n <= 1 else 2
    return 2 if n < 5 else 3 if n < 20 else 4


def _structure(value: str) -> str:
    s = str(value or '').strip().lower()
    if not s:
        return ''
    if s == 'none' or 'لا يوجد' in s or 'no defined' in s:
        return 'none'
    for code, words in (('hybrid', ('hybrid', 'هجين')),
                        ('distributed', ('distributed', 'موزع')),
                        ('outsourced', ('outsourc', 'خارجي')),
                        ('centralized', ('central', 'مركزي', 'إدارة', 'فريق'))):
        if any(w in s for w in words):
            return code
    return ''


_STRUCTURE_TEXT = {
    'none': ('لا يوجد هيكل محدد', 'no defined structure'),
    'hybrid': ('هيكل هجين', 'hybrid structure'),
    'distributed': ('فرق موزعة', 'distributed teams'),
    'outsourced': ('مزود خارجي', 'outsourced team'),
    'centralized': ('فريق مركزي', 'central team')}
_INPUTS = (('challenges', 'التحديات', 'challenges', 2),
           ('technologies', 'التقنيات القائمة', 'current technologies', 1),
           ('frameworks', 'الأطر المرجعية', 'frameworks', 1),
           ('org_name', 'اسم المنظمة', 'organisation name', 1),
           ('size', 'الحجم', 'size', 1))


def _code(framework: str) -> str:
    """«NCA ECC (Essential …)» -> «ECC»; other names without the bracket."""
    name = re.split(r'\s*[(（]', str(framework))[0].strip()
    return name.split()[-1] if re.fullmatch(r'NCA \w+', name) else name


def _named(framework: str, plan: str) -> bool:
    """The plan names the framework, or an acronym that stands for it
    («SDAIA AI Ethics Principles» in a plan that says «SDAIA»)."""
    if _code(framework).lower() in plan.lower():
        return True
    words = [w for w in re.findall(r'\b[A-Z][A-Z0-9]{2,}\b', framework)
             if w not in ('NCA', 'ISO', 'IEC', 'KSA', 'SAMA')]
    numbers = re.findall(r'\b\d{4,5}\b', framework.split(':')[0])
    return any(re.search(rf'\b{w}\b', plan) for w in words + numbers)


def assess(facts: Dict[str, Any], *, gaps: Sequence[Any] = (),
           plan_text: str = '', maturity: str = 'initial',
           horizon_months: int = 18, lang: str = 'ar') -> List[Grade]:
    """The six factors from the user's inputs and the plan. ``gaps`` are rows
    with ``gap_label`` and ``priority``."""
    ar = not str(lang or 'ar').lower().startswith('en')

    def t(arabic: str, english: str) -> str:
        return arabic if ar else english

    comma = t('، ', ', ')
    level = _LEVELS.index(maturity) if maturity in _LEVELS else 0
    level_name = t(_LEVEL_AR[level], _LEVELS[level])
    structure = _structure(facts.get('structure'))
    central = structure in ('centralized', 'hybrid')
    tier = budget_tier(facts.get('budget'))
    urgent = [g for g in gaps if g.priority in _URGENT]
    critical = [g for g in gaps if g.priority in _CRITICAL]
    tech = ' ; '.join(facts.get('technologies') or [])
    out = []

    # 1. inputs
    missing = [(t(a, e), cost) for key, a, e, cost in _INPUTS
               if not facts.get(key)]
    if not tier:
        missing.append((t('الميزانية', 'budget'), 1))
    out.append((5 - sum(c for _n, c in missing),
                t('لم يُدخل: ', 'not entered: ')
                + comma.join(n for n, _c in missing) if missing else
                t('أُدخلت التحديات والتقنيات والأطر والحجم والميزانية',
                  'challenges, technologies, frameworks, size and budget '
                  'were entered')))

    # 2. frameworks: chosen ones that the plan refers to
    chosen = facts.get('frameworks') or []
    covered = [f for f in chosen if _named(f, plan_text)]
    n, k = len(chosen), len(covered)
    if not n:
        out.append((1, t('لم يُختر إطار مرجعي', 'no framework was selected')))
    else:
        why = (t(f'الخطة مرتبطة بـ {k} من أصل {n} من الأطر المختارة',
                 f'the plan refers to {k} of the {n} selected frameworks')
               if k < n else
               t('الخطة مرتبطة بالإطار المختار',
                 'the plan refers to the selected framework') if n == 1 else
               t('الخطة مرتبطة بجميع الأطر المختارة',
                 'the plan refers to every selected framework'))
        if n >= 4:
            why += t('، مع عبء امتثال متعدد', ', with a wide compliance load')
        out.append((round(5 * k / n) - (n >= 4), why))

    # 3. roadmap: load against starting point and time
    out.append((5 - (len(urgent) >= 5) - (len(urgent) >= 9)
                - (len(critical) >= 3) - (level == 0) - (horizon_months < 12),
                t(f'عدد الفجوات العالية والحرجة {len(urgent)}، '
                  f'والنضج الحالي {level_name}',
                  f'high and critical gaps: {len(urgent)}, current '
                  f'maturity {level_name}')))

    # 4. resources
    size = str(facts.get('size') or '')
    large = bool(re.search(r'كبير|large', size, re.I))
    small = bool(re.search(r'صغير|small', size, re.I))
    short = large and 1 <= tier <= 2
    budget = str(facts.get('budget') or '').strip()
    why = [t('ميزانية ', 'budget ') + re.sub(
        r'^<\s*', t('أقل من ', 'under '), budget) if tier else
        t('الميزانية غير محددة', 'budget not stated')]
    if structure:
        why.append(t(*_STRUCTURE_TEXT[structure]))
    if short:
        why.append(t('منظمة كبيرة', 'large organisation'))
    out.append(((tier or 2) + central - (structure == 'none')
                + (small and tier >= 2) - short, comma.join(why)))

    # 5. governance
    gap = any(_GOVERNANCE_GAP.search(g.gap_label) for g in urgent)
    out.append((level + 1 + central - (structure == 'none') - gap,
                t('النضج الحالي ', 'current maturity ') + level_name
                + (t('، وفجوة حوكمة ذات أولوية',
                     ', with a priority governance gap') if gap else '')))

    # 6. data protection
    have = [t(a, e) for rx, a, e in _DATA_CONTROLS if re.search(rx, tech, re.I)]
    gap = any(_DATA_GAP.search(g.gap_label) for g in urgent)
    out.append((1 + len(have) + (level >= 2) - gap,
                (t('قائم حالياً: ', 'in place: ') + comma.join(have) if have
                 else t('لا ضوابط قائمة لحماية البيانات',
                        'no data-protection controls in place'))
                + (t('، وفجوة بيانات ذات أولوية',
                     ', with a priority data gap') if gap else '')))
    return [Grade(lab, w, _clamp(g), why.replace('|', '/')) for lab, w, (g, why)
            in zip(LABELS_AR if ar else LABELS_EN, WEIGHTS, out)]


INTRO_AR = ('النسبة مجموع ستة عوامل موزونة، دُرّج كل منها من 5 وفق مدخلات '
            'المنظمة ومحتوى الخطة.')
INTRO_EN = ('The score is the weighted sum of six factors, each graded out of '
            '5 from the organisation inputs and the plan.')


def rationale(grades: Sequence[Grade]) -> str:
    ar = grades[0].label == LABELS_AR[0]
    return ((INTRO_AR if ar else INTRO_EN) + ' ' + ('؛ ' if ar else '; ').join(
        f'{g.label} ({g.grade} ' + ('من' if ar else 'of') + f' 5): {g.reason}'
        for g in grades) + '.')


def rationale_in(text: str) -> str:
    """The justification paragraph as written in ``text``."""
    for intro in (INTRO_AR, INTRO_EN):
        m = re.search(re.escape(intro) + r'[^\n]*', str(text or ''))
        if m:
            return m.group(0).strip()
    return ''


def read(text: str) -> Optional[List[Grade]]:
    """The grades written in ``text``, or ``None`` when it has none."""
    line = rationale_in(text)
    for labels in (LABELS_AR, LABELS_EN) if line else ():
        found = [re.search(re.escape(lab) + r' \(([1-5]) (?:من|of) 5\)', line)
                 for lab in labels]
        if all(found):
            return [Grade(lab, w, int(m.group(1)))
                    for lab, w, m in zip(labels, WEIGHTS, found)]
    return None


def with_factor_table(text: str) -> str:
    """The on-screen text with the factor table of the exported files after
    the justification paragraph."""
    src = str(text or '')
    grades, why = read(src), rationale_in(src)
    if not grades:
        return src
    ar = grades[0].label == LABELS_AR[0]
    head = ('| العامل | الوزن | الدرجة | المساهمة |' if ar else
            '| Factor | Weight | Score | Contribution |')
    if head in src:
        return src
    rows = [f'| {g.label} | {g.weight}% | {g.grade} | {g.contribution}% |'
            for g in grades]
    table = '\n'.join([head, '|---|---|---|---|'] + rows)
    return src.replace(why, f'{why}\n\n{table}', 1)


# --- documents that the compiler does not write ----------------------------

class _Gap(NamedTuple):
    gap_label: str
    priority: str


_LABEL = r'(?:Confidence\s+Score|درجة\s+الثقة)'
_SCORE = re.compile(_LABEL + r'[ \t]*[:：*]*[ \t]*[:：*]*[ \t]*\d{1,3}[ \t]*%',
                    re.I)
_JUSTIFICATION = re.compile(
    r'(?im)^[ \t]*(?:#+[ \t]*|\*\*)?(?:Score\s+Justification|مبررات\s+التقييم)'
    r'[ \t:*]*')
_BREAKDOWN = re.compile(
    r'(?ms)^#+[ \t]*(?:تفصيل عوامل درجة الثقة|Confidence Score Breakdown)'
    r'[ \t]*\n.*?(?=^#|\Z)')

_WEIGHT_TABLE = re.compile(
    r'(?mi)^[ \t]*\|(?=[^\n]*(?:الوزن|Weight))(?=[^\n]*(?:المساهمة|Contribution))'
    r'[^\n]*\n(?:[ \t]*\|[^\n]*(?:\n|\Z))*')


def gap_rows(text: str) -> List[_Gap]:
    """(name, priority) of each table row of ``text`` with a priority."""
    out = []
    for line in str(text or '').splitlines():
        cells = [c.strip(' *') for c in line.strip().strip('|').split('|')]
        if len(cells) < 4 or not line.strip().startswith('|'):
            continue
        p = next((c for c in cells[2:]
                  if c in _URGENT or c.capitalize() in _URGENT), '')
        if p:
            name = cells[1] if re.fullmatch(r'\d+\.?', cells[0]) else cells[0]
            out.append(_Gap(name, p.capitalize()))
    return out


def grade_section(sections: Dict[str, str], facts: Dict[str, Any],
                  lang: str = 'ar') -> bool:
    """Grade the confidence section of ``sections`` in place. The rest of the
    section (success factors, risks) stays as written."""
    text = str((sections or {}).get('confidence') or '')
    if not text or not facts:
        return False
    from release_engine_v3.rel32_compiler import _normalize_maturity_level
    grades = assess(
        facts, gaps=gap_rows(sections.get('gaps') or ''), lang=lang,
        plan_text='\n'.join(str(sections.get(k) or '') for k in (
            'vision', 'pillars', 'gaps', 'roadmap', 'kpis')),
        maturity=_normalize_maturity_level(facts.get('maturity')))
    ar = grades[0].label == LABELS_AR[0]
    score, why = f'{total(grades)}%', rationale(grades)
    if read(text) and _SCORE.search(text) and rationale(grades) in text:
        return False
    # weights and contributions of an earlier figure
    out = _WEIGHT_TABLE.sub('', _BREAKDOWN.sub('', text))
    line = f'**درجة الثقة:** {score}' if ar else f'**Confidence Score:** {score}'
    m = _SCORE.search(out)
    if m:
        begin = out.rfind('\n', 0, m.start()) + 1
        end = out.find('\n', m.end())
        end = len(out) if end < 0 else end
        rest = out[m.end():end].strip(' *')
        out = (out[:begin] + line + (f'\n\n{rest}' if rest else '')
               + out[end:])
        at = begin + len(line)
    else:
        head = re.match(r'\s*#[^\n]*\n', out)
        at = head.end() if head else 0
        out = out[:at] + f'\n{line}\n\n' + out[at:]
        at += len(line) + 1
    j = _JUSTIFICATION.search(out)
    if j:
        # the paragraph ends at the next heading, table or bold label
        stop = re.search(r'(?m)^[ \t]*(?:#|\||\*\*[^*\n]+\*\*[ \t]*:?[ \t]*$)',
                         out[j.end():])
        end = j.end() + stop.start() if stop else len(out)
        out = f'{out[:j.end()].rstrip()}\n\n{why}\n\n{out[end:]}'
    else:
        label = '**مبررات التقييم:**' if ar else '**Score Justification:**'
        out = f'{out[:at]}\n\n{label}\n\n{why}\n\n{out[at:].lstrip()}'
    sections['confidence'] = re.sub(r'\n{3,}', '\n\n', out)
    return sections['confidence'] != text
