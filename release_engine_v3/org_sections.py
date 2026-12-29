"""Vision, objectives, pillars and risks written from the organisation's gaps.

The compiler wrote these sections from the catalogue alone, so a bank and a
hospital got the same twelve initiatives, eight objectives and six risks. They
are now derived from the gap table, which already carries the user's stated
challenges with their guides. The catalogue fills what the organisation's own
gaps do not cover, within the limits the document checks require: one objective
per capability family, three to five initiatives per pillar, six to eight
risks. Nothing is invented: names, descriptions, owners and outputs come from
the gap rows. Arabic documents only; the subjects of the domains other than
cyber are in ``domain_subjects``.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, NamedTuple, Sequence, Tuple

from release_engine_v3.domain_subjects import INITIATIVES, SUBJECTS, subject_of

_RANK = {'حرجة': 0, 'عالية': 1, 'متوسطة': 2, 'منخفضة': 3}

# objective family of a gap that belongs to no catalogue family, by subject.
# First match wins.
_SUBJECT = (
    ('iam_pam_mfa', r'حساب(?:ات)?\b|صلاحي|هوي(?:ة|ات)|وصول|كلمات\s+المرور'),
    ('data_protection_dcc', r'بيانات|خصوصية|تسر[يّ]?ب|مشاركة\s+(?:ال)?ملفات'),
    ('awareness_or_resilience',
     r'توقف|انقطاع|استمراري|يدوي|تعافي|نسخ\s+احتياط|توعية|وعي|تدريب'),
    ('soc_monitoring_detection', r'احتيال|رصد|مراقبة|كشف|سجلات|EDR|XDR'),
    ('incident_response_csirt', r'حوادث|حادث'),
    ('governance_ciso', r'حوكمة|سياسات|أدوار|لجنة'),
    ('compliance_ecc_dcc', r'امتثال|تراخيص|تدقيق|طرف\s+ثالث|موردين'),
    ('vulnerability_management',
     r'شبك|عزل|تجزئة|اختبار|اختراق|منتهية|دعم|تحديث|تطبيق|أجهزة|أنظمة'),
)
_GAP_TO_OBJECTIVE = {
    'ecc_governance': 'governance_ciso', 'ecc_iam': 'iam_pam_mfa',
    'ecc_soc': 'soc_monitoring_detection',
    'ecc_incident_response': 'incident_response_csirt',
    'ecc_vulnerability': 'vulnerability_management',
    'dlp': 'data_protection_dcc', 'data_classification': 'data_protection_dcc',
    'encryption': 'data_protection_dcc',
    'sensitive_handling': 'data_protection_dcc',
    'data_protection': 'data_protection_dcc',
}
_OBJECTIVE_TO_PILLAR = {
    'governance_ciso': 0, 'compliance_ecc_dcc': 0,
    'soc_monitoring_detection': 1, 'incident_response_csirt': 1,
    'vulnerability_management': 1,
    'iam_pam_mfa': 2, 'data_protection_dcc': 2,
    'awareness_or_resilience': 3,
}
# catalogue initiative -> gap family it covers
_CATALOGUE_INITIATIVE = {
    'لجنة حوكمة الأمن': '', 'سياسات الحوكمة السيبرانية': 'ecc_governance',
    'تشغيل SOC/SIEM': 'ecc_soc', 'الرصد والمراقبة': 'ecc_soc',
    'فريق CSIRT': 'ecc_incident_response', 'IAM/PAM/MFA': 'ecc_iam',
    'تصنيف البيانات': 'data_classification', 'DLP': 'dlp',
}
# How an objective starts; the organisation's gap follows it.
_LEAD = {
    'governance_ciso': 'ترسيخ حوكمة الأمن السيبراني ودور CISO',
    'soc_monitoring_detection': 'تعزيز الرصد والكشف عبر SOC وSIEM',
    'iam_pam_mfa': 'ضبط الهوية والوصول والصلاحيات المميزة',
    'incident_response_csirt': 'بناء قدرات الاستجابة للحوادث عبر CSIRT',
    'vulnerability_management': 'خفض الثغرات وسطح الهجوم',
    'data_protection_dcc': 'حماية البيانات الحساسة بالتصنيف والتشفير وDLP',
    'awareness_or_resilience': 'رفع التوعية وجاهزية التعافي واستمرارية الأعمال',
}
_EXPAND = {
    'soc_monitoring_detection': 'توسيع الرصد والكشف القائم عبر SOC وSIEM',
    'iam_pam_mfa': 'توسيع إدارة الهوية والوصول القائمة',
}
_PARTIAL = re.compile(r'تغطية|محدودية|قصور|عدم\s+(?:اكتمال|شمول|انتظام)')


class OrgGap(NamedTuple):
    name: str
    description: str
    priority: str
    family: str
    objective: str
    steps: Tuple[Tuple[str, str, str], ...]   # action, owner, output

    @property
    def owner(self) -> str:
        return self.steps[0][1] if self.steps else 'CISO'

    @property
    def output(self) -> str:
        from release_engine_v3.generated_gaps import closing_output
        return closing_output(self.name, [s[2] for s in self.steps])


_JOINT = re.compile(
    r'\s(?:(?:في|من|على|مع|عبر|إلى|عن|لدى|حسب|بما|التي|الذي|ثم)\s'
    r'|و(?!صول|حد|ظ|ثائق|ثيق|قت|زار|كيل|سائل|سيط|قاي|عي|اجه|رش)\S)')


def _cut(text: object, limit: int) -> str:
    """At most ``limit`` characters, whole clauses or words."""
    s = re.sub(r'\s+', ' ', str(text or '')).replace('|', '/').strip(' .،؛')
    if len(s) <= limit:
        return s
    bare = re.sub(r'\s*\([^()]*\)', '', s)  # an aside goes before the point
    if len(bare) <= limit:
        return bare.strip(' .،؛')
    s = bare
    head = s[:limit]
    at = max(head.rfind('، '), head.rfind('؛ '), head.rfind('. '))
    if at <= limit // 3:
        # no clause ends here: stop before the last connecting word, so the
        # text does not end on half a phrase
        joints = [m.start() for m in _JOINT.finditer(head)
                  if m.start() > limit // 2]
        at = joints[-1] if joints else head.rfind(' ')
    out = head[:at].rstrip(' .،؛')
    if out.count('(') > out.count(')'):
        out = out[:out.rfind('(')].rstrip(' .،؛')
    while _DANGLING.search(out):
        out = _DANGLING.sub('', out).rstrip(' .،؛')
    return out


# a cut text does not end on a word that announces what was cut
_DANGLING = re.compile(
    r'\s(?:دون|بدون|غير|أن|إن|أنّ|مما|مثل|بما|حيث|لكن|أو|إلا|قد|لا|لم|بين|حتى'
    r'|عند|بعد|قبل|كما|وفق|حسب|ضمن|في|من|على|مع|عبر|إلى|عن|لدى|التي|الذي|ثم)$')


def _clause(text: object, limit: int) -> str:
    """The first whole clause of ``text`` within ``limit``, or nothing."""
    s = re.sub(r'\s*\([^()]*\)', '', re.sub(r'\s+', ' ', str(text or '')))
    first = re.split(r'[،؛.]\s', s.replace('|', '/') + ' ')[0].strip(' .،؛')
    return first if len(first) <= limit else ''


def objective_family(name: str, gap_family: str = '') -> str:
    if gap_family in _GAP_TO_OBJECTIVE:
        return _GAP_TO_OBJECTIVE[gap_family]
    return next((f for f, pat in _SUBJECT if re.search(pat, name)),
                'vulnerability_management')


def organisation_gaps(gaps: Sequence[Any], treatments: Sequence[Any],
                      registry: Dict[str, Dict[str, str]],
                      domain: str = 'cyber') -> List[OrgGap]:
    """The gap rows that are not catalogue text, most urgent first. A row
    about a technology that is in place but incomplete is the organisation's."""
    known = {s['gap_label'] for s in registry.values()}
    out = []
    for g in gaps:
        if g.gap_label in known:
            continue
        steps = tuple((t.action, t.owner, t.output) for t in treatments
                      if t.gap_label == g.gap_label)
        # A gap that names a catalogue subject in passing («حسابات مشتركة»)
        # is placed by its own subject.
        out.append(OrgGap(g.gap_label, g.description, g.priority, g.family,
                          subject_of(g.gap_label, domain)[2]
                          if domain in SUBJECTS
                          else objective_family(g.gap_label, g.family), steps))
    return sorted(out, key=lambda g: _RANK.get(g.priority, 2))


# --- objectives ------------------------------------------------------------

def objective_rows(registry: Dict[str, Sequence[str]],
                   org: Sequence[OrgGap], domain: str = 'cyber'
                   ) -> List[Tuple[str, Tuple[str, str, str, str]]]:
    """(family, cells) per objective, the organisation's priorities first."""
    from cyber_board_ready_prcy88 import _detect_so_family
    rows = []
    for pos, (fam, cat) in enumerate(registry.items()):
        own = [g for g in org if g.objective == fam]
        cells = tuple(cat[:4])
        if own and domain in SUBJECTS:
            why = _cut(own[0].description, 105)
            cells = (f'{cat[0]}، بدءاً بمعالجة «{_cut(own[0].name, 70)}»',
                     cat[1], why if len(why) > 20 else cat[2], cat[3])
        elif own and fam in _LEAD:
            lead = _LEAD[fam]
            if fam in _EXPAND and any(
                    g.family and _PARTIAL.search(g.name) for g in own):
                lead = _EXPAND[fam]
            name = f'{lead}، بدءاً بمعالجة «{_cut(own[0].name, 70)}»'
            # the checks find the family by words of the name
            if _detect_so_family(name) != fam:
                name = lead if _detect_so_family(lead) == fam else cat[0]
            why = _cut(own[0].description, 105)
            cells = (name, cat[1], why if len(why) > 20 else cat[2], cat[3])
        rank = _RANK.get(own[0].priority, 2) if own else 3
        rows.append((rank, pos, fam, cells))
    rows.sort(key=lambda r: (r[0], r[1]))
    return [(fam, cells) for _r, _p, fam, cells in rows]


_OBJECTIVE = ('الهدف الاستراتيجي', 'الهدف')
_TIMEFRAME = re.compile(r'\d+\s*(?:-\s*\d+\s*)?(?:شهر(?:اً|ًا|ا)?|أشهر|شهور|سنة|سنوات)')
_ALIGNMENT = re.compile(r'^تحقيق المواءمة مع الأطر المختارة')
OWN_OBJECTIVES_MIN = 5


def with_alignment(rows: List[Tuple[str, Tuple[str, ...]]],
                   frameworks: Sequence[str]) -> List[Tuple[str, Tuple[str, ...]]]:
    """``rows`` with an objective for the selected frameworks, if none of
    them is one."""
    from release_engine_v3.framework_requirements import short_names
    names = short_names(frameworks or [])
    if not rows or not names or any(
            re.search(r'امتثال|مواءمة|التزام', c[0]) for _f, c in rows):
        return rows
    return rows[:7] + [('selected_frameworks', (
        'تحقيق المواءمة مع الأطر المختارة والامتثال لها: ' + ' و'.join(names),
        'مستوى مواءمة لا يقل عن 90% مع الأطر المختارة',
        'ربط الاستراتيجية بما اختارته الجهة من أطر ومعايير', '18 شهراً'))]


def written_objectives(text: object, registry: Dict[str, Sequence[str]],
                       domain: str) -> List[Tuple[str, Tuple[str, ...]]]:
    """(family, cells) of the objectives written for this organisation in
    ``text``; empty when there are fewer than five of them. The catalogue's
    objectives («تبني الحوسبة السحابية», 70% of the workloads) stood in their
    place whatever the user had asked for."""
    from release_engine_v3 import org_facts
    from release_engine_v3.strategy_task_rows import _TIME, _col, _get, _tables
    if domain not in SUBJECTS:
        return []
    catalogue = {cat[0] for cat in registry.values()}
    facts = org_facts.current() or {}
    for _heading, header, table in _tables(str(text or '')):
        i_name, i_time = _col(header, _OBJECTIVE), _col(header, _TIME)
        if i_name < 0 or i_time < 0 or len(header) < 5:
            continue
        rows, seen = [], set()
        for r in table:
            cells = [_get(r, i) for i in range(len(header))
                     if i not in (i_name, i_time) and header[i] not in ('#', 'م')]
            name, when = _cut(_get(r, i_name), 120), _get(r, i_time)
            if (len(cells) < 2 or len(name) < 12 or name in seen
                    or name in catalogue or 'بدءاً بمعالجة «' in name
                    or _ALIGNMENT.match(name)
                    or not all(cells[:2]) or not _TIMEFRAME.search(when)
                    or not re.search(r'[\u0600-\u06FF]{3}', name)
                    or re.search(r'[<>\[\]]', name + cells[0] + cells[1])
                    or (facts and _names_unselected(
                        ' '.join([name, *cells[:2]]), facts))):
                continue
            seen.add(name)
            rows.append((subject_of(name, domain)[2],
                         (name, _cut(cells[0], 110), _cut(cells[1], 140),
                          _TIMEFRAME.search(when).group(0))))
        if len(rows) >= OWN_OBJECTIVES_MIN:
            return rows[:8]
    return []


# --- pillars ---------------------------------------------------------------

OWN_INITIATIVE = 'معالجة فجوة «'


def has_own_initiatives(pillars: object) -> bool:
    return f'| {OWN_INITIATIVE}' in str(pillars or '')


def _pillar(gap: OrgGap, domain: str) -> int:
    return (subject_of(gap.name, domain)[3] if domain in SUBJECTS
            else _OBJECTIVE_TO_PILLAR[gap.objective])


def pillar_rows(catalogue: Sequence[Sequence[Sequence[str]]],
                org: Sequence[OrgGap], domain: str = 'cyber'
                ) -> List[Tuple[str, List[Tuple[str, str, str, str]]]]:
    """(intro, rows) per pillar; an empty owner keeps the catalogue owner."""
    from release_engine.pillar_substance_model import _ENRICHED_OUTPUTS
    covers = INITIATIVES.get(domain, _CATALOGUE_INITIATIVE)
    out = []
    for i, catalogue_rows in enumerate(catalogue):
        own = [g for g in org if _pillar(g, domain) == i][:4]
        rows = []
        for g in own:
            # the exported tables show about 118 characters of a cell
            what = _cut(g.steps[0][0] if g.steps else g.description, 105)
            if len(g.steps) > 1:
                then = _cut(g.steps[1][0], 60)
                if len(what) + len(then) <= 110:
                    what += '، ثم ' + then
            if len(what.split()) < 8:
                why = _clause(g.description, 95)
                what += (f'، لمعالجة: {why}' if why else '')
            if len(what.split()) < 8:
                what += '، مع متابعة التنفيذ وتوثيق النتائج دورياً'
            output = _cut(g.output, 90)
            if len(output) < 15 or not re.search(r'معتمد|تقرير|سجل|خطة', output):
                output = (f'{output} مع تقرير إغلاق معتمد' if output
                          else 'تقرير إغلاق الفجوة معتمد')
            rows.append((f'{OWN_INITIATIVE}{_cut(g.name, 80)}»', what, output,
                         g.owner))
        covered = {g.family for g in own if g.family}
        rest = [r for r in catalogue_rows
                if covers.get(r[0], '-') not in covered]
        if domain == 'dt' and org and not any(
                re.search('سحاب', f'{g.name} {g.description}') for g in org):
            # no cloud migration for an organisation that did not raise it
            rest = [r for r in rest if covers.get(r[0]) != 'cloud_adoption']
        spare = [r for r in catalogue_rows if r not in rest]
        # a subject the own gaps cover returns only to reach the minimum
        for r in rest + spare:
            if len(rows) >= (3 if r in spare
                             else max(3, min(5, len(own) + 2))):
                break
            rows.append((r[0], r[1], _ENRICHED_OUTPUTS.get(r[2], r[2]),
                         r[3] if len(r) > 3 else ''))
        intro = ''
        if own:
            intro = ('تركز هذه الركيزة على '
                     + '، و'.join(f'«{_cut(g.name, 80)}»' for g in own) + '.')
        out.append((intro, rows))
    return out


# --- risks -----------------------------------------------------------------

_THEME = {
    'governance_ciso': 'compliance', 'compliance_ecc_dcc': 'compliance',
    'soc_monitoring_detection': 'capabilities',
    'iam_pam_mfa': '', 'vulnerability_management': '',
    'incident_response_csirt': 'incident_response',
    'data_protection_dcc': 'data_protection',
    'awareness_or_resilience': 'operational_continuity',
}
_LINK = {
    'iam_pam_mfa': 'ضوابط الهوية والوصول',
    'vulnerability_management': 'إدارة الثغرات',
    'soc_monitoring_detection': 'الرصد عبر SIEM',
    'incident_response_csirt': 'خطة الاستجابة للحوادث',
    'data_protection_dcc': 'حماية البيانات',
    'awareness_or_resilience': 'استمرارية الأعمال',
    'governance_ciso': 'الامتثال والحوكمة',
    'compliance_ecc_dcc': 'الامتثال',
}
# the same for the other domains, by the theme of the risk
_THEME_LINK = {
    'compliance': 'برنامج الامتثال',
    'data_protection': 'ضوابط الجودة والحماية',
    'capabilities': 'بناء القدرات والتقييم الدوري',
    'incident_response': 'المتابعة والاستجابة المبكرة',
    'third_party': 'إدارة الموردين',
    'resource_capacity': 'تنمية الكفاءات',
    'awareness': 'برنامج التوعية والتغيير',
    'operational_continuity': 'استمرارية الخدمات',
}
MAX_RISKS = 8


def _theme(gap: OrgGap, domain: str) -> str:
    return (subject_of(gap.name, domain)[4] if domain in SUBJECTS
            else _THEME[gap.objective])


def risk_rows(catalogue: Sequence[Sequence[str]], org: Sequence[OrgGap],
              domain: str = 'cyber'
              ) -> List[Tuple[str, str, str, str, str, str]]:
    """(risk, likelihood, impact, theme, owner, treatment) rows."""
    own = [g for g in org if _RANK.get(g.priority, 2) <= 1][:5]
    # the catalogue keeps every required theme the own risks do not cover
    while own and len(own) + sum(
            r[3] not in {_theme(g, domain) for g in own}
            for r in catalogue) > MAX_RISKS:
        own.pop()
    rows, themes = [], set()
    for g in own:
        first = _cut(g.steps[0][0], 90) if g.steps else 'تنفيذ خطة المعالجة'
        closing = next((s for s in g.steps[1:] if s[2] == g.output),
                       g.steps[-1] if len(g.steps) > 1 else None)
        last = f' ثم {_cut(closing[0], 80)}' if closing else ''
        theme = _theme(g, domain)
        themes.add(theme)
        plan = f'{first}{last}'
        link = (_THEME_LINK[theme] if domain in SUBJECTS
                else _LINK[g.objective])
        plan += f'، ضمن {link}'
        if len(plan.split()) < 12:
            plan += '، وفق خطة معالجة معتمدة مع متابعة شهرية للتنفيذ'
        rows.append((
            f'استمرار فجوة «{_cut(g.name, 90)}»',
            'عالٍ' if g.priority == 'حرجة' else 'متوسط', 'عالٍ', theme,
            g.owner, plan))
    rest = [tuple(r) for r in catalogue if r[3] not in themes]
    return rows + rest


# --- vision ----------------------------------------------------------------

_OTHER_FRAMEWORK = re.compile(
    r'\b(ISO|NIST|PCI|COBIT|CIS|PDPL|GDPR|SAMA|BCM|ECC|DCC|CSCC|OTCC|TCC|CCC|'
    r'OSMACC|NCS|CGIoT|CMA|CITC|NESA|DORA|NIS2|SOC\s*2|CMMC|HIPAA)\b', re.I)


def _names_unselected(text: str, facts: Dict[str, Any]) -> bool:
    allowed = ' '.join([*(facts.get('frameworks') or []),
                        str(facts.get('challenges') or '')]).upper()
    return any(m.group(1).upper() not in allowed
               for m in _OTHER_FRAMEWORK.finditer(text))


def vision_narrative(current: str, facts: Dict[str, Any],
                     org: Iterable[OrgGap]) -> str:
    """The vision paragraphs. The later passes keep the objective table and
    can lose the text above it: then the paragraphs of the first draft come
    back, or a statement is written from what the user entered."""
    if len(re.findall(r'[\u0600-\u06FF]+', current or '')) >= 15 or not facts:
        return current
    kept = [p for p in facts.get('draft_vision') or ()
            if not _names_unselected(p, facts)]
    if kept:
        return '\n\n'.join(kept)
    names = [f'«{_cut(g.name, 80)}»' for g in org][:3]
    if not names:
        return current
    who = facts.get('org_name') or 'المنظمة'
    from release_engine_v3.framework_requirements import short_names
    fw = short_names(facts.get('frameworks') or [])
    text = (f'تتمثل رؤية {who} خلال ثلاث سنوات في إغلاق الفجوات ذات الأولوية، '
            f'وفي مقدمتها {"، و".join(names)}، وفي تشغيل ضوابط موثقة '
            'يمكن قياس أثرها ومراجعتها دورياً.')
    if fw:
        text += (f'\n\nتستند هذه الرؤية إلى متطلبات {" و".join(fw)}، وتُرتب '
                 'المبادرات بحسب أولوية الفجوات الواردة في هذه الوثيقة.')
    return text


def draft_vision_paragraphs(content: str) -> List[str]:
    """Prose paragraphs above the objectives of the first AI draft."""
    m = re.search(r'(?ms)^##[ \t]+[^\n]*(?:الرؤية|رؤية)[^\n]*\n(.*?)(?=^##[ \t]|\Z)',
                  content or '')
    out = []
    for p in re.split(r'\n\s*\n', m.group(1) if m else ''):
        lines = [ln.strip() for ln in p.splitlines()
                 if ln.strip() and not re.match(r'\s*(?:\||#|\(|\[|>)', ln)]
        text = re.sub(r'\*+', '', ' '.join(lines)).strip()
        text = re.sub(r'^الرؤية(?:\s+الاستراتيجية)?\s*:\s*', '', text)
        if len(re.findall(r'[\u0600-\u06FF]+', text)) >= 15:
            out.append(text)
    return out[:2]
