"""The gap section keeps the gaps diagnosed for the organisation.

The canonical compiler wrote the gap table from the catalogue alone, so every
Arabic strategy of a domain listed the same ten gaps whatever the user entered,
and the gaps derived from the organisation's profile were discarded.

``merge_generated_gaps`` puts the organisation's own gaps first, with the steps
of their implementation guides. A catalogue gap follows only when no gap of the
organisation covers its capability family. Same principle as
``generated_kpis.merge_generated_kpis``.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from release_engine_v3.domain_subjects import SUBJECTS, families_of
from release_engine_v3.strategy_task_rows import (
    _DESCRIPTION, _GAP, _OUTPUT, _OWNER, _PRIORITY, _PRIORITY_VALUES, _TIME,
    _col, _get, _tables,
)

MAX_SPECIFIC_GAPS = 8
# Roadmap initiative that closes a gap of the organisation itself
ORG_INITIATIVE_PREFIX = 'إغلاق فجوة: '
_STEP = ('الخطوة', 'step')
_ACTION = ('الإجراء', 'action')
_RESULT = ('الناتج',) + tuple(_OUTPUT)
_PRIORITY_AR = {'critical': 'حرجة', 'high': 'عالية',
                'medium': 'متوسطة', 'low': 'منخفضة'}
_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
_PLACEHOLDER = re.compile(
    r'فجوة\s*(?:عامة|مؤقتة|\d+\s*$)|generic\s*gap|placeholder|REQUIRES_AI'
    r'|\bTBD\b|غير محدد|\[[^\]]*\]', re.I)
_GUIDE_NO = re.compile(r'(?:الفجوة(?:\s+رقم)?|Gap)\s*#?\s*(\d+)', re.I)

# What a gap's name says about the catalogue family it covers. A domain
# without an entry keeps the catalogue table until its hints are reviewed.
_FAMILY_HINTS: Dict[str, Dict[str, str]] = {
    'cyber': {
        'dlp': r'\bDLP\b|تسرب\s+البيانات|تسريب\s+البيانات',
        'data_classification': r'تصنيف\s+(?:و\S+\s+)?البيانات|جرد\s+البيانات',
        'encryption': r'تشفير|إدارة\s+المفاتيح',
        'sensitive_handling': r'(?:معالجة|تداول)\s+البيانات\s+الحساسة',
        'data_protection': r'حماية\s+البيانات',
        'ecc_governance': r'\bCISO\b|حوكمة\s+(?:ال)?أمن|حوكمة\s+سيبراني'
                          r'|هيكل\s+(?:ال)?حوكمة|الهيكل\s+التنظيمي|إدارة\s+(?:مستقلة\s+)?للأمن'
                          r'\s+السيبراني',
        'ecc_iam': r'\b(?:IAM|PAM|MFA)\b|الهوي(?:ة|ات)|هويات'
                   r'|المصادقة\s+متعددة|الصلاحيات\s+المميزة|الحسابات'
                   r'\s+(?:المميزة|الممنوحة)',
        'ecc_soc': r'\b(?:SOC|SIEM)\b|(?:ال)?مراقبة\s+(?:ال)?(?:أمنية|مستمرة)'
                   r'|الرصد\s+الأمني',
        'ecc_incident_response': r'\bCSIRT\b|(?:ال)?استجابة\s+لل?(?:ال)?حوادث',
        'ecc_vulnerability': r'ثغرات|تصحيحات|ترقيع|\bpatch',
    },
}


# A catalogue gap says a capability is missing. When the user marked the
# technology as in place, the gap is about its coverage instead:
# family -> (technology as the form names it, gap name, description).
_IN_PLACE: Dict[str, Dict[str, Tuple[str, str, str]]] = {
    'cyber': {
        'dlp': (r'\bDLP\b', 'عدم اكتمال تغطية حلول منع تسرب البيانات القائمة',
                'توسيع تغطية DLP القائم وضبط سياساته'),
        'data_classification': (
            r'تصنيف\s+البيانات|data\s+classification',
            'عدم اكتمال تصنيف وجرد البيانات الحساسة',
            'استكمال نطاق التصنيف القائم وتحديث سجل البيانات'),
        'encryption': (
            r'التشفير|encryption',
            'عدم اكتمال تغطية التشفير القائم وإدارة المفاتيح',
            'توسيع نطاق التشفير القائم وتوحيد إدارة المفاتيح'),
        'ecc_iam': (
            r'\b(?:IAM|PAM|MFA|SSO)\b|المصادقة\s+متعددة|multi-?factor',
            'عدم شمول ضوابط الهوية والوصول القائمة لجميع الأنظمة والحسابات',
            'توسيع ضوابط الهوية والوصول القائمة واستكمال ما ينقصها'),
        'ecc_soc': (
            r'\b(?:SIEM|SOC)\b|العمليات\s+الأمنية|security\s+operations',
            'عدم اكتمال تغطية المراقبة الأمنية القائمة وتشغيلها المستمر',
            'ربط الأنظمة الحرجة بالمراقبة القائمة وتطوير حالات الكشف'),
        'ecc_vulnerability': (
            r'ماسح\s+الثغرات|vulnerability\s+scann',
            'عدم انتظام معالجة الثغرات المكتشفة ضمن مدد محددة',
            'ربط نتائج المسح القائم بمدد معالجة ومتابعة'),
    },
}


def in_place_names(domain: str) -> Dict[str, str]:
    """Reworded gap name -> catalogue family."""
    return {v[1]: fam for fam, v in _IN_PLACE.get(domain, {}).items()}


def org_initiative(name: str) -> str:
    """Roadmap initiative for a gap, short enough for a roadmap cell (72)."""
    text = ORG_INITIATIVE_PREFIX + str(name or '').strip()
    if len(text) > 70:  # whole words only; the gap table has the full name
        text = text[:71].rsplit(' ', 1)[0]
    return text


def is_org_initiative(name: object) -> bool:
    """True for an initiative that comes from the user's own input: a gap of
    the organisation, or a requirement of a framework they selected."""
    from release_engine_v3.framework_requirements import (
        is_requirement_initiative,
    )
    return (str(name or '').strip().startswith(ORG_INITIATIVE_PREFIX.strip())
            or is_requirement_initiative(name))


# Role names the AI leaves in English inside an Arabic document
_ROLES_AR = (
    (r'Cyber\s*security\s+Governance\s+(?:Lead|Manager|Officer)',
     'مدير حوكمة الأمن السيبراني'),
    (r'Data\s+Protection\s+(?:Lead|Manager|Officer)', 'مسؤول حماية البيانات'),
    (r'(?:Chief\s+)?Compliance\s+(?:Lead|Manager|Officer)', 'مدير الامتثال'),
    (r'(?:Third[- ]Party|Vendor)\s+Risk\s+(?:Lead|Manager|Officer)',
     'مدير مخاطر الموردين'),
    (r'Business\s+Continuity\s+(?:Lead|Manager|Officer)',
     'مدير استمرارية الأعمال'),
    (r'Vulnerability\s+(?:Management\s+)?(?:Lead|Manager|Officer)',
     'مدير الثغرات'),
    (r'Network\s+Security\s+(?:Lead|Manager|Officer)', 'مدير أمن الشبكات'),
    (r'IT\s+(?:Lead|Manager|Director)', 'مدير تقنية المعلومات'),
    (r'Risk\s+(?:Lead|Manager|Officer)', 'مدير المخاطر'),
    (r'IAM(?:/PAM)?\s+(?:Lead|Manager)', 'مدير IAM/PAM'),
    (r'SOC\s+(?:Lead|Manager)', 'مدير SOC'),
    (r'CSIRT\s+(?:Lead|Manager)', 'قائد CSIRT'),
)


def arabic_role(text: object) -> str:
    out = str(text or '')
    for pat, role in _ROLES_AR:
        out = re.sub(rf'\b{pat}\b', role, out, flags=re.I)
    return out


def _catalogue_steps(family: str, action: str, owner: str,
                     in_place: bool) -> List[Dict[str, str]]:
    """Guide of a catalogue gap: the steps of its own subject, or the steps
    that extend a technology which is already in place."""
    if in_place:
        raw = (
            ('حصر ما لا تغطيه القدرة القائمة من أنظمة وحسابات وبيانات',
             owner, '1-2 شهر', 'قائمة معتمدة بما هو خارج التغطية'),
            (action, owner, '2-6 أشهر', 'تغطية موسعة موثقة'),
            ('قياس نسبة التغطية دورياً ومعالجة النقص', owner, 'ربع سنوي',
             'تقرير تغطية'))
    else:
        from release_engine_v3.document_gap_links import GUIDE_FAMILY
        from release_engine_v3.rel34_visible_output_quality import (
            CYBER_GAP_ACTION_CATALOG,
        )
        raw = next((e['steps'] for e in CYBER_GAP_ACTION_CATALOG
                    if GUIDE_FAMILY.get(e['key']) == family), ())
    return [dict(zip(('action', 'owner', 'timeframe', 'output'), s))
            for s in raw]


def _closing_steps(action: str, name: str, owner: str
                   ) -> List[Dict[str, str]]:
    """Guide of a gap that came without steps: do, apply, prove, close."""
    return [dict(zip(('action', 'owner', 'timeframe', 'output'), s)) for s in (
        (action, owner, '1-4 أشهر', 'خطة ومخرجات معتمدة'),
        ('التطبيق على النطاق الذي ظهرت فيه الفجوة وتدريب المعنيين', owner,
         '4-8 أشهر', 'سجل تطبيق وتدريب'),
        ('قياس النتيجة ومعالجة الملاحظات واعتماد الإغلاق', owner,
         '8-12 شهراً', f'إغلاق فجوة {name}'))]


def repeats_catalogue(name: str, challenges: str, domain: str = 'cyber'
                      ) -> bool:
    """True when the catalogue roadmap already has the initiative that closes
    this gap (a CISO, a SOC, a response team …) and the user did not state
    the gap as a challenge of their own."""
    fams = (set(families_of(name, domain)) if domain in SUBJECTS else
            {f for f, pat in _ROADMAP_SUBJECT.items()
             if re.search(pat, name, re.I)})
    if not fams:
        return False
    words = {re.sub(r'^(?:و|ب|ل|ف)?(?:ال)?', '', w)
             for w in re.findall(r'[\u0600-\u06FFA-Za-z]{4,}', name)}
    said = {re.sub(r'^(?:و|ب|ل|ف)?(?:ال)?', '', w)
            for w in re.findall(r'[\u0600-\u06FFA-Za-z]{4,}', challenges)}
    return len({w for w in words & said if len(w) > 2}) < 2


_ROADMAP_SUBJECT = {
    'ecc_governance': r'\bCISO\b|هيكل\s+(?:ال)?حوكمة',
    'ecc_iam': r'\b(?:IAM|PAM|MFA)\b|إدارة\s+الهوي(?:ة|ات)\s+والوصول',
    'ecc_soc': r'\b(?:SOC|SIEM)\b|مركز\s+العمليات\s+الأمنية',
    'ecc_incident_response': r'\bCSIRT\b|فريق\s+(?:ال)?استجابة',
    'ecc_vulnerability': r'(?:برنامج|إدارة)\s+(?:إدارة\s+)?الثغرات',
    'dlp': r'\bDLP\b',
    'data_classification': r'تصنيف\s+(?:وجرد\s+)?البيانات',
}


def has_own_gaps(domain: str) -> bool:
    """True when the organisation's gaps can be placed in this domain."""
    return domain in _FAMILY_HINTS or domain in SUBJECTS


def _norm(text: object) -> str:
    return re.sub(r'\s+', ' ', re.sub(r'[*_`]', '', str(text or ''))).strip()


def _usable_name(name: str) -> bool:
    return (8 <= len(name) <= 160 and not _PLACEHOLDER.search(name)
            and bool(re.search(r'[\u0600-\u06FF]{3}', name)))


def covered_families(name: str, domain: str) -> List[str]:
    if domain in SUBJECTS:
        return families_of(name, domain)
    return [fam for fam, pat in _FAMILY_HINTS.get(domain, {}).items()
            if re.search(pat, name, re.I)]


def _guides(text: str) -> List[Tuple[str, str, List[Dict[str, str]]]]:
    """(gap number, heading, steps) of each implementation guide."""
    out = []
    for heading, hdr, rows in _tables(text):
        i_step, i_action = _col(hdr, _STEP), _col(hdr, _ACTION)
        m = _GUIDE_NO.search(heading)
        if i_step < 0 or i_action < 0 or not m:
            continue
        steps = [{'action': _norm(_get(r, i_action)),
                  'owner': arabic_role(_norm(_get(r, _col(hdr, _OWNER)))),
                  'timeframe': _norm(_get(r, _col(hdr, _TIME))),
                  'output': _norm(_get(r, _col(hdr, _RESULT)))}
                 for r in rows if _get(r, i_action)]
        if steps:
            out.append((m.group(1), _norm(heading), steps))
    return out


_WORD = re.compile(r'[\u0621-\u064aA-Za-z]{3,}')
_VAGUE = {'غياب', 'ضعف', 'قصور', 'عدم', 'دون', 'بيانات', 'نظام', 'أنظمة',
          'الأمن', 'السيبراني', 'السيبرانية', 'خطة', 'على', 'عند', 'إلى',
          'إدارة', 'قدرات', 'ضوابط'}


def _stems(text: str) -> set:
    plain = re.sub(r'[\u064b-\u0652\u0640]', '', str(text or ''))
    plain = re.sub('[أإآ]', 'ا', plain)
    vague = {re.sub('[أإآ]', 'ا', w) for w in _VAGUE}
    plain = re.sub(r'اجهزة', 'جهاز', plain)
    return {re.sub(r'(?:ية|ات|ين|ون|ة|ي)$', '',
                   re.sub(r'^(?:وال|بال|لل|ال)', '', w)).lower()
            for w in _WORD.findall(plain) if w not in vague}


def closing_output(name: str, outputs: Sequence[str]) -> str:
    """The output that shows the gap ``name`` is closed: the last step's when
    it speaks of the gap (or no step does), else that of the step after the
    first (which only takes stock) that shares most words with the gap."""
    outs = [str(o or '').strip() for o in outputs]
    outs = [o for o in outs[1:] if o] or [o for o in outs if o]
    if not outs:
        return ''
    subject = _stems(name)
    shared = [len(subject & _stems(o)) for o in outs]
    if shared[-1] or not any(shared):
        return outs[-1]
    return outs[shared.index(max(shared))]


def parse_generated_gaps(text: str) -> List[Dict[str, Any]]:
    """Rows of the gap table of ``text`` with their guide steps."""
    guides = _guides(text)
    for _h, hdr, rows in _tables(text):
        i_gap, i_prio = _col(hdr, _GAP), _col(hdr, _PRIORITY)
        if i_gap < 0 or i_prio < 0:
            continue
        out = []
        for n, r in enumerate(rows, 1):
            name = _norm(_get(r, i_gap))
            if not name:
                continue
            number = r[0].strip() if r[0].strip().isdigit() else str(n)
            # by name first: a renumbered table keeps its own guide
            steps = next((s for _n, h, s in guides if name in h), None)
            if steps is None:
                steps = next((s for g, h, s in guides
                              if g == number and not re.search(
                                  r'[:：]\s*\S', h)), [])
            out.append({
                'name': name,
                'description': _norm(_get(r, _col(hdr, _DESCRIPTION))),
                'priority': _PRIORITY_VALUES.get(
                    _get(r, i_prio).lower(), 'medium'),
                'steps': steps})
        return out
    return []


ENOUGH_OWN_GAPS = 5


def _catalogue_wanted(text: str, registry: Dict[str, Dict[str, str]],
                      domain: str, own: int) -> Optional[set]:
    """The catalogue families that may join the organisation's own gaps;
    ``None`` for all of them.

    With five gaps of its own, a hospital was still told that it lacked a
    cloud migration and process automation. Only what its selected frameworks
    ask for is added then, and what a saved document already lists."""
    if domain not in SUBJECTS or own < ENOUGH_OWN_GAPS:
        return None
    from release_engine_v3 import org_facts
    facts = org_facts.current()
    if not facts:
        return {f for f, spec in registry.items()
                if spec['gap_label'] in (text or '')}
    return {fam for topic in facts.get('topics') or ()
            for fam in families_of(topic, domain)}


def merge_generated_gaps(
        text: str,
        registry: Dict[str, Dict[str, str]],
        order: Sequence[str],
        *,
        domain: str,
        technologies: Sequence[str] = (),
) -> Optional[List[Dict[str, Any]]]:
    """Rows for the compiled gap table, or ``None`` when the catalogue table
    is to be written as before (no reviewed hints for the domain, or no gap of
    the organisation in ``text``)."""
    if not has_own_gaps(domain):
        return None
    catalogue = {registry[f]['gap_label'] for f in order}
    reworded = in_place_names(domain)
    in_place = {
        fam for fam, (pat, _n, _d) in _IN_PLACE.get(domain, {}).items()
        if any(re.search(pat, str(t), re.I) for t in technologies or ())}
    seen, specific = set(), []
    for row in parse_generated_gaps(text):
        name = row['name']
        if name in reworded:          # a saved document compiled again
            in_place.add(reworded[name])
            continue
        if name in catalogue or name in seen or not _usable_name(name):
            continue
        seen.add(name)
        specific.append(row)
    if not specific and not in_place:
        return None
    specific = sorted(specific, key=lambda r: _RANK[r['priority']])[
        :MAX_SPECIFIC_GAPS]

    out, covered = [], set()
    for row in specific:
        fams = [f for f in covered_families(row['name'], domain)
                if f in registry]
        covered.update(fams)
        spec = registry[fams[0]] if fams else {}
        owner = next((s['owner'] for s in row['steps'] if s['owner']),
                     spec.get('owner') or registry[order[-1]]['owner'])
        steps = [dict(s, owner=s['owner'] or owner,
                      timeframe=s['timeframe'] or '6-12 شهراً',
                      output=s['output'] or f'إغلاق فجوة {row["name"]}')
                 for s in row['steps']]
        out.append({
            'name': row['name'],
            'description': row['description'] or spec.get('description')
            or row['name'],
            'priority': _PRIORITY_AR[row['priority']],
            'status': 'مفتوحة', 'family': fams[0] if fams else '',
            'framework': spec.get('framework', ''),
            'steps': steps or _closing_steps(
                spec.get('treatment')
                or f'إعداد وتنفيذ خطة معالجة فجوة «{row["name"]}»',
                row['name'], owner),
            'specific': True})
    wanted = _catalogue_wanted(text, registry, domain, len(specific))
    for fam in order:
        if fam in covered or (wanted is not None and fam not in wanted):
            continue
        spec = registry[fam]
        steps = _catalogue_steps(
            fam, _IN_PLACE[domain][fam][2] if fam in in_place else '',
            spec['owner'], fam in in_place) if domain == 'cyber' else []
        if fam in in_place:
            _pat, name, action = _IN_PLACE[domain][fam]
            spec = dict(spec, gap_label=name, description=action,
                        treatment=action, priority='متوسطة')
        out.append({
            'name': spec['gap_label'], 'description': spec['description'],
            'priority': spec['priority'], 'status': spec['status'],
            'family': fam, 'framework': spec['framework'],
            'steps': steps or _closing_steps(
                spec['treatment'], spec['gap_label'], spec['owner']),
            'specific': False})
    return out
