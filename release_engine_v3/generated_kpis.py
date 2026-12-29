"""The KPI section keeps the KPIs the document already has.

The canonical compiler used to write the KPI table from the catalogue alone,
so every strategy of a domain carried the same indicators, targets and
formulas, and an indicator the document had beyond the catalogue (for example
third-party risk) disappeared when the document was compiled again at export.

``merge_generated_kpis`` reads the KPI table of the incoming section and keeps
each usable row: its name, type, target, formula, source, frequency and owner.
The catalogue only fills what is missing: a cell that is empty or unusable, and
a catalogue family the incoming table does not have. Rows outside the
catalogue are kept after the catalogue families.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

_EMPTY = ('', '—', '-', '–', 'n/a', 'na', 'tbd', 'غير محدد')
_MAX_EXTRA_ROWS = 6
_OWN_FIRST_DOMAINS = ('ai', 'data', 'dt', 'global', 'erm')

_HEADER_KEYS = {
    'name': ('وصف المؤشر', 'المؤشر', 'indicator', 'kpi description', 'kpi',
             'metric'),
    'kpi_type': ('النوع', 'type'),
    'target': ('القيمة المستهدفة', 'المستهدف', 'target'),
    'formula': ('صيغة الاحتساب', 'الصيغة', 'formula'),
    'source': ('مصدر البيانات', 'مصدر البيانات/الأداة', 'المصدر', 'مصدر',
               'source'),
    'frequency': ('التكرار', 'تواتر القياس', 'دورية', 'frequency'),
    'owner': ('المالك', 'المسؤول', 'owner'),
}


def _cells(line: str) -> List[str]:
    s = line.strip()
    if s.startswith('|'):
        s = s[1:]
    if s.endswith('|'):
        s = s[:-1]
    return [c.strip() for c in s.split('|')]


def _is_rule(line: str) -> bool:
    return bool(re.fullmatch(r'\s*\|?[\s:\-|]+\|?\s*', line)) and '-' in line


# Roles the prompts name in English, for the owner cell of an Arabic table
_ROLES_AR = {
    'innovation lead': 'مسؤول الابتكار',
    'chief digital officer': 'رئيس التحول الرقمي',
    'digital transformation office': 'مكتب التحول الرقمي',
    'head of ai governance': 'رئيس حوكمة الذكاء الاصطناعي',
    'ai ethics officer': 'مسؤول أخلاقيات الذكاء الاصطناعي',
    'model risk manager': 'مدير مخاطر النماذج',
    'ai compliance lead': 'مسؤول امتثال الذكاء الاصطناعي',
    'chief data officer': 'رئيس إدارة البيانات',
    'data protection officer (dpo)': 'مسؤول حماية البيانات',
    'data governance committee': 'لجنة حوكمة البيانات',
    'data steward': 'أمين البيانات',
    'chief risk officer (cro)': 'رئيس إدارة المخاطر',
    'risk management committee': 'لجنة إدارة المخاطر',
    'risk owner': 'مالك الخطر', 'risk analyst': 'محلل المخاطر',
    'chief compliance officer (cco)': 'رئيس الالتزام',
    'standards liaison': 'منسق المعايير',
    'audit coordinator': 'منسق التدقيق',
}


def _usable(value: object) -> bool:
    return str(value or '').strip().lower() not in _EMPTY


def _usable_target(value: object) -> bool:
    v = str(value or '').strip()
    # a row whose cells moved one column has its formula in the target
    return (_usable(v) and bool(re.search(r'\d', v)) and len(v) <= 80
            and not re.search(r'[÷×]', v))


def _contradicts(row: Dict[str, str], family: str) -> bool:
    """True when the row's formula measures something else than its name
    (seen: a classification rate computed from encrypted data, a completion
    rate computed from failed phishing tests)."""
    name, formula = row.get('name') or '', row.get('formula') or ''
    if family == 'data_classification' or (
            'تصنيف' in name and 'تشفير' not in name):
        if re.search(r'مشف|شفّ|تشفير', formula):
            return True
    failed = re.search(r'فشل|أخفق', formula)
    return bool(failed) and not re.search(r'فشل|إخفاق|نقر', name)


def _usable_formula(value: object, name: str) -> bool:
    v = str(value or '').strip()
    if not _usable(v) or len(v) < 6 or len(v) > 220:
        return False
    return v != str(name or '').strip()


_PERIOD_RE = re.compile(
    r'خلال\s+(\d+)\s*(ساعة|ساعات|يوماً|يوما|يوم|أيام|دقيقة|شهراً|شهر|أشهر)')


def _name_with_target_period(name: str, target: str) -> str:
    """One period per row: «… خلال 30 يوماً» with the target «≥ 95% خلال 72
    ساعة» states two. The target is the commitment the objectives repeat."""
    stated, wanted = _PERIOD_RE.search(name), _PERIOD_RE.search(target)
    if not stated or not wanted or stated.groups() == wanted.groups():
        return name
    return name[:stated.start()] + wanted.group(0) + name[stated.end():]


_VENDOR_RISK = ('أطراف ثالثة', 'الأطراف الثالثة', 'موردين', 'مخاطر المورد',
                'third party', 'third-party', 'vendor risk')


def _kpi_type(name: str, stated: str, default: str = 'KPI') -> str:
    """A risk score (third-party / vendor risk) is a KRI, whatever the row
    says; the export checks refuse it as a KPI."""
    low = str(name or '').lower()
    if any(k in low for k in _VENDOR_RISK):
        return 'KRI'
    kt = str(stated or '').strip().upper()
    return kt if kt in ('KPI', 'KRI') else default


def parse_generated_kpi_rows(text: str) -> List[Dict[str, str]]:
    """Rows of the first KPI table of ``text`` (the main table)."""
    lines = (text or '').split('\n')
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.lstrip().startswith('|') and i + 1 < len(lines) \
                and _is_rule(lines[i + 1]):
            hdr = [h.lower() for h in _cells(ln)]
            idx: Dict[str, int] = {}
            for key, names in _HEADER_KEYS.items():
                for n in names:
                    hit = [j for j, h in enumerate(hdr) if h == n]
                    if hit:
                        idx[key] = hit[0]
                        break
            if {'name', 'target', 'formula'} <= set(idx):
                rows: List[Dict[str, str]] = []
                j = i + 2
                # Saved documents carry a blank line between the header and
                # the rows. Reading the table as empty there made the export
                # replace the organisation's indicators by the catalogue.
                while j < len(lines) and not lines[j].strip():
                    j += 1
                while j < len(lines) and lines[j].lstrip().startswith('|'):
                    c = _cells(lines[j])
                    row = {k: (c[p] if p < len(c) else '')
                           for k, p in idx.items()}
                    if _usable(row.get('name')):
                        rows.append(row)
                    j += 1
                return rows
        i += 1
    return []


def merge_generated_kpis(
        text: str,
        registry: Dict[str, Dict[str, Any]],
        order: Sequence[str],
        *,
        default_owner: str = '',
        domain: str = '',
) -> Optional[List[Dict[str, str]]]:
    """Rows for the compiled KPI table, or ``None`` when ``text`` has no
    usable KPI table (the caller then writes the catalogue as before)."""
    try:
        from release_engine.kpi_model import resolve_kpi_canonical_family
    except Exception:  # noqa: BLE001
        return None
    incoming = parse_generated_kpi_rows(text)
    if not incoming:
        return None
    # The catalogue keys and the family names of the label resolver differ
    # ('governance_maturity' / 'governance'), so both sides are compared by
    # the family the resolver gives to the label.
    canon_of: Dict[str, str] = {}
    for kf in order:
        canon_of.setdefault(
            resolve_kpi_canonical_family(registry[kf].get('label_ar', ''))
            or kf, kf)
    by_family: Dict[str, Dict[str, str]] = {}
    extras: List[Dict[str, str]] = []
    for at, row in enumerate(incoming):
        row['_at'] = at
        fam = ''
        for kf in order:
            if registry[kf].get('label_ar', '') == row.get('name', ''):
                fam = kf
                break
        if not fam:
            fam = canon_of.get(
                resolve_kpi_canonical_family(row.get('name', '')) or '', '')
        if _contradicts(row, fam):
            continue
        if fam in registry:
            if fam in by_family and domain in _OWN_FIRST_DOMAINS:
                extras.append(dict(row, family=fam))
            by_family.setdefault(fam, row)
        else:
            row = dict(row)
            row['family'] = fam
            extras.append(row)
    out: List[Dict[str, str]] = []
    own = _own_rows(extras, by_family, registry, domain, default_owner)
    if own:
        return _own_first(own, registry, order, domain, default_owner)
    for fam in order:
        reg = registry[fam]
        row = by_family.get(fam) or {}
        name = row.get('name') if _usable(row.get('name')) else reg['label_ar']
        kt = str(row.get('kpi_type') or '').strip().upper()
        freq = row.get('frequency') if _usable(row.get('frequency')) \
            else (reg.get('frequency') or 'شهري')
        owner = row.get('owner') if _usable(row.get('owner')) \
            else (reg.get('owner') or default_owner)
        if owner == freq:
            owner = reg.get('owner') or default_owner
        out.append({
            'name': name,
            'kpi_type': _kpi_type(name, kt, reg.get('kpi_type', 'KPI')),
            'target': row.get('target') if _usable_target(row.get('target'))
            else reg['target'],
            'formula': row.get('formula')
            if _usable_formula(row.get('formula'), name) else reg['formula'],
            'source': row.get('source') if _usable(row.get('source'))
            else reg['source'],
            'frequency': freq,
            'owner': owner,
            'family': fam,
        })
    seen = {r['name'] for r in out}
    kept = 0
    for row in extras:
        name = str(row.get('name') or '').strip()
        if (name in seen or kept >= _MAX_EXTRA_ROWS
                or not _usable_target(row.get('target'))
                or not _usable_formula(row.get('formula'), name)):
            continue
        kt = str(row.get('kpi_type') or '').strip().upper()
        out.append({
            'name': name,
            'kpi_type': _kpi_type(name, kt),
            'target': row['target'],
            'formula': row['formula'],
            'source': row.get('source') if _usable(row.get('source'))
            else '—',
            'frequency': row.get('frequency')
            if _usable(row.get('frequency')) else 'ربع سنوي',
            'owner': row.get('owner') if _usable(row.get('owner'))
            else default_owner,
            'family': row.get('family', ''),
        })
        seen.add(name)
        kept += 1
    for row in out:
        row['name'] = _name_with_target_period(row['name'], row['target'])
    return out


# ── The organisation's own indicators (every domain but cyber) ─────────────
_MAX_OWN = 8
_MAX_ROWS = 12
_ENOUGH_ROWS = 6
SUBJECTS_LEFT_OUT = {'dt': r'سحاب'}
_COMMON = {'نسبة', 'معدل', 'مستوى', 'متوسط', 'عدد', 'قياس', 'مؤشر', 'درجة',
           'اكتمال', 'تنفيذ', 'خلال', 'نموذج', 'نماذج', 'بيانات', 'خدمات',
           'رقمية', 'رقمي', 'ذكاء', 'اصطناعي', 'مخاطر', 'حرجة', 'عالية'}


def _words(name: str) -> set:
    out = set()
    for w in re.findall(r'[\u0621-\u064A]{3,}|[A-Za-z]{3,}',
                        re.sub(r'[\u064b-\u0652]', '', name)):
        w = re.sub(r'^(?:و|ب|ل|ف)?(?:ال|لل)', '', w)
        if w and w not in _COMMON:
            out.add(re.sub(r'(?:ات|ين|ون|ة|ي)$', '', w))
    return out


def _same_subject(a: str, b: str, domain: str) -> bool:
    """Two indicators measure one subject: same catalogue family, or the
    shorter name's own words are mostly in the longer one."""
    from release_engine_v3.domain_subjects import SUBJECTS, families_of
    if domain in SUBJECTS:
        fa, fb = families_of(a, domain), families_of(b, domain)
        if fa and fa == fb:
            return True
    wa, wb = _words(a), _words(b)
    small = min(len(wa), len(wb))
    return bool(small) and len(wa & wb) / small >= 0.6


def _own_rows(extras, by_family, registry, domain, default_owner):
    """Usable indicators of ``text`` that are not catalogue rows."""
    from release_engine_v3.domain_subjects import SUBJECTS
    if domain not in SUBJECTS:
        return []
    labels = {r.get('label_ar', '') for r in registry.values()}
    rows = [r for r in list(by_family.values()) + list(extras)
            if r.get('name', '') not in labels]
    rows.sort(key=lambda r: r.get('_at', 0))
    out: List[Dict[str, str]] = []
    for row in rows:
        name = str(row.get('name') or '').strip()
        if (not _usable_target(row.get('target'))
                or not _usable_formula(row.get('formula'), name)
                or any(o['name'] == name for o in out)):
            continue
        freq = row.get('frequency') if _usable(row.get('frequency')) \
            else 'ربع سنوي'
        owner = row.get('owner') if _usable(row.get('owner')) \
            and row.get('owner') != freq else default_owner
        owner = _ROLES_AR.get(str(owner).strip().lower(), owner)
        name = _name_with_target_period(name, row['target'])
        out.append({'name': name,
                    'kpi_type': _kpi_type(name, row.get('kpi_type', '')),
                    'target': row['target'], 'formula': row['formula'],
                    'source': row.get('source')
                    if _usable(row.get('source')) else 'سجلات الجهة المالكة',
                    'frequency': freq, 'owner': owner,
                    'family': row.get('family', '')})
    return out[:_MAX_OWN]


def _own_first(own, registry, order, domain, default_owner):
    """The organisation's indicators, then the catalogue subjects they do not
    measure, up to a table that can still be followed."""
    out = list(own)
    for fam in order:
        reg = registry[fam]
        if len(out) >= _MAX_ROWS:
            break
        if any(_same_subject(o['name'], reg['label_ar'], domain) for o in own):
            continue
        # a subject the organisation did not raise, beyond a full table
        if (len(out) >= _ENOUGH_ROWS and domain in SUBJECTS_LEFT_OUT
                and re.search(SUBJECTS_LEFT_OUT[domain], reg['label_ar'])
                and not any(re.search(SUBJECTS_LEFT_OUT[domain], o['name'])
                            for o in own)):
            continue
        out.append({
            'name': reg['label_ar'], 'kpi_type': _kpi_type(
                reg['label_ar'], reg.get('kpi_type', 'KPI')),
            'target': reg['target'], 'formula': reg['formula'],
            'source': reg['source'],
            'frequency': reg.get('frequency') or 'شهري',
            'owner': reg.get('owner') or default_owner, 'family': fam})
    return out
