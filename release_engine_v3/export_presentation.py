"""Presentation fixes applied to the export model (PDF and Word).

Each function below answers one defect seen in a document exported on the
staging site (Arabic cyber strategy, ISO 27001 + NIST CSF, 2026-12-23).
They change how the document reads, never what the gates validate: the
canonical sections are untouched.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional

# --- 1. internal framework codes ------------------------------------------
# "ISO27001", "NIST_CSF" are registry keys. A reader should see the
# framework's name.

_CODE_LABELS = {
    'ISO27001': 'ISO 27001',
    'ISO27002': 'ISO 27002',
    'ISO22301': 'ISO 22301',
    'SAMA_BCM': 'SAMA BCM',
    'ISO31000': 'ISO 31000',
    'ISO42001': 'ISO/IEC 42001',
    'NIST_CSF': 'NIST CSF',
    'NIST_AI_RMF': 'NIST AI RMF',
    'COSO_ERM': 'COSO ERM',
    'EU_AI_ACT': 'EU AI Act',
    'PCI_DSS': 'PCI DSS',
    'CIS_CONTROLS': 'CIS Controls',
}
_CODE_RE = re.compile(
    r'(?<![A-Za-z0-9_])(' + '|'.join(
        sorted(map(re.escape, _CODE_LABELS), key=len, reverse=True))
    + r')(?![A-Za-z0-9_])')
# model fields other code reads back by key
_KEY_FIELDS = frozenset({
    'key', 'frameworks_keys', 'frameworks_explicit_input', 'schema',
    'schema_keys', 'render_mode', 'rendered_by'})


def framework_code_label(code: object) -> str:
    return _CODE_LABELS.get(str(code or '').strip(), str(code or '').strip())


def is_internal_framework_code(code: object) -> bool:
    return str(code or '').strip() in _CODE_LABELS


def replace_framework_codes(text: object) -> str:
    return _CODE_RE.sub(lambda m: _CODE_LABELS[m.group(1)], str(text or ''))


def scope_framework_heading(key: object, display: object,
                            lang: str = 'ar') -> str:
    """Heading of one framework in the scope section.

    "NCA ECC (…) (ECC)" keeps its acronym; "ISO/IEC 27001 (ISO27001)" does
    not repeat a registry code after the name.
    """
    key = str(key or '').strip()
    disp = str(display or key).strip()
    if not key or is_internal_framework_code(key) or key == disp:
        return disp
    if str(lang or '').lower().startswith('ar'):
        return f'{disp} ({key})'
    return f'{key} — {disp}'


def _walk(obj: Any, fn: Callable[[str], str], skip=_KEY_FIELDS) -> Any:
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, dict):
        return {k: (v if (k in skip or str(k).startswith('_'))
                    else _walk(v, fn, skip))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_walk(v, fn, skip) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_walk(v, fn, skip) for v in obj)
    return obj


# --- 2. comparison signs next to numbers ----------------------------------
# In a right-to-left sentence the bidi algorithm mirrors "≤" into "≥" (and
# "<" into ">"): "≤ 4 ساعات" printed as "≥ 4 ساعات", the opposite meaning.
# Arabic text states the comparison in words, which cannot be mirrored.

_CMP_WORDS_AR = {'≤': 'لا يتجاوز', '<': 'أقل من',
                 '≥': 'لا يقل عن', '>': 'أكثر من',
                 '<=': 'لا يتجاوز', '>=': 'لا يقل عن'}
_CMP_RE = re.compile(r'[\u200e\u200f]*(<=|>=|[≤≥<>])\s*(?=[\d٠-٩])')


def bind_comparison_signs(text: object) -> str:
    """Write "≤ 4 ساعات" as "لا يتجاوز 4 ساعات" (Arabic documents only)."""
    s = str(text or '')
    if not s:
        return s
    return _CMP_RE.sub(lambda m: _CMP_WORDS_AR[m.group(1)] + ' ', s)


# --- 3. draft banner -------------------------------------------------------

def drop_blockquote_lines(paragraphs: Iterable[str]) -> List[str]:
    """Remove markdown blockquote lines ("> …") from prose paragraphs.

    The drafting-mode banner is a blockquote meant for the on-screen
    preview; in an exported file it printed as raw "> 🟡 …" lines. The cover
    and document-control card already state the document status.
    """
    out: List[str] = []
    for p in paragraphs or []:
        kept = [ln for ln in str(p).split('\n')
                if not ln.lstrip().startswith('>')]
        joined = '\n'.join(kept).strip()
        if joined:
            out.append(joined)
    return out


# --- 4. traceability: groups that ended up with the same title -------------

def merge_same_title_tables(tables: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Tables with the same title and header become one table.

    The catalogue groups traceability rows by its two default frameworks;
    once both groups are named after the user's selection the two groups
    carried the same heading twice.
    """
    out: List[Dict[str, Any]] = []
    index: Dict[tuple, int] = {}
    for t in tables or []:
        if not isinstance(t, dict):
            out.append(t)
            continue
        key = (str(t.get('title') or ''), tuple(map(str, t.get('header') or [])),
               str(t.get('schema') or ''))
        if key[0] and key in index:
            tgt = dict(out[index[key]])
            tgt['rows'] = list(tgt.get('rows') or []) + list(t.get('rows') or [])
            if isinstance(tgt.get('bound_rows'), list):
                tgt['bound_rows'] = (list(tgt['bound_rows'])
                                     + list(t.get('bound_rows') or []))
            out[index[key]] = tgt
            continue
        index[key] = len(out)
        out.append(t)
    return out


# --- 5. risk register: the owner is its own column -------------------------

_OWNER_TAIL_RE = re.compile(
    r'\s*[—–-]\s*(?:المالك|Owner)\s*[:：]\s*[^|]*$', re.IGNORECASE)


def strip_owner_tail(text: object) -> str:
    return _OWNER_TAIL_RE.sub('', str(text or '')).strip()


# --- 6. voluntary standards are not "binding" ------------------------------

_VOLUNTARY_RE = re.compile(
    r'ISO|NIST|CIS\b|COBIT|COSO|PCI|TOGAF|ITIL|CSA\b', re.IGNORECASE)
_MANDATORY_RE = re.compile(
    r'NCA|SAMA|SDAIA|NDMO|PDPL|DGA|CMA|CITC|CST|GDPR|NIS2|DORA|HIPAA|'
    r'EU AI Act|FISMA|FedRAMP|NERC|CMMC', re.IGNORECASE)


def selection_is_voluntary(selected: Iterable[Any]) -> bool:
    names = [str(f) for f in (selected or []) if str(f).strip()]
    if not names:
        return False
    return (all(_VOLUNTARY_RE.search(n) for n in names)
            and not any(_MANDATORY_RE.search(n) for n in names))


def voluntary_wording(text: object, lang: str = 'ar') -> str:
    """Reword the regulatory-context sentences for adopted standards."""
    s = str(text or '')
    if str(lang or '').lower().startswith('ar'):
        s = re.sub(
            r'يفرض الإطار التنظيمي المُ?طبَّ?ق على\s+(.+?)\s+—\s+وعلى رأسه '
            r'متطلبات\s+(.+?)\s+المعمول بها في\s+(.+?)\s+—\s+التزامات '
            r'محدّ?دة على',
            r'تعتمد \1 المعايير المرجعية \2 اختيارًا في \3، وهي تضع '
            r'متطلبات محددة على', s)
        _d = '[\u064B-\u0652]*'   # optional short vowels
        s = re.sub(
            f'الأ{_d}ط{_d}ر{_d} التنظيمية المختارة '
            f'الم{_d}ل{_d}ز{_d}م{_d}ة',
            'المعايير المرجعية المختارة', s)
    else:
        s = re.sub(r'selected regulatory frameworks binding\s+',
                   'reference standards adopted by ', s, flags=re.I)
    return s


# --- 7. gap guides: every guide carries its gap number ---------------------

_GUIDE_NUM_RE = re.compile(r'(?:الفجوة|Gap)\s+(?:رقم\s+)?(\d+)', re.I)


def number_gap_guides(tables: Iterable[Dict[str, Any]],
                      gap_names: Iterable[str]) -> List[Dict[str, Any]]:
    """Give un-numbered guides the number and name of their gap.

    Applies only when there is one guide per gap, in the same order."""
    tables = list(tables or [])
    names = [str(n).strip() for n in (gap_names or []) if str(n).strip()]
    if not tables or len(tables) != len(names):
        return tables
    out = []
    for i, t in enumerate(tables, 1):
        if not isinstance(t, dict):
            out.append(t)
            continue
        title = str(t.get('title') or '')
        if title and not _GUIDE_NUM_RE.search(title):
            t = dict(t)
            if re.search(r'[\u0600-\u06FF]', title):
                t['title'] = f'دليل تطبيق الفجوة {i}: {names[i - 1]}'
            else:
                t['title'] = f'Gap {i} implementation guide: {names[i - 1]}'
        out.append(t)
    return out


# --- 8. KPI guides: the interpretation step quotes the KPI's own target ----

_KPI_NUM_RE = re.compile(r'(?:رقم|No\.?|#)\s*(\d+)', re.I)
_LEAD_THRESHOLD_RE = re.compile(
    r'^\s*(?:[≤≥<>]=?|لا يتجاوز|لا يقل عن|أقل من|أكثر من)\s*[\d٠-٩]+(?:[.,٫][\d٠-٩]+)?\s*%?\s*'
    r'(?:دقيقة|دقائق|ساعة|ساعات|يوم|أيام|minutes?|hours?|days?)?\s*'
    r'(?:\([^)]*\)\s*)?')


def align_kpi_guide_thresholds(guide_tables: Iterable[Dict[str, Any]],
                               targets_by_number: Dict[str, str]
                               ) -> List[Dict[str, Any]]:
    """A guide step that opens with a threshold uses the KPI's target.

    Seen: target "< 4 ساعات" in the KPI table, "≤ 15 دقيقة" in its guide."""
    out = []
    for t in guide_tables or []:
        if not isinstance(t, dict):
            out.append(t)
            continue
        m = _KPI_NUM_RE.search(str(t.get('title') or ''))
        target = (targets_by_number.get(m.group(1)) if m else '') or ''
        target = str(target).strip()
        if not target or not re.match(
                r'^\s*(?:[≤≥<>]|أقل من|أكثر من|لا يقل عن|لا يتجاوز)', target):
            out.append(t)
            continue
        rows = []
        changed = False
        for r in (t.get('rows') or []):
            r = list(r)
            if len(r) > 1 and _LEAD_THRESHOLD_RE.match(str(r[1])):
                tail = _LEAD_THRESHOLD_RE.sub('', str(r[1]), count=1).strip()
                # "≥ 95% خلال 72 ساعة": the words after the number are part of
                # the target and may already follow it in the step.
                rest = _LEAD_THRESHOLD_RE.sub('', target, count=1).strip()
                while rest and (tail == rest or tail.startswith(rest + ' ')):
                    tail = tail[len(rest):].strip()
                new = f'{target} {tail}'.strip()
                if new != str(r[1]).strip():
                    r[1] = new
                    changed = True
            rows.append(r)
        if changed:
            t = dict(t)
            t['rows'] = rows
        out.append(t)
    return out


def _is_leak_count(name: str, formula: str) -> bool:
    return 'حوادث تسرب' in name and not re.search(r'[÷/×]', formula)


LEAK_GUIDE_AR = {
    'method': 'حصر حوادث تسرب البيانات الحرجة المسجلة خلال الفترة',
    'evidence': 'سجل حوادث DLP وتقارير التحقيق في الحوادث',
    'interpret': 'يحقق الحد المستهدف',
}


def align_guide_steps(guides: Iterable[Dict[str, Any]],
                      kpi_rows: Iterable[List[Any]]) -> List[Dict[str, Any]]:
    """Guide steps that describe another indicator than the table's row.

    * the number of leak incidents was assessed by "evaluating compliance
      with the reference frameworks", the steps of the coverage ratio the
      row held before it was renamed;
    * the tool of the formula step is the data source of the table."""
    by_num = {str(r[0]).strip(): [str(c).strip() for c in r]
              for r in (kpi_rows or []) if len(r) > 5}
    out = []
    for g in guides or []:
        m = (_KPI_NUM_RE.search(str(g.get('title') or ''))
             if isinstance(g, dict) else None)
        ref = by_num.get(m.group(1)) if m else None
        rows = [list(r) for r in (g.get('rows') or [])] if ref else []
        at = next((i for i, r in enumerate(rows)
                   if len(r) > 4 and _GUIDE_FORMULA_RE.match(str(r[1]))), -1)
        if at < 0:
            out.append(g)
            continue
        old_tool = str(rows[at][2]).strip()
        if ref[5] and old_tool != ref[5]:
            for r in rows:
                if len(r) > 2 and str(r[2]).strip() == old_tool:
                    r[2] = ref[5]
        if _is_leak_count(ref[1], ref[4]) and at == 1 and len(rows) == 3:
            rows[0][1] = LEAK_GUIDE_AR['method']
            rows[0][4] = LEAK_GUIDE_AR['evidence']
            rows[2][1] = f"تسجيل {ref[3]} {LEAK_GUIDE_AR['interpret']}"
        out.append(dict(g, rows=rows))
    return out


# --- 9. "label:\nbody" paragraphs ------------------------------------------

def join_label_line(paragraph: object) -> str:
    """"مبررات التقييم:\\nتقييم مبني…" reads as one sentence."""
    s = str(paragraph or '')
    return re.sub(r'^([^\n:：]{2,40}[:：])\s*\n\s*', r'\1 ', s, count=1)


# --- 10. roadmap rows in phase order ---------------------------------------

_PHASE_RE = re.compile(r'(?:المرحلة|Phase)\s*(\d+)', re.I)


def sort_roadmap_rows_by_phase(table: Dict[str, Any]) -> Dict[str, Any]:
    """Phase 1 rows, then phase 2, then phase 3 (order inside a phase kept).

    Seen: a phase-3 initiative printed between phase-2 rows."""
    if not isinstance(table, dict):
        return table
    rows = list(table.get('rows') or [])
    keys = []
    for r in rows:
        m = _PHASE_RE.search(str(r[0]) if r else '')
        if not m:
            return table            # unknown layout: leave it alone
        keys.append(int(m.group(1)))
    if keys == sorted(keys):
        return table
    order = sorted(range(len(rows)), key=lambda i: (keys[i], i))
    out = dict(table)
    out['rows'] = [rows[i] for i in order]
    if (isinstance(table.get('bound_rows'), list)
            and len(table['bound_rows']) == len(rows)):
        out['bound_rows'] = [table['bound_rows'][i] for i in order]
    return out


# --- 11. KPI table and KPI guides say the same thing -----------------------

_GUIDE_FORMULA_RE = re.compile(
    r'^\s*(?:تطبيق صيغة الاحتساب|Apply the formula)\s*[:：]\s*(.+)$', re.I)
_PHISHING_FAIL_FORMULA_AR = ('(عدد الموظفين الذين فشلوا في اختبار التصيد ÷ '
                             'إجمالي الموظفين المختبَرين) × 100')
_PHISHING_FAIL_FORMULA_EN = ('(Employees failing phishing test ÷ employees '
                             'tested) × 100')


def _guide_formula(guide: Dict[str, Any]) -> str:
    for r in (guide.get('rows') or []):
        if len(r) > 1:
            m = _GUIDE_FORMULA_RE.match(str(r[1]))
            if m:
                # "… × 100 — منع تسرب البيانات وفق …" : the formula only
                return re.split(r'\s+[—–]\s+', m.group(1).strip())[0].strip()
    return ''


def reconcile_kpis(kpi_block: Dict[str, Any], guides: List[Dict[str, Any]],
                   lang: str = 'ar'):
    """Make the KPI table, the formula table and the guides agree.

    Seen on staging:
    * KPI 7 named "phishing failure rate, < 5%" with a formula counting the
      employees who passed, and a guide still titled "success rate";
    * KPIs 10 and 11 (encryption, DLP) carrying one identical formula.
    The KPI table is the reference for names and targets; a formula shared
    by two KPIs is replaced by each KPI's own formula from its guide.
    Returns ``(kpi_block, guides)``."""
    if not isinstance(kpi_block, dict):
        return kpi_block, guides
    ar = str(lang or '').lower().startswith('ar')
    tables = [dict(t) if isinstance(t, dict) else t
              for t in (kpi_block.get('tables') or [])]
    main = next((t for t in tables if isinstance(t, dict)
                 and t.get('schema') == 'kpi_main'), None)
    if not main:
        return kpi_block, guides
    rows = [list(r) for r in (main.get('rows') or [])]
    by_num: Dict[str, Dict[str, Any]] = {}
    for g in guides or []:
        if isinstance(g, dict):
            m = _KPI_NUM_RE.search(str(g.get('title') or ''))
            if m:
                by_num[m.group(1)] = g
    # "… × 100 — منع تسرب البيانات وفق ضوابط …": the cell holds the formula
    # only; the remark after the dash is not part of the calculation
    for r in rows:
        if len(r) > 4:
            head = re.split(r'\s+[—–]\s+', str(r[4]).strip())[0].strip()
            if head != str(r[4]).strip() and re.search(r'[÷/×]', head):
                r[4] = head
    # a formula used by more than one KPI → each KPI's own formula
    seen: Dict[str, int] = {}
    for r in rows:
        if len(r) > 4:
            seen[str(r[4]).strip()] = seen.get(str(r[4]).strip(), 0) + 1
    for r in rows:
        if len(r) > 4 and seen.get(str(r[4]).strip(), 0) > 1:
            own = _guide_formula(by_num.get(str(r[0]).strip(), {}))
            if own:
                r[4] = own
    # phishing failure KRI: the formula counts failures too
    for r in rows:
        if len(r) > 4:
            name, formula = str(r[1]), str(r[4])
            if (('فشل' in name and 'ناجح' in formula)
                    or ('failure' in name.lower()
                        and ('success' in formula.lower()
                             or 'passing' in formula.lower()))):
                r[4] = (_PHISHING_FAIL_FORMULA_AR if ar
                        else _PHISHING_FAIL_FORMULA_EN)
    main['rows'] = rows
    formulas = {str(r[0]).strip(): (str(r[1]), str(r[4]))
                for r in rows if len(r) > 4}
    for t in tables:
        if isinstance(t, dict) and t.get('schema') == 'kpi_formula':
            frows = []
            for r in (t.get('rows') or []):
                r = list(r)
                ref = formulas.get(str(r[0]).strip() if r else '')
                if ref and len(r) > 2:
                    r[2] = ref[1]
                frows.append(r)
            t['rows'] = frows
    out_block = dict(kpi_block)
    out_block['tables'] = tables
    # guides follow the table: name in the title, formula in the step
    out_guides = []
    for g in guides or []:
        if not isinstance(g, dict):
            out_guides.append(g)
            continue
        m = _KPI_NUM_RE.search(str(g.get('title') or ''))
        ref = formulas.get(m.group(1)) if m else None
        if not ref:
            out_guides.append(g)
            continue
        g = dict(g)
        title = str(g.get('title') or '')
        head = re.split(r'[:：]', title, maxsplit=1)[0]
        g['title'] = f'{head}: {ref[0]}'
        grows = []
        for r in (g.get('rows') or []):
            r = list(r)
            if len(r) > 1:
                fm = _GUIDE_FORMULA_RE.match(str(r[1]))
                if fm and fm.group(1).strip() != ref[1].strip():
                    lead = str(r[1])[:fm.start(1)]
                    r[1] = lead + ref[1]
            grows.append(r)
        g['rows'] = grows
        out_guides.append(g)
    return out_block, out_guides


# --- 11b. a guide for every KPI ----------------------------------------------

def ensure_guide_for_every_kpi(kpi_block: Dict[str, Any],
                               guides: List[Dict[str, Any]],
                               lang: str = 'ar') -> List[Dict[str, Any]]:
    """Every row of the KPI table has an assessment guide in the appendix.

    A KPI the document has beyond the usual set arrives without a guide; its
    guide is written from its own row (source, formula, target, owner)."""
    ar = str(lang or '').lower().startswith('ar')
    main = next((t for t in (kpi_block.get('tables') or [])
                 if isinstance(t, dict) and t.get('schema') == 'kpi_main'),
                None)
    guides = [g for g in (guides or [])]
    if not main or not guides:
        return guides
    have = set()
    for g in guides:
        if isinstance(g, dict):
            title = str(g.get('title') or '')
            m = (_KPI_NUM_RE.search(title)
                 or re.search(r'\bKPI\s+(\d+)\b', title, re.I))
            if m:
                have.add(m.group(1))
    if not have:
        # guide titles that carry no number cannot be matched to rows
        return guides
    header = list((guides[0] or {}).get('header') or (
        ['الخطوة', 'الإجراء', 'الأداة / النظام', 'المسؤول', 'الناتج'] if ar
        else ['Step', 'Action', 'Tool / System', 'Owner', 'Output']))
    template = {k: v for k, v in (guides[0] or {}).items()
                if k not in ('title', 'rows', 'header')}
    for r in (main.get('rows') or []):
        if len(r) < 8 or str(r[0]).strip() in have:
            continue
        num, name, target, formula, source, owner = (
            str(r[0]).strip(), str(r[1]).strip(), str(r[3]).strip(),
            str(r[4]).strip(), str(r[5]).strip(), str(r[7]).strip())
        if ar:
            title = f'دليل تقييم المؤشر رقم {num}: {name}'
            rows = [
                ['1', 'جمع بيانات القياس من المصدر المحدد للفترة',
                 source, owner, 'سجلات القياس المعتمدة'],
                ['2', f'تطبيق صيغة الاحتساب: {formula}',
                 source, owner, 'قيمة المؤشر'],
                ['3', f'{target} يحقق الحد المستهدف', '—', owner,
                 'تقرير التقييم'],
            ]
        else:
            title = f'KPI {num} Assessment Guide: {name}'
            rows = [
                ['1', 'Collect the measurement data from the stated source '
                      'for the period', source, owner,
                 'Approved measurement records'],
                ['2', f'Apply the formula: {formula}', source, owner,
                 'KPI value'],
                ['3', f'{target} meets the target', '—', owner,
                 'Assessment report'],
            ]
        g = dict(template)
        g.update({'title': title, 'header': header, 'rows': rows})
        guides.append(g)
        have.add(num)
    return guides


# --- 11c. English documents: measurement frequency in English ---------------

_FREQ_EN = (('ربع سنوي', 'Quarterly'), ('نصف سنوي', 'Semi-annual'),
            ('أسبوعي', 'Weekly'), ('يومي', 'Daily'), ('شهري', 'Monthly'),
            ('سنوي', 'Annual'))


def english_frequency(kpi_block: Dict[str, Any]) -> Dict[str, Any]:
    """A frequency filled in by default arrives in Arabic; in an English
    document it printed as black boxes (no Arabic glyphs in the Latin font)."""
    blk = dict(kpi_block)
    tables = []
    for t in (blk.get('tables') or []):
        if isinstance(t, dict) and t.get('schema') == 'kpi_main':
            t = dict(t)
            rows = []
            for r in (t.get('rows') or []):
                r = list(r)
                if len(r) > 6:
                    v = str(r[6]).strip()
                    for ar_w, en_w in _FREQ_EN:
                        if ar_w in v:
                            v = en_w
                            break
                    r[6] = v
                rows.append(r)
            t['rows'] = rows
        tables.append(t)
    blk['tables'] = tables
    return blk


# --- 12. sub-heading letters ------------------------------------------------

_LETTERS_AR = ('أ', 'ب', 'ج', 'د', 'هـ', 'و')
_LETTERS_EN = ('A', 'B', 'C', 'D', 'E', 'F')
_LETTER_RE = re.compile(r'^\s*(?:أ|ب|ج|د|هـ|و|[A-F])\.\s+')


def reletter_subheading(title: object, position: int) -> str:
    """"أ. …" / "B. …" with the letter of ``position`` (0-based).

    Used when the sub-sections of a section are drawn in another order (the
    KPI tables first, the pointer to the guides last)."""
    t = str(title or '')
    m = _LETTER_RE.match(t)
    if not m or position < 0 or position >= len(_LETTERS_AR):
        return t
    arabic = bool(re.search(r'[\u0600-\u06FF]', t))
    letter = (_LETTERS_AR if arabic else _LETTERS_EN)[position]
    return f'{letter}. ' + t[m.end():]


# --- the pass over the whole model -----------------------------------------

def polish_export_blocks(blocks: Dict[str, Any],
                         selected_frameworks: Optional[Iterable[Any]] = None,
                         lang: str = 'ar') -> Dict[str, Any]:
    if not isinstance(blocks, dict):
        return blocks
    out = dict(blocks)
    ar = str(lang or '').lower().startswith('ar')

    # 3 — draft banner out of the vision prose
    vis = out.get('vision_objectives')
    if isinstance(vis, dict) and vis.get('paragraphs'):
        vis = dict(vis)
        vis['paragraphs'] = drop_blockquote_lines(vis['paragraphs'])
        out['vision_objectives'] = vis

    # 4 — traceability groups
    tm = out.get('traceability_matrix')
    if isinstance(tm, dict) and isinstance(tm.get('split_tables'), list):
        tm = dict(tm)
        tm['split_tables'] = merge_same_title_tables(tm['split_tables'])
        out['traceability_matrix'] = tm

    # 5, 9 — confidence section
    conf = out.get('confidence_risk_register')
    if isinstance(conf, dict):
        conf = dict(conf)
        if conf.get('paragraphs'):
            conf['paragraphs'] = [join_label_line(p)
                                  for p in conf['paragraphs']]
        tables = []
        for t in (conf.get('tables') or []):
            if isinstance(t, dict) and t.get('schema') == 'risk_register':
                header = [str(h) for h in (t.get('header') or [])]
                idx = next((i for i, h in enumerate(header)
                            if 'المعالجة' in h or 'treatment' in h.lower()
                            or 'mitigation' in h.lower()), -1)
                if idx >= 0:
                    t = dict(t)
                    t['rows'] = [
                        [strip_owner_tail(c) if i == idx else c
                         for i, c in enumerate(r)]
                        for r in (t.get('rows') or [])]
            tables.append(t)
        if tables:
            conf['tables'] = tables
        out['confidence_risk_register'] = conf

    # 6 — voluntary standards
    if selection_is_voluntary(selected_frameworks):
        env = out.get('environment_context')
        if isinstance(env, dict) and env.get('paragraphs'):
            env = dict(env)
            env['paragraphs'] = [voluntary_wording(p, lang)
                                 for p in env['paragraphs']]
            out['environment_context'] = env

    # (10 — roadmap phase order is applied by the renderers: the PDF
    # roadmap gate maps frameworks to the model rows by position)

    # 7, 8, 11 — appendix guides
    if not ar and isinstance(out.get('kpi_kri_framework'), dict):
        out['kpi_kri_framework'] = english_frequency(out['kpi_kri_framework'])
    appx = out.get('appendices')
    if isinstance(appx, dict):
        appx = dict(appx)
        if appx.get('kpi_guide_tables') and isinstance(
                out.get('kpi_kri_framework'), dict):
            out['kpi_kri_framework'], appx['kpi_guide_tables'] = reconcile_kpis(
                out['kpi_kri_framework'], appx['kpi_guide_tables'], lang)
            appx['kpi_guide_tables'] = ensure_guide_for_every_kpi(
                out['kpi_kri_framework'], appx['kpi_guide_tables'], lang)
        gap_names: List[str] = []
        for t in ((out.get('gap_analysis') or {}).get('tables') or []):
            if isinstance(t, dict) and t.get('schema') in ('gap_main', 'gap'):
                gap_names = [str(r[1]) for r in (t.get('rows') or [])
                             if len(r) > 1]
                break
        if not gap_names:
            for t in ((out.get('gap_analysis') or {}).get('tables') or [])[:1]:
                if isinstance(t, dict):
                    gap_names = [str(r[1]) for r in (t.get('rows') or [])
                                 if len(r) > 1]
        if appx.get('gap_action_tables'):
            from release_engine_v3.document_gap_links import match_gap_guides
            appx['gap_action_tables'] = number_gap_guides(
                match_gap_guides(appx['gap_action_tables'], gap_names),
                gap_names)
            _tm = out.get('traceability_matrix')
            if isinstance(_tm, dict) and _tm.get('split_tables'):
                from release_engine_v3.document_gap_links import trace_tables
                out['traceability_matrix'] = dict(
                    _tm, split_tables=trace_tables(
                        _tm['split_tables'], out.get('gap_analysis'),
                        next((out[k] for k in out if 'roadmap' in k), None)))
        targets: Dict[str, str] = {}
        for t in ((out.get('kpi_kri_framework') or {}).get('tables') or []):
            if isinstance(t, dict) and t.get('schema') == 'kpi_main':
                for r in (t.get('rows') or []):
                    if len(r) > 3:
                        targets[str(r[0]).strip()] = str(r[3]).strip()
        if appx.get('kpi_guide_tables') and ar:
            appx['kpi_guide_tables'] = align_guide_steps(
                appx['kpi_guide_tables'],
                [r for t in ((out.get('kpi_kri_framework') or {})
                             .get('tables') or [])
                 if isinstance(t, dict) and t.get('schema') == 'kpi_main'
                 for r in (t.get('rows') or [])])
        if appx.get('kpi_guide_tables') and targets:
            appx['kpi_guide_tables'] = align_kpi_guide_thresholds(
                appx['kpi_guide_tables'], targets)
        out['appendices'] = appx

    # 1 — every visible string
    # (comparison signs are written in words at render time, see
    # ``bind_comparison_signs``: the KPI gates read the signs in the model)
    def _text(s: str) -> str:
        return replace_framework_codes(s)

    return _walk(out, _text)
