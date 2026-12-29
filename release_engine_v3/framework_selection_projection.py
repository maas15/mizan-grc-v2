"""Cyber documents follow the frameworks the user selected.

The Arabic / English cyber catalogue attributes its data-protection rows
(classification, encryption, DLP, sensitive-data handling) to NCA DCC and
writes "NCA ECC and NCA DCC" in objectives, KPIs and governance even when
the user selected NCA ECC alone. NCA ECC itself covers these topics
(subdomains 2-7 Data and Information Protection and 2-8 Cryptography), so
the rows stay and are attributed to NCA ECC; every mention of DCC is
removed. Nothing changes when DCC is selected, when no framework is
selected, or outside the cyber domain.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, Optional, Tuple

_DCC_SELECTION = re.compile(r'\bDCC\b|data\s+cybersecurity\s+controls', re.I)
_ECC_SELECTION = re.compile(r'\bECC\b|essential\s+cybersecurity\s+controls', re.I)

# Order matters: the combined forms first, then the single mentions.
_RULES = (
    (re.compile(r'NCA\s*ECC\s*(?:و\s*|/\s*|,\s*|and\s+|&\s*)(?:NCA\s*)?DCC'), 'NCA ECC'),
    (re.compile(r'(?:NCA\s*)?DCC\s*(?:و\s*|/\s*|,\s*|and\s+|&\s*)NCA\s*ECC'), 'NCA ECC'),
    (re.compile(r'\bECC\s*/\s*DCC\b'), 'ECC'),
    (re.compile(r'\bECC\s*(?:و\s*|and\s+)DCC\b'), 'ECC'),
    (re.compile(r'NCA\s*DCC'), 'NCA ECC'),
    (re.compile(r'\bDCC\b'), 'ECC'),
    (re.compile(r'NCA\s*ECC(?:\s*(?:/|و|,|and|&)\s*NCA\s*ECC)+'), 'NCA ECC'),
)


def dcc_out_of_scope(domain: object, selected_frameworks: Optional[Iterable[Any]]) -> bool:
    """True for a cyber document whose explicit selection has ECC but no DCC."""
    if str(domain or '').strip().lower() not in (
            'cyber', 'cybersecurity', 'cyber security', 'الأمن السيبراني'):
        return False
    names = [str(f) for f in (selected_frameworks or []) if str(f).strip()]
    if not names:
        return False
    if any(_DCC_SELECTION.search(n) for n in names):
        return False
    return any(_ECC_SELECTION.search(n) for n in names)


def project_text(text: object) -> str:
    """Attribute DCC mentions to NCA ECC in one string."""
    out = str(text or '')
    if 'DCC' not in out:
        return out
    for pat, rep in _RULES:
        out = pat.sub(rep, out)
    return out


def project_sections(sections: Dict[str, Any]) -> Dict[str, Any]:
    return {k: (project_text(v) if isinstance(v, str) else v)
            for k, v in (sections or {}).items()}


def project_obj(obj: Any) -> Any:
    """Apply ``project_text`` to every string in a nested model."""
    if isinstance(obj, str):
        return project_text(obj)
    if isinstance(obj, list):
        return [project_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(project_obj(x) for x in obj)
    if isinstance(obj, dict):
        return {k: project_obj(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------------------
# Phase 1 — every domain: a document names only the selected frameworks.
#
# Each domain's catalogue is written around its default frameworks (cyber:
# NCA ECC / DCC, data: NDMO / PDPL, AI: SDAIA, digital transformation: DGA,
# enterprise risk: ISO 31000 / COSO ERM) and names them in its fixed text.
# With an explicit selection, a default the user did not select is never
# printed:
#   * an attribution inside a sentence ("… وفق NDMO", "per NCA ECC") is
#     dropped — the catalogue statement is not claimed for another framework;
#   * a remaining mention (a framework cell, a heading suffix, a compliance
#     objective) takes the user's selection.
# The catalogue content itself stays generic to the domain.
# ---------------------------------------------------------------------------
_DOMAIN_ALIASES = {
    'cyber': 'cyber', 'cybersecurity': 'cyber', 'cyber security': 'cyber',
    'الأمن السيبراني': 'cyber',
    'data': 'data', 'data management': 'data', 'إدارة البيانات': 'data',
    'ai': 'ai', 'artificial intelligence': 'ai', 'الذكاء الاصطناعي': 'ai',
    'dt': 'dt', 'digital transformation': 'dt', 'التحول الرقمي': 'dt',
    'erm': 'erm', 'enterprise risk management': 'erm',
    'enterprise_risk_management': 'erm', 'إدارة المخاطر المؤسسية': 'erm',
}

# (name, how a selection names it, how the catalogue text names it)
_DEFAULTS = {
    'cyber': (
        ('NCA ECC', r'\bECC\b|essential\s+cybersecurity',
         r'NCA\s*ECC|\bECC\b'),
        ('NCA DCC', r'\bDCC\b|data\s+cybersecurity\s+controls',
         r'NCA\s*DCC|\bDCC\b'),
    ),
    'data': (
        ('NDMO', r'\bNDMO\b|national\s+data\s+management',
         r'\bNDMO\b|مكتب\s+إدارة\s+البيانات\s+الوطنية'),
        ('PDPL', r'\bPDPL\b|personal\s+data\s+protection\s+law',
         r'\bPDPL\b|نظام\s+حماية\s+البيانات\s+الشخصية'),
    ),
    'ai': (
        ('SDAIA', r'\bSDAIA\b|سدايا', r'\bSDAIA\b|سدايا'),
    ),
    'dt': (
        ('DGA', r'\bDGA\b|digital\s+government\s+authority',
         r'\bDGA\b|هيئة\s+الحكومة\s+الرقمية'),
    ),
    'erm': (
        ('ISO 31000', r'31000', r'ISO\s*31000|ISO31000|أيزو\s*31000'),
        ('COSO ERM', r'\bCOSO\b', r'COSO\s*ERM|\bCOSO\b'),
    ),
}

_ATTRIBUTION_LEAD = (
    r'(?:\s*[،,]?\s*)(?:وفقاً\s+ل[ـ]?|وفقًا\s+ل[ـ]?|وفق|حسب|بموجب|طبقاً\s+ل[ـ]?|'
    r'بما\s+يتوافق\s+مع|per|in\s+line\s+with|in\s+accordance\s+with|'
    r'as\s+per|under)\s+')
_JOIN = r'\s*(?:و\s*|/\s*|,\s*|،\s*|and\s+|&\s*)'


def _short_name(framework: object) -> str:
    name = str(framework or '').strip()
    name = name.split(' (')[0].strip()
    return re.sub(r'\s+', ' ', name)


def domain_code(domain: object) -> str:
    return _DOMAIN_ALIASES.get(str(domain or '').strip().lower(), '')


class FrameworkProjection:
    """Rewrites the unselected default frameworks of one domain."""

    def __init__(self, unselected, label: str, drop_attribution: bool = True):
        self.unselected = tuple(unselected)        # (name, text_pattern)
        self.label = label
        # "… وفق NCA DCC": dropped when the rows move to another framework
        # family (the statement is not claimed for it); kept and renamed
        # when they stay in the same family (DCC rows under NCA ECC).
        self.drop_attribution = drop_attribution
        alt = '|'.join(f'(?:{p})' for _n, p in self.unselected)
        self._any = re.compile(alt)
        self._attribution = re.compile(
            _ATTRIBUTION_LEAD + f'(?:{alt})(?:{_JOIN}(?:{alt}))*')
        self._run = re.compile(f'(?:{alt})(?:{_JOIN}(?:{alt}))*')
        lab = re.escape(label)
        self._dup = re.compile(f'{lab}(?:{_JOIN}{lab})+')

    def text(self, value: object) -> str:
        out = str(value or '')
        if not self._any.search(out):
            return out
        if self.drop_attribution:
            out = self._attribution.sub('', out)
        # "لنظام حماية البيانات الشخصية" → "لـ <label>": keep the
        # preposition apart from the name that replaces the Arabic title
        out = re.sub(r'(?<![\u0600-\u06FF])ل(?=(?:نظام\s+حماية\s+البيانات'
                     r'\s+الشخصية|هيئة\s+الحكومة\s+الرقمية|مكتب\s+إدارة'
                     r'\s+البيانات\s+الوطنية))', 'لـ ', out)
        out = self._run.sub(self.label, out)
        out = self._dup.sub(self.label, out)
        return re.sub(r'[ \t]{2,}', ' ', out)

    def obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.obj(x) for x in value]
        if isinstance(value, tuple):
            return tuple(self.obj(x) for x in value)
        if isinstance(value, dict):
            return {k: self.obj(v) for k, v in value.items()}
        return value

    def sections(self, sections: Dict[str, Any]) -> Dict[str, Any]:
        return {k: (self.text(v) if isinstance(v, str) else v)
                for k, v in (sections or {}).items()}

    def names(self, value: object) -> bool:
        """True when ``value`` names an unselected default framework."""
        return bool(self._any.search(str(value or '')))


def projection_for(domain: object,
                   selected_frameworks: Optional[Iterable[Any]]
                   ) -> Optional[FrameworkProjection]:
    """Projection for ``domain`` and an explicit selection, or None.

    None when nothing is selected, the domain has no default frameworks, or
    every default the catalogue names is among the selected ones.
    """
    code = domain_code(domain)
    defaults = _DEFAULTS.get(code)
    names = [str(f) for f in (selected_frameworks or []) if str(f).strip()]
    if not defaults or not names:
        return None
    unselected = [
        (name, text_pat) for name, sel_pat, text_pat in defaults
        if not any(re.search(sel_pat, n, re.I) for n in names)]
    if not unselected:
        return None
    selected_defaults = [
        name for name, sel_pat, _t in defaults
        if any(re.search(sel_pat, n, re.I) for n in names)]
    # A selected default of the same domain is the natural home of the
    # catalogue rows (ECC for the DCC rows); otherwise the selection itself.
    if selected_defaults:
        label = ' / '.join(selected_defaults)
    else:
        shorts = list(dict.fromkeys(_short_name(n) for n in names))[:3]
        label = ' / '.join(s for s in shorts if s)
    if not label:
        return None
    proj = FrameworkProjection(
        unselected, label,
        drop_attribution=not (bool(selected_defaults) and code == 'cyber'))
    # True when the rows move to a selected default of the same domain
    # (ECC for the DCC rows). Only then may the canonical sections be
    # rewritten: the structural gates recognise the catalogue tables by
    # the domain's default framework names, so for any other selection the
    # canonical text is kept and only what the reader sees is projected.
    proj.same_family = bool(selected_defaults) and code == 'cyber'
    return proj


# --- the compliance objective names what the user selected -----------------
# The save gate (``selected_framework_compliance_objective_missing``) requires
# a Strategic Objectives row that commits to the selected frameworks. The
# catalogue's compliance row names the domain defaults, so any other selection
# was refused at save. Only that one row is rewritten; the tables the
# structural gates read by default framework name are left alone.

_COMPLIANCE_ROW_RE = re.compile(
    r'امتثال|التزام|مواءمة|complian|comply|align', re.IGNORECASE)
_OBJECTIVES_HEADER_RE = re.compile(
    r'^\|\s*#\s*\|\s*(?:Objective|Strategic Objective|الهدف(?:\s+الاستراتيجي)?'
    r'|الأهداف)\s*\|', re.IGNORECASE)


def name_selection_in_compliance_objective(
        sections: Dict[str, Any], domain: object,
        selected_frameworks: Optional[Iterable[Any]],
        lang: str = 'ar') -> Tuple[Dict[str, Any], bool]:
    """Rewrite the compliance objective to name the selected frameworks.

    Applies when the selection differs from the domain defaults and is not
    the cyber same-family case (which already keeps its attributions).
    Returns ``(sections, changed)``."""
    if not isinstance(sections, dict):
        return sections, False
    proj = projection_for(domain, selected_frameworks)
    if proj is None or getattr(proj, 'same_family', False):
        return sections, False
    vision = str(sections.get('vision') or '')
    if not vision.strip():
        return sections, False
    lines = vision.split('\n')
    in_table = False
    changed = False
    for i, line in enumerate(lines):
        if _OBJECTIVES_HEADER_RE.match(line.strip()):
            in_table = True
            continue
        if not in_table:
            continue
        if not line.strip().startswith('|'):
            if line.strip():
                in_table = False
            continue
        cells = line.strip().strip('|').split('|')
        if len(cells) < 4 or set(cells[1].strip()) <= set('-: '):
            continue
        obj = cells[1]
        if not _COMPLIANCE_ROW_RE.search(obj):
            continue
        if not proj._any.search(obj):
            continue
        # the row's own language decides (the canonical compiler writes
        # Arabic tables whatever the request language)
        if re.search(r'[\u0600-\u06FF]', obj):
            objective = ('تحقيق المواءمة مع الأطر المختارة والامتثال لها: '
                         f'{proj.label}')
        else:
            objective = ('Achieve alignment and compliance with the '
                         f'selected frameworks: {proj.label}')
        cells[1] = f' {objective} '
        lines[i] = '|' + '|'.join(cells) + '|'
        changed = True
        break
    if not changed:
        return sections, False
    out = dict(sections)
    out['vision'] = '\n'.join(lines)
    return out, True


def name_all_selected_in_compliance_rows(
        sections: Dict[str, Any], domain: object,
        selected_frameworks: Optional[Iterable[Any]],
) -> Tuple[Dict[str, Any], bool]:
    """Name every selected framework where the cyber catalogue commits to
    compliance with ECC / DCC. Only for a selection that has ECC or DCC and
    something else; other selections are handled above."""
    names = [str(f) for f in (selected_frameworks or []) if str(f).strip()]
    if not isinstance(sections, dict) or domain_code(domain) != 'cyber':
        return sections, False
    own = [n for n in names
           if _ECC_SELECTION.search(n) or _DCC_SELECTION.search(n)]
    others = list(dict.fromkeys(_short_name(n) for n in names if n not in own))
    if not own or not others:
        return sections, False
    tail = ''.join(f' و{o}' for o in others)
    pat = re.compile(
        r'(الامتثال\s+لضوابط\s+NCA\s*(?:ECC|DCC)'
        r'(?:\s*(?:و\s*|/\s*)NCA\s*(?:ECC|DCC))?)(?!\s*و' + re.escape(others[0])
        + ')')
    out = dict(sections)
    for key in ('vision', 'kpis'):
        if isinstance(out.get(key), str):
            out[key] = pat.sub(lambda m: m.group(1) + tail, out[key])
    return out, out != sections


# --- guarantees applied to the generated sections before the save audits ---
# The convergence loop audits the AI-written sections before the canonical
# compiler runs. Whether the AI happened to mention the ISMS, the CSF
# functions or a compliance objective for the selected frameworks varied from
# run to run and blocked the save. These three statements follow from the
# selection itself, so they are written in rather than left to chance.

_GENERIC_SELECTED_RE = re.compile(
    r'الأطر المختارة|الأطر المرجعية المختارة|selected frameworks?', re.I)


def name_others_beside_ecc_dcc(
        sections: Dict[str, Any], domain: object,
        selected_frameworks: Optional[Iterable[Any]],
        lang: str = 'ar') -> Tuple[Dict[str, Any], bool]:
    """ECC / DCC selected with something else: the compliance objective of an
    AI-written table names every selected framework, not ECC / DCC alone."""
    names = [str(f) for f in (selected_frameworks or []) if str(f).strip()]
    if not isinstance(sections, dict) or domain_code(domain) != 'cyber':
        return sections, False
    own = [n for n in names
           if _ECC_SELECTION.search(n) or _DCC_SELECTION.search(n)]
    shorts = list(dict.fromkeys(_short_name(n) for n in names))
    if not own or len(shorts) == len(own):
        return sections, False
    lines = str(sections.get('vision') or '').split('\n')
    in_table, last, target = False, None, None
    for i, line in enumerate(lines):
        st = line.strip()
        if _OBJECTIVES_HEADER_RE.match(st):
            in_table = True
            continue
        if not in_table:
            continue
        if not st.startswith('|'):
            if st:
                break
            continue
        cells = st.strip('|').split('|')
        if len(cells) < 4 or set(cells[1].strip()) <= set('-: '):
            continue
        last = (i, cells)
        if _COMPLIANCE_ROW_RE.search(cells[1]):
            if (_GENERIC_SELECTED_RE.search(cells[1])
                    or all(s in cells[1] for s in shorts)):
                return sections, False
            target = target or last
    if last is None:
        return sections, False
    ar = bool(re.search(r'[\u0600-\u06FF]', last[1][1]))
    objective = (
        ' تحقيق المواءمة مع الأطر المختارة والامتثال لها: '
        + ' و'.join(shorts) + ' ' if ar
        else ' Achieve compliance with the selected frameworks: '
        + ', '.join(shorts) + ' ')
    if target:
        i, cells = target
        cells[1] = objective
        lines[i] = '|' + '|'.join(cells) + '|'
    else:
        i, new = last
        idx = new[0].strip()
        new = list(new)
        new[0] = f' {int(idx) + 1} ' if idx.isdigit() else new[0]
        new[1] = objective
        new[2] = (' مستوى امتثال لا يقل عن 90% للأطر المختارة ' if ar else
                  ' At least 90% compliance with the selected frameworks ')
        new[3] = (' ربط الاستراتيجية بما اختارته الجهة من أطر ' if ar else
                  ' Ties the strategy to the frameworks the entity selected ')
        lines.insert(i + 1, '|' + '|'.join(new) + '|')
    return {**sections, 'vision': '\n'.join(lines)}, True


MAX_OBJECTIVES = 8          # the export checks refuse a longer table
_ALIGNMENT_CELLS = {        # measure and reason, by «the table is Arabic»
    True: [' مستوى مواءمة لا يقل عن 90% مع الأطر المختارة ',
           ' ربط الاستراتيجية بما اختارته الجهة من أطر ومعايير '],
    False: [' At least 90% alignment with the selected frameworks ',
            ' Ties the strategy to the frameworks the entity selected '],
}


def ensure_compliance_objective_for_selection(
        sections: Dict[str, Any], domain: object,
        selected_frameworks: Optional[Iterable[Any]],
        lang: str = 'ar') -> Tuple[Dict[str, Any], bool]:
    """Make sure one Strategic Objectives row commits to the selection.

    Unlike :func:`name_selection_in_compliance_objective` this works on any
    objectives table (AI-written included): the first compliance row is
    reworded, or a row is appended when there is none."""
    if not isinstance(sections, dict):
        return sections, False
    proj = projection_for(domain, selected_frameworks)
    if proj is None or getattr(proj, 'same_family', False):
        # The projection is about cyber selections. In the other domains the
        # objective simply names what was selected.
        ar = str(lang or '').startswith('ar')
        shorts = list(dict.fromkeys(
            _short_name(f) for f in (selected_frameworks or [])
            if str(f).strip()))
        if domain_code(domain) == 'cyber' or not shorts:
            return sections, False
        label = ('، ' if ar else ', ').join(shorts)
        if any(ln.lstrip().startswith('|') and _COMPLIANCE_ROW_RE.search(ln)
               and all(n in ln for n in shorts)
               for ln in str(sections.get('vision') or '').split('\n')):
            return sections, False
    else:
        label = proj.label
    vision = str(sections.get('vision') or '')
    if not vision.strip():
        return sections, False
    lines = vision.split('\n')
    rows = []          # (line index, cells)
    in_table = False
    for i, line in enumerate(lines):
        st = line.strip()
        if _OBJECTIVES_HEADER_RE.match(st):
            in_table = True
            continue
        if not in_table:
            continue
        if not st.startswith('|'):
            if st:
                break
            continue
        cells = st.strip('|').split('|')
        if len(cells) < 4 or set(cells[1].strip()) <= set('-: '):
            continue
        rows.append((i, cells))
    if not rows:
        return sections, False
    for _i, cells in rows:
        blob = ' '.join(cells[1:4])
        if (_GENERIC_SELECTED_RE.search(blob)
                and _COMPLIANCE_ROW_RE.search(blob)):
            return sections, False
    arabic = bool(re.search(r'[\u0600-\u06FF]', rows[0][1][1]))
    objective = (
        f'تحقيق المواءمة مع الأطر المختارة والامتثال لها: {label}'
        if arabic else
        f'Achieve alignment and compliance with the selected frameworks: '
        f'{label}')
    target = None
    for i, cells in rows:
        # an objective about a gap of the organisation stays
        if _COMPLIANCE_ROW_RE.search(cells[1]) and '«' not in cells[1]:
            target = (i, cells)
            break
    if target is None and len(rows) >= MAX_OBJECTIVES:
        # no room for one more: it takes the place of the last objective that
        # is not about a gap of the organisation
        target = next(((i, c) for i, c in reversed(rows) if '«' not in c[1]),
                      rows[-1])
        target[1][2:4] = _ALIGNMENT_CELLS[arabic]
    if target is not None:
        i, cells = target
        cells = list(cells)
        cells[1] = f' {objective} '
        lines[i] = '|' + '|'.join(cells) + '|'
    else:
        i, cells = rows[-1]
        new = list(cells)
        idx = new[0].strip()
        new[0] = f' {int(idx) + 1} ' if idx.isdigit() else new[0]
        new[1] = f' {objective} '
        new[2:4] = _ALIGNMENT_CELLS[arabic]
        lines.insert(i + 1, '|' + '|'.join(new) + '|')
    out = dict(sections)
    out['vision'] = '\n'.join(lines)
    return out, True


def apply_selected_framework_guarantees(
        sections: Dict[str, Any], domain: object,
        selected_frameworks: Optional[Iterable[Any]],
        lang: str = 'ar') -> list:
    """Write the selection-derived statements into ``sections`` in place.

    Returns the list of guarantees applied (empty when nothing changed)."""
    applied: list = []
    if not isinstance(sections, dict):
        return applied
    code = domain_code(domain) or str(domain or '').strip().lower()
    selected = [str(f) for f in (selected_frameworks or []) if str(f).strip()]
    if not selected:
        return applied
    from release_engine_v3.framework_control_maps import (
        add_iso27001_isms_context,
        add_nist_csf_context,
    )
    from release_engine_v3.framework_requirements import (
        add_framework_scope_context,
    )
    for name, fn in (('iso27001_isms_context', add_iso27001_isms_context),
                     ('nist_csf_context', add_nist_csf_context),
                     ('framework_scope_context', add_framework_scope_context),
                     ('all_selected_in_objective', name_others_beside_ecc_dcc),
                     ('compliance_objective',
                      ensure_compliance_objective_for_selection)):
        try:
            new, changed = fn(sections, code, selected, lang)
        except Exception:  # noqa: BLE001
            continue
        if changed:
            for key in ('vision', 'environment'):
                if new.get(key) != sections.get(key):
                    sections[key] = new[key]
            applied.append(name)
    return applied
