"""The on-screen copy of a saved strategy says what its exported file says.

The exported file applies a few presentation rules to the saved text; the
viewer showed the saved text as it is, so the same document read differently
on screen and on paper:

* the phishing indicator (screen: success rate ≥ 85%; file: failure rate
  < 5%, the form the export checks require);
* the roadmap (screen: saved order; file: phase order);
* the regulatory-context sentence for voluntarily adopted standards.

``display_as_exported`` applies the same rules to the markdown shown on
screen. The saved record and the text echoed back for export are untouched.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, List, Optional

_PHASE_RE = re.compile(r'(?:المرحلة|Phase)\s*(\d+)', re.I)


def _cells(line: str) -> List[str]:
    s = line.strip()
    if s.startswith('|'):
        s = s[1:]
    if s.endswith('|'):
        s = s[:-1]
    return [c.strip() for c in s.split('|')]


def _is_rule(line: str) -> bool:
    return bool(re.fullmatch(r'\s*\|?[\s:\-|]+\|?\s*', line)) and '-' in line


def _row(cells: List[str]) -> str:
    return '| ' + ' | '.join(cells) + ' |'


def _tables(lines: List[str]):
    """(header index, first row index, end index) of each markdown table."""
    i = 0
    while i < len(lines) - 1:
        if lines[i].lstrip().startswith('|') and _is_rule(lines[i + 1]):
            j = i + 2
            while j < len(lines) and lines[j].lstrip().startswith('|'):
                j += 1
            yield i, i + 2, j
            i = j
        else:
            i += 1


def sort_roadmap_table(text: str) -> str:
    lines = text.split('\n')
    for h, a, b in _tables(lines):
        hdr = _cells(lines[h])
        if not hdr or hdr[0] not in ('المرحلة', 'Phase') or len(hdr) < 5:
            continue
        keys = []
        for ln in lines[a:b]:
            m = _PHASE_RE.search(_cells(ln)[0])
            if not m:
                keys = []
                break
            keys.append(int(m.group(1)))
        if keys and keys != sorted(keys):
            order = sorted(range(len(keys)), key=lambda k: (keys[k], k))
            lines[a:b] = [lines[a + k] for k in order]
        break
    return '\n'.join(lines)


_KPI_SECTION_RE = re.compile(
    r'(?ms)^##[ \t]+(?:\d+[.)][ \t]*)?[^\n]*مؤشرات[^\n]*\n.*?(?=^##[ \t]|\Z)')


def kpi_section_text(text: str) -> str:
    """The KPI section of a document with its heading, or ''."""
    m = _KPI_SECTION_RE.search(str(text or ''))
    return m.group(0).strip() + '\n' if m else ''


_SECTION_WORDS = (
    ('vision', r'الرؤية|Vision'), ('pillars', r'الركائز|Pillars'),
    ('environment', r'البيئة|Environment'), ('gaps', r'الفجوات|Gap'),
    ('roadmap', r'خارطة\s+الطريق|Roadmap'), ('kpis', r'مؤشرات|KPI|Indicators'),
    ('confidence', r'الثقة|Confidence'))


def sections_of(text: str) -> dict:
    """The sections of a document by key, each with its heading."""
    out = {}
    for part in re.split(r'(?m)^(?=##[ \t])', str(text or '')):
        head = part.split('\n', 1)[0]
        key = next((k for k, words in _SECTION_WORDS
                    if head.startswith('##') and re.search(words, head, re.I)),
                   None)
        if key and key not in out:
            out[key] = re.sub(r'\n+-{3,}\s*\Z', '', part.strip()) + '\n'
    return out


def kpi_section_as_exported(text: str, selected: Iterable[Any]) -> str:
    """An Arabic cyber KPI table saved without its type or owner column.

    The exported file completes and checks the table; the screen showed the
    saved one, with shifted cells and a schema warning, and other targets
    than the file. The section is written here by the same builder."""
    m = _KPI_SECTION_RE.search(text)
    if not m:
        return text
    lines = m.group(0).split('\n')
    hdr = next((_cells(lines[h]) for h, _a, _b in _tables(lines)
                if any('مؤشر' in c for c in _cells(lines[h]))), None)
    if not hdr or ('النوع' in hdr and 'المالك' in hdr):
        return text
    from release_engine_v3.rel32_compiler import _build_kpis_section
    built = _build_kpis_section(
        m.group(0), lang='ar', domain='cyber',
        backend={'domain': 'cyber', 'lang': 'ar',
                 'selected_frameworks': list(selected or [])})[0]
    body = built.split('\n', 1)[1].strip()
    body = re.sub(r'(?m)^(\|[\s:|-]+\|)[ \t]*\n(?:[ \t]*\n)+(?=\|)',
                  r'\1\n', body)
    body = re.sub(r'\n+(?=#{3,4} )', '\n\n', body)
    # the guide of the detection time quotes the target of the table
    mttd = re.search(r'(?m)^\|[^|]*\|[^|]*زمن\s+(?:ال)?(?:اكتشاف|كشف)[^|]*\|'
                     r'[^|]*\|\s*([^|]+?)\s*\|', body)
    if mttd:
        body = body.replace('≤ 15 دقيقة يدل', f'{mttd.group(1)} يدل')
    return (text[:m.start()] + lines[0] + '\n\n' + body + '\n\n'
            + text[m.end():])


def kpi_rows_as_exported(text: str, lang: str = 'ar',
                         domain: str = '') -> str:
    """Rows of the KPI table whose indicator the export renames are shown in
    the exported form (name, type, target, formula, source)."""
    try:
        import professional_strategy_render as psr
    except Exception:  # noqa: BLE001
        return text
    lines = text.split('\n')
    renames = []
    for h, a, b in _tables(lines):
        hdr = _cells(lines[h])
        if len(hdr) < 8 or hdr[2] not in ('النوع', 'Type'):
            continue
        try:
            exported = {}
            for tb in psr.split_kpi_tables(
                    '\n'.join(lines[h:b]), lang, domain=domain):
                if tb.get('schema') == 'kpi_main':
                    exported = {str(r[0]).strip(): r
                                for r in (tb.get('rows') or [])}
                    break
        except Exception:  # noqa: BLE001
            exported = {}
        for k in range(a, b):
            c = _cells(lines[k])
            e = exported.get(c[0].strip()) if c else None
            if len(c) < 8 or not e or len(e) < 6:
                continue
            n, kt, t, f = (str(e[1]).strip(), str(e[2]).strip(),
                           str(e[3]).strip(), str(e[4]).strip())
            if n and n != c[1]:
                src = str(e[5]).strip() or c[5]
                renames.append((c[1], n, c[4], f, c[3], t, c[5], src))
                c[1], c[2], c[3], c[4], c[5] = n, kt, t, f, src
                lines[k] = _row(c)
        break
    if not renames:
        return text
    out = '\n'.join(lines)
    for old_n, new_n, old_f, new_f, old_t, new_t, old_s, new_s in renames:
        out = out.replace(old_n, new_n)
        fixed = []
        for ln in out.split('\n'):
            if new_n in ln and ln.lstrip().startswith('|'):
                if old_f and old_f != new_f:
                    ln = ln.replace(old_f, new_f)
                if old_t and old_t != new_t:
                    ln = ln.replace(old_t, new_t)
                if old_s and old_s != new_s:
                    ln = ln.replace(f'| {old_s} |', f'| {new_s} |')
            fixed.append(ln)
        out = '\n'.join(fixed)
    return out


def _main_kpi_rows(lines: List[str]) -> List[List[str]]:
    for h, a, b in _tables(lines):
        hdr = _cells(lines[h])
        if len(hdr) >= 8 and hdr[2] == 'النوع':
            return [c for c in (_cells(ln) for ln in lines[a:b])
                    if len(c) >= 8]
    return []


def kpi_guides_as_table(text: str) -> str:
    """Each assessment guide states the name, formula, tool and target of
    its row in the KPI table, by the same rules as the exported file.

    Seen: the guide of the leak incidents count applied an encryption ratio,
    and the guide of the phishing failure rate (< 5%) a success rate ≥ 85%."""
    from release_engine_v3 import export_presentation as ep
    m = _KPI_SECTION_RE.search(text)
    if not m:
        return text
    lines = m.group(0).split('\n')
    rows = _main_kpi_rows(lines)
    if not rows:
        return text
    targets = {r[0]: r[3] for r in rows}
    by_name = {r[1]: r for r in rows}
    for h, a, b in list(_tables(lines)):
        hdr = _cells(lines[h])
        if hdr[0] == 'المؤشر' and 'تفسير النتيجة' in hdr:
            # one line per indicator
            col = {n: hdr.index(n) for n in (
                'طريقة التقييم', 'دليل القبول', 'تفسير النتيجة') if n in hdr}
            for k in range(a, b):
                c = _cells(lines[k])
                ref = by_name.get(c[0])
                if not ref or len(c) != len(hdr) or len(col) != 3:
                    continue
                g = {'title': f'رقم {ref[0]}',
                     'rows': [['1', c[col['تفسير النتيجة']]]]}
                g = ep.align_kpi_guide_thresholds([g], targets)[0]
                c[col['تفسير النتيجة']] = g['rows'][0][1]
                if ep._is_leak_count(ref[1], ref[4]):
                    c[col['طريقة التقييم']] = ep.LEAK_GUIDE_AR['method']
                    c[col['دليل القبول']] = ep.LEAK_GUIDE_AR['evidence']
                    c[col['تفسير النتيجة']] = (
                        f"تسجيل {ref[3]} {ep.LEAK_GUIDE_AR['interpret']}")
                lines[k] = _row(c)
            continue
        t = next((i for i in range(h - 1, max(h - 4, -1), -1)
                  if lines[i].strip()), -1)
        if t < 0 or not re.match(
                r'#{3,4}\s+دليل تقييم المؤشر رقم\s*\d+', lines[t]):
            continue
        g = {'title': lines[t], 'rows': [_cells(x) for x in lines[a:b]]}
        block = {'tables': [{'schema': 'kpi_main', 'rows': rows}]}
        g = ep.reconcile_kpis(block, [g], 'ar')[1]
        g = ep.align_guide_steps(g, rows)
        g = ep.align_kpi_guide_thresholds(g, targets)[0]
        lines[t] = g['title']
        lines[a:b] = [_row([str(c) for c in r]) for r in g['rows']]
    return text[:m.start()] + '\n'.join(lines) + text[m.end():]


def objective_periods_as_exported(text: str) -> str:
    """The saved objectives keep only the end of a period («18 شهر») where
    the exported files give the whole of it («12-18 شهراً»)."""
    from cyber_board_ready_prcy88 import (
        PRCY88_SO_CATALOG_AR, _detect_so_family)
    lines = str(text or '').split('\n')
    inside = False
    for i, line in enumerate(lines):
        cells = _cells(line) if line.strip().startswith('|') else []
        if len(cells) != 5:
            inside = False
            continue
        if cells[0] == '#':
            inside = 'الهدف' in cells[1] and 'الإطار الزمني' in cells[4]
            continue
        if not inside or _is_rule(line):
            continue
        whole = (PRCY88_SO_CATALOG_AR.get(
            _detect_so_family(cells[1])) or ('',) * 4)[3]
        period = re.fullmatch(r'\d+-(\d+) (?:شهراً|أشهر)', whole)
        shown = re.fullmatch(r'(\d+) (?:شهراً|شهر|أشهر)', cells[4])
        if period and shown and period.group(1) == shown.group(1):
            lines[i] = _row(cells[:4] + [whole])
    return '\n'.join(lines)


def with_table_rules(text: str) -> str:
    """A saved table without the rule under its header (the risk register)
    is printed by the viewer as lines of pipes; the rule is put back."""
    out: List[str] = []
    lines = str(text or '').split('\n')
    for i, line in enumerate(lines):
        out.append(line)
        if (line.lstrip().startswith('|') and not _is_rule(line)
                and not (i and lines[i - 1].lstrip().startswith('|'))
                and i + 1 < len(lines)
                and lines[i + 1].lstrip().startswith('|')
                and not _is_rule(lines[i + 1])
                and len(_cells(line)) == len(_cells(lines[i + 1])) > 1):
            out.append('|' + '---|' * len(_cells(line)))
    return '\n'.join(out)


_PLAN_OWNER = re.compile(r'\s+—\s+(?:المالك|Owner):\s*[^|]*$')


def risk_plans_without_owner(text: str) -> str:
    """A catalogue plan ends with an owner of its own («— المالك: CISO») next
    to an owner column that may name another; the files leave it out."""
    lines = str(text or '').split('\n')
    for h, first, end in _tables(lines):
        hdr = _cells(lines[h])
        plan = next((i for i, c in enumerate(hdr)
                     if c in ('خطة المعالجة', 'Treatment Plan')), -1)
        if plan < 0 or not {'المالك', 'Owner'} & set(hdr):
            continue
        for i in range(first, end):
            cells = _cells(lines[i])
            if len(cells) == len(hdr) and _PLAN_OWNER.search(cells[plan]):
                cells[plan] = _PLAN_OWNER.sub('', cells[plan])
                lines[i] = _row(cells)
    return '\n'.join(lines)


def display_as_exported(text: str, *, lang: str = 'ar', domain: str = '',
                        selected: Optional[Iterable[Any]] = None) -> str:
    out = str(text or '')
    try:
        out = with_table_rules(out)
    except Exception:  # noqa: BLE001
        pass
    try:
        out = sort_roadmap_table(out)
    except Exception:  # noqa: BLE001
        pass
    try:
        from release_engine_v3.export_presentation import (
            selection_is_voluntary,
            voluntary_wording,
        )
        if selection_is_voluntary(selected or []):
            out = voluntary_wording(out, lang)
    except Exception:  # noqa: BLE001
        pass
    try:
        if str(domain or '').lower() in ('cyber', 'cyber security',
                                         'cybersecurity'):
            if str(lang).startswith('ar'):
                out = kpi_section_as_exported(out, selected or [])
            out = kpi_rows_as_exported(out, lang, 'Cyber Security')
            if str(lang).startswith('ar'):
                out = kpi_guides_as_table(out)
                out = objective_periods_as_exported(out)
    except Exception:  # noqa: BLE001
        pass
    try:
        from release_engine_v3.confidence_basis import with_factor_table
        out = risk_plans_without_owner(with_factor_table(out))
    except Exception:  # noqa: BLE001
        pass
    return out
