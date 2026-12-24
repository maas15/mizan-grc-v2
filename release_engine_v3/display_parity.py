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


def kpi_rows_as_exported(text: str, lang: str = 'ar',
                         domain: str = '') -> str:
    """Rows of the KPI table whose indicator the export renames are shown in
    the exported form (name, type, target, formula)."""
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
            if len(c) < 8 or not e or len(e) < 5:
                continue
            n, kt, t, f = (str(e[1]).strip(), str(e[2]).strip(),
                           str(e[3]).strip(), str(e[4]).strip())
            if n and n != c[1]:
                renames.append((c[1], n, c[4], f, c[3], t))
                c[1], c[2], c[3], c[4] = n, kt, t, f
                lines[k] = _row(c)
        break
    if not renames:
        return text
    out = '\n'.join(lines)
    for old_n, new_n, old_f, new_f, old_t, new_t in renames:
        out = out.replace(old_n, new_n)
        fixed = []
        for ln in out.split('\n'):
            if new_n in ln and ln.lstrip().startswith('|'):
                if old_f and old_f != new_f:
                    ln = ln.replace(old_f, new_f)
                if old_t and old_t != new_t:
                    ln = ln.replace(old_t, new_t)
            fixed.append(ln)
        out = '\n'.join(fixed)
    return out


def display_as_exported(text: str, *, lang: str = 'ar', domain: str = '',
                        selected: Optional[Iterable[Any]] = None) -> str:
    out = str(text or '')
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
            out = kpi_rows_as_exported(out, lang, 'Cyber Security')
    except Exception:  # noqa: BLE001
        pass
    return out
