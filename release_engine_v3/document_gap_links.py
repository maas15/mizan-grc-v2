"""Guides and traceability rows follow the document's own gaps.

The exported file completed the gap guides from a fixed list of ten subjects
and numbered them by position, so a gap could carry the steps of another one
(the DLP gap had the steps of access management). The traceability matrix
listed the ten catalogue gaps, so it reported a missing SIEM for an
organisation that has one, and left out the organisation's own gaps.

Both are now tied to the gap table by capability family. Arabic cyber
documents only: other tables are returned as they are.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

from release_engine_v3.generated_gaps import (
    ORG_INITIATIVE_PREFIX, _IN_PLACE, covered_families, in_place_names,
    org_initiative,
)

_DOMAIN = 'cyber'
# a gap that says the control exists but does not cover enough
_PARTIAL = re.compile(r'محدودية|قصور|عدم\s+(?:اكتمال|شمول|انتظام)')
_NUMBERED = re.compile(r'الفجوة\s+(?:رقم\s+)?(\d+)')
# subject of a catalogue guide -> capability family of the gap table
GUIDE_FAMILY = {
    'ciso_governance': 'ecc_governance', 'iam_pam_mfa': 'ecc_iam',
    'soc_siem': 'ecc_soc', 'csirt': 'ecc_incident_response',
    'vulnerability': 'ecc_vulnerability', 'dlp': 'dlp',
    'data_classification': 'data_classification', 'encryption': 'encryption',
    'sensitive_data': 'sensitive_handling',
    'transit_rest': 'data_protection',
}


def _registry() -> Dict[str, Dict[str, str]]:
    from release_engine.traceability_substance_model import (
        TRACE_CANONICAL_REGISTRY,
    )
    return TRACE_CANONICAL_REGISTRY


def gap_family(name: str) -> str:
    """Capability family of a gap name, or ''."""
    name = str(name or '').strip()
    for fam, spec in _registry().items():
        if spec['expected_gap'] == name:
            return fam
    known = in_place_names(_DOMAIN).get(name)
    if known:
        return known
    fams = covered_families(name, _DOMAIN)
    return fams[0] if fams else ''


def _guide_family(table: Dict[str, Any]) -> str:
    from release_engine_v3.rel34_visible_output_quality import (
        CYBER_GAP_ACTION_CATALOG,
    )
    title = str(table.get('title') or '').strip()
    key = table.get('rel34_gap_key') or next(
        (e['key'] for e in CYBER_GAP_ACTION_CATALOG if e['title'] == title),
        '')
    return GUIDE_FAMILY.get(key, '')


def match_gap_guides(tables: Sequence[Dict[str, Any]],
                     gap_names: Sequence[str]) -> List[Dict[str, Any]]:
    """Give each catalogue guide to the gap of its own family, in the order
    of the gap table. A guide whose subject has no gap left is dropped."""
    tables = list(tables or [])
    names = [str(n).strip() for n in gap_names or [] if str(n).strip()]
    fam_of = [_guide_family(t) for t in tables]
    if not names or not any(fam_of) or not any(
            gap_family(n) for n in names):
        return tables
    numbered = {}
    other = []
    for t, fam in zip(tables, fam_of):
        m = _NUMBERED.search(str(t.get('title') or ''))
        if m and 1 <= int(m.group(1)) <= len(names):
            numbered.setdefault(int(m.group(1)), t)
        elif not fam:
            other.append(t)
    used = set()
    for i, name in enumerate(names, 1):
        if i in numbered:
            continue
        fam = gap_family(name)
        j = next((k for k, f in enumerate(fam_of)
                  if f and f == fam and k not in used), None)
        if j is None:
            continue
        used.add(j)
        numbered[i] = dict(
            tables[j], title=f'دليل تطبيق الفجوة {i}: {name}')
    return [numbered[i] for i in sorted(numbered)] + other


def _rows(block: Any, column: str) -> List[List[str]]:
    for t in ((block or {}).get('tables') or []):
        header = [str(h) for h in (t.get('header') or [])]
        if any(column in h for h in header):
            return [[str(c) for c in r] for r in (t.get('rows') or [])]
    return []


def trace_tables(split_tables: Sequence[Dict[str, Any]],
                 gap_block: Any, roadmap_block: Any = None
                 ) -> List[Dict[str, Any]]:
    """Traceability tables that name the gaps of this document."""
    tables = [dict(t) for t in split_tables or []]
    registry = _registry()
    expected = {s['expected_gap']: f for f, s in registry.items()}
    treat = {s['initiative']: f for f, s in registry.items()}
    gaps = [(r[1].strip(), r[3].strip() if len(r) > 3 else '')
            for r in _rows(gap_block, 'الفجوة') if len(r) > 1]
    gap_tables = [t for t in tables if t.get('schema') == 'trace_fw_gap']
    init_tables = [t for t in tables if t.get('schema') == 'trace_fw_init']
    if not gaps or not gap_tables or not any(
            str(r[-1]).strip() in expected
            for t in gap_tables for r in t.get('rows') or []):
        return tables
    of_family: Dict[str, List[str]] = {}
    for name, _prio in gaps:
        of_family.setdefault(gap_family(name), []).append(name)
    listed = set()
    for t in gap_tables:
        rows = []
        for r in t.get('rows') or []:
            r = list(r)
            fam = expected.get(str(r[-1]).strip())
            if fam and of_family.get(fam):
                r[-1] = of_family[fam][0]
            listed.add(str(r[-1]).strip())
            rows.append(r)
        t['rows'] = rows
    in_place = {fam: v for fam, v in _IN_PLACE[_DOMAIN].items()
                if v[1] in dict(gaps) or any(
                    _PARTIAL.match(n) for n in of_family.get(fam, ()))}
    for t in init_tables:
        t['rows'] = [
            [in_place[treat[c]][2]
             if i == 1 and treat.get(c) in in_place else c
             for i, c in enumerate(r)] for r in t.get('rows') or []]
    # gaps of the organisation outside the catalogue families
    first = gap_tables[0]
    framework = next((str(r[0]) for r in first['rows'] if r), '')
    road = {r[2].strip(): r for r in _rows(roadmap_block, 'المبادرة')
            if len(r) > 5}
    for name, prio in gaps:
        if name in listed:
            continue
        initiative = org_initiative(name)
        row = road.get(initiative)
        first['rows'].append([framework, 'فجوة خاصة بالمنظمة', name])
        if init_tables and row:
            init_tables[0]['rows'].append([
                framework, initiative, f'إنجاز: {row[4]}',
                f'استمرار فجوة ذات أولوية {prio}' if prio
                else 'استمرار الفجوة'])
    # and the own subject of each selected framework
    from release_engine_v3.framework_requirements import (
        is_requirement_initiative,
    )
    for name, row in road.items():
        if not init_tables or not is_requirement_initiative(name):
            continue
        fw = row[5].strip()
        entry = [fw, name, f'إنجاز: {row[4]}', f'عدم استيفاء متطلب {fw}']
        own = next((t for t in init_tables
                    if str(t.get('title') or '').startswith(fw)), None)
        if own is None:
            own = dict(init_tables[0], title=f'{fw} — المبادرات', rows=[])
            init_tables.append(own)
            tables.append(own)
        own['rows'] = list(own['rows']) + [entry]
    return tables
