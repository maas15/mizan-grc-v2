"""Phase 2 — rows of a document point to the selected framework's own controls.

First framework: ISO/IEC 27001:2022 (cyber domain). Each capability the
catalogue treats (governance, identity and access, monitoring, incident
response, …) is mapped to the Annex A controls that cover it, and the
traceability matrix and the roadmap cite those controls instead of a bare
framework name.

Control numbers and names were checked against published listings of ISO/IEC
27001:2022 Annex A (93 controls in four themes). The standard's text is not
reproduced; only identifiers and short titles are used.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

# family -> (keywords, Annex A identifiers)
_ISO27001_FAMILIES: Tuple[Tuple[str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    ('dlp', ('dlp', 'تسرب', 'leak'), ('A.8.12',)),
    ('classification', ('تصنيف', 'classif', 'جرد البيانات'),
     ('A.5.12', 'A.5.13')),
    ('encryption', ('تشفير', 'مفاتيح', 'encrypt', 'cryptograph', 'key management'),
     ('A.8.24',)),
    ('data_transfer', ('أثناء النقل', 'النقل والتخزين', 'ضوابط الحماية',
                       'مخاطر بيانات', 'in transit', 'at rest'),
     ('A.5.14', 'A.8.24')),
    ('data_handling', ('معالجة البيانات', 'البيانات الحساسة',
                       'إجراءات المعالجة', 'مخاطر معالجة', 'sensitive data',
                       'data handling'), ('A.5.10', 'A.5.12')),
    ('iam', ('iam', 'pam', 'mfa', 'الهوية', 'الوصول', 'الصلاحيات', 'identity',
             'access', 'privileged', 'authentication'),
     ('A.5.15', 'A.5.16', 'A.5.17', 'A.5.18', 'A.8.2', 'A.8.5')),
    ('incident', ('csirt', 'الاستجابة', 'حوادث', 'incident'),
     ('A.5.24', 'A.5.25', 'A.5.26', 'A.5.27')),
    ('monitoring', ('soc', 'siem', 'الرصد', 'المراقبة', 'الكشف', 'monitor',
                    'detection', 'logging'), ('A.8.15', 'A.8.16')),
    ('vulnerability', ('ثغرات', 'التصحيح', 'vulnerab', 'patch'), ('A.8.8',)),
    ('awareness', ('توعية', 'التصيد', 'awareness', 'phishing', 'training'),
     ('A.6.3',)),
    ('backup', ('نسخ احتياطي', 'النسخ الاحتياطي', 'backup', 'استعادة'),
     ('A.8.13',)),
    ('continuity', ('استمرارية', 'التعافي', 'bcp', 'dr ', 'continuity',
                    'disaster', 'resilience', 'المرونة'),
     ('A.5.29', 'A.5.30')),
    ('compliance', ('امتثال', 'الالتزام', 'complian'), ('A.5.36',)),
    ('governance', ('حوكمة', 'ciso', 'سياسات', 'raci', 'لجنة', 'governance',
                    'policy', 'policies', 'committee'), ('A.5.1', 'A.5.2')),
)

ISO27001_CONTROL_TITLES_EN: Dict[str, str] = {
    'A.5.1': 'Policies for information security',
    'A.5.2': 'Information security roles and responsibilities',
    'A.5.10': 'Acceptable use of information and other associated assets',
    'A.5.12': 'Classification of information',
    'A.5.13': 'Labelling of information',
    'A.5.14': 'Information transfer',
    'A.5.15': 'Access control',
    'A.5.16': 'Identity management',
    'A.5.17': 'Authentication information',
    'A.5.18': 'Access rights',
    'A.5.24': 'Information security incident management planning and preparation',
    'A.5.25': 'Assessment and decision on information security events',
    'A.5.26': 'Response to information security incidents',
    'A.5.27': 'Learning from information security incidents',
    'A.5.29': 'Information security during disruption',
    'A.5.30': 'ICT readiness for business continuity',
    'A.5.36': 'Compliance with policies, rules and standards for information security',
    'A.6.3': 'Information security awareness, education and training',
    'A.8.2': 'Privileged access rights',
    'A.8.5': 'Secure authentication',
    'A.8.8': 'Management of technical vulnerabilities',
    'A.8.12': 'Data leakage prevention',
    'A.8.13': 'Information backup',
    'A.8.15': 'Logging',
    'A.8.16': 'Monitoring activities',
    'A.8.24': 'Use of cryptography',
}

_ISO27001_SELECTION = re.compile(r'27001', re.I)


def iso27001_selected(domain: object,
                      selected_frameworks: Optional[Iterable[Any]]) -> bool:
    if str(domain or '').strip().lower() not in ('cyber', 'cybersecurity'):
        return False
    return any(_ISO27001_SELECTION.search(str(f))
               for f in (selected_frameworks or []))


def iso27001_controls_for(text: object) -> Tuple[str, ...]:
    """Annex A identifiers for the capability a row describes, or ()."""
    blob = f' {str(text or "").lower()} '
    for _family, keywords, controls in _ISO27001_FAMILIES:
        for k in keywords:
            if k.isascii():
                # a Latin keyword starts a word ("soc", not "associated")
                if re.search(r'(?<![a-z])' + re.escape(k), blob):
                    return controls
            elif k in blob:
                return controls
    return ()


def _refs(controls: Tuple[str, ...]) -> str:
    return ', '.join(controls)


def _col(header: List[str], *needles: str) -> int:
    for i, h in enumerate(header):
        hl = str(h).strip().lower()
        if any(n in hl for n in needles):
            return i
    return -1


def cite_iso27001_in_table(table: Dict[str, Any]) -> Dict[str, Any]:
    """Framework cells of one table cite the matching Annex A controls.

    The row's capability is read from its other cells. A row whose
    capability is not recognised is left as it is.
    """
    header = [str(h) for h in (table.get('header') or [])]
    rows = table.get('rows') or []
    if not header or not rows:
        return table
    fw_i = _col(header, 'الإطار', 'framework')
    if fw_i < 0:
        return table
    out_rows = []
    for row in rows:
        cells = list(row)
        if len(cells) <= fw_i:
            out_rows.append(row)
            continue
        other = ' | '.join(str(c) for i, c in enumerate(cells) if i != fw_i)
        controls = iso27001_controls_for(other)
        if controls and 'A.' not in str(cells[fw_i]):
            cells[fw_i] = f'ISO 27001: {_refs(controls)}'
        out_rows.append(cells)
    out = dict(table)
    out['rows'] = out_rows
    return out


def cite_iso27001_in_blocks(blocks: Dict[str, Any]) -> Dict[str, Any]:
    """Apply ``cite_iso27001_in_table`` to the roadmap and traceability."""
    out = dict(blocks or {})
    road = dict(out.get('roadmap') or {})
    if road.get('tables'):
        road['tables'] = [cite_iso27001_in_table(t) if isinstance(t, dict)
                          else t for t in road['tables']]
        out['roadmap'] = road
    trace = dict(out.get('traceability_matrix') or {})
    if trace.get('header') and trace.get('rows'):
        trace = cite_iso27001_in_table(trace)
    for key in ('split_tables', 'tables', 'sub_tables', 'groups'):
        if isinstance(trace.get(key), list):
            trace[key] = [cite_iso27001_in_table(t) if isinstance(t, dict)
                          else t for t in trace[key]]
    if trace:
        out['traceability_matrix'] = trace
    return out
