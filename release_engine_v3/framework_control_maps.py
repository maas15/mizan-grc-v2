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


# ---------------------------------------------------------------------------
# ISO/IEC 27001:2022 — management-system requirements (clauses 4 to 10).
#
# The cyber catalogue describes security capabilities; it does not cover
# what makes an ISMS certifiable: scope, risk assessment and treatment with a
# Statement of Applicability, objectives, competence, internal audit,
# management review and corrective action. With ISO 27001 selected the
# document carries these as an appendix table.
#
# Clause numbers and titles follow the 2022 edition's table of contents
# (6.3 Planning of changes is new; 10.1 is Continual improvement and 10.2
# Nonconformity and corrective action). The "output" column names the
# documented information each clause asks the organisation to keep; the
# owner column is a proposal for the product owner to review.
# ---------------------------------------------------------------------------
ISO27001_ISMS_CLAUSES_AR: Tuple[Tuple[str, str, str, str], ...] = (
    ('4.1 / 4.2', 'فهم سياق المنظمة واحتياجات الأطراف المعنية',
     'قائمة القضايا الداخلية والخارجية ومتطلبات الأطراف المعنية', 'الإدارة العليا'),
    ('4.3', 'تحديد نطاق نظام إدارة أمن المعلومات',
     'وثيقة نطاق نظام إدارة أمن المعلومات', 'الإدارة العليا'),
    ('5.1 / 5.3', 'القيادة والالتزام وتحديد الأدوار والمسؤوليات والصلاحيات',
     'تكليفات موثقة بأدوار أمن المعلومات', 'الإدارة العليا'),
    ('5.2', 'سياسة أمن المعلومات', 'سياسة أمن المعلومات المعتمدة', 'الإدارة العليا'),
    ('6.1.2', 'تقييم مخاطر أمن المعلومات',
     'منهجية تقييم المخاطر الموثقة', 'مسؤول أمن المعلومات'),
    ('6.1.3', 'معالجة مخاطر أمن المعلومات',
     'خطة معالجة المخاطر وبيان قابلية التطبيق', 'مسؤول أمن المعلومات'),
    ('6.2', 'أهداف أمن المعلومات والتخطيط لتحقيقها',
     'أهداف أمن المعلومات الموثقة', 'مسؤول أمن المعلومات'),
    ('6.3', 'التخطيط للتغييرات', 'سجل التغييرات المخططة على النظام',
     'مسؤول أمن المعلومات'),
    ('7.2 / 7.3', 'الكفاءة والتوعية', 'أدلة الكفاءة وسجلات التوعية',
     'الموارد البشرية'),
    ('7.5', 'المعلومات الموثقة', 'إجراء ضبط الوثائق والسجلات',
     'مسؤول أمن المعلومات'),
    ('8.1', 'التخطيط والضبط التشغيلي', 'أدلة تنفيذ العمليات المخططة',
     'مسؤول أمن المعلومات'),
    ('8.2 / 8.3', 'تنفيذ تقييم المخاطر ومعالجتها دورياً',
     'نتائج تقييم المخاطر ونتائج معالجتها', 'مسؤول أمن المعلومات'),
    ('9.1', 'المراقبة والقياس والتحليل والتقييم',
     'نتائج المراقبة والقياس', 'مسؤول أمن المعلومات'),
    ('9.2', 'التدقيق الداخلي', 'برنامج التدقيق الداخلي ونتائجه',
     'التدقيق الداخلي'),
    ('9.3', 'مراجعة الإدارة', 'نتائج مراجعات الإدارة', 'الإدارة العليا'),
    ('10.1', 'التحسين المستمر', 'سجل إجراءات التحسين', 'مسؤول أمن المعلومات'),
    ('10.2', 'عدم المطابقة والإجراءات التصحيحية',
     'سجل حالات عدم المطابقة والإجراءات التصحيحية', 'مسؤول أمن المعلومات'),
)
ISO27001_ISMS_CLAUSES_EN: Tuple[Tuple[str, str, str, str], ...] = (
    ('4.1 / 4.2', 'Context of the organization and interested parties',
     'List of internal and external issues and interested-party requirements',
     'Top management'),
    ('4.3', 'Scope of the information security management system',
     'ISMS scope document', 'Top management'),
    ('5.1 / 5.3', 'Leadership, roles, responsibilities and authorities',
     'Documented information security role assignments', 'Top management'),
    ('5.2', 'Information security policy', 'Approved information security policy',
     'Top management'),
    ('6.1.2', 'Information security risk assessment',
     'Documented risk assessment process', 'Information security officer'),
    ('6.1.3', 'Information security risk treatment',
     'Risk treatment plan and Statement of Applicability',
     'Information security officer'),
    ('6.2', 'Information security objectives and planning to achieve them',
     'Documented information security objectives', 'Information security officer'),
    ('6.3', 'Planning of changes', 'Record of planned changes to the ISMS',
     'Information security officer'),
    ('7.2 / 7.3', 'Competence and awareness',
     'Evidence of competence and awareness records', 'Human resources'),
    ('7.5', 'Documented information', 'Document and record control procedure',
     'Information security officer'),
    ('8.1', 'Operational planning and control',
     'Evidence that planned processes were carried out',
     'Information security officer'),
    ('8.2 / 8.3', 'Risk assessment and risk treatment in operation',
     'Risk assessment results and risk treatment results',
     'Information security officer'),
    ('9.1', 'Monitoring, measurement, analysis and evaluation',
     'Monitoring and measurement results', 'Information security officer'),
    ('9.2', 'Internal audit', 'Internal audit programme and results',
     'Internal audit'),
    ('9.3', 'Management review', 'Management review results', 'Top management'),
    ('10.1', 'Continual improvement', 'Improvement action log',
     'Information security officer'),
    ('10.2', 'Nonconformity and corrective action',
     'Nonconformity and corrective action log', 'Information security officer'),
)


def iso27001_isms_table(lang: str = 'ar') -> Dict[str, Any]:
    """Appendix table of the ISMS management-system requirements."""
    en = str(lang or '').strip().lower().startswith('en')
    if en:
        return {
            'title': ('ISO/IEC 27001:2022 — management-system requirements '
                      '(clauses 4 to 10)'),
            'header': ['Clause', 'Requirement', 'Documented output',
                       'Proposed owner'],
            'rows': [list(r) for r in ISO27001_ISMS_CLAUSES_EN],
            'col_weights': [0.12, 0.36, 0.32, 0.20],
        }
    return {
        'title': ('متطلبات نظام إدارة أمن المعلومات وفق ISO/IEC 27001:2022 '
                  '(البنود 4 إلى 10)'),
        'header': ['البند', 'المتطلب', 'المخرج الموثق', 'المسؤول المقترح'],
        'rows': [list(r) for r in ISO27001_ISMS_CLAUSES_AR],
        'col_weights': [0.12, 0.36, 0.32, 0.20],
    }


def cite_iso27001_in_pillar_titles(blocks: Dict[str, Any]) -> Dict[str, Any]:
    """Each pillar title lists the Annex A controls its initiatives map to."""
    out = dict(blocks or {})
    pil = dict(out.get('strategic_pillars') or {})
    pbs = pil.get('pillar_blocks')
    if not isinstance(pbs, list):
        return out
    new = []
    for pb in pbs:
        pb2 = dict(pb) if isinstance(pb, dict) else pb
        title = str((pb2 or {}).get('title') or '') if isinstance(pb2, dict) else ''
        rows = ((pb2.get('table') or {}).get('rows') or []) if isinstance(pb2, dict) else []
        if title and rows and 'A.' not in title:
            controls: List[str] = []
            for r in rows:
                for c in iso27001_controls_for(' | '.join(str(x) for x in r[:2])):
                    if c not in controls:
                        controls.append(c)
            if controls:
                base = re.sub(r'\s*—\s*ISO[^—]*$', '', title).strip()
                shown = controls[:8]
                more = ' …' if len(controls) > 8 else ''
                pb2['title'] = f'{base} — ISO 27001: {", ".join(shown)}{more}'
        new.append(pb2)
    pil['pillar_blocks'] = new
    out['strategic_pillars'] = pil
    return out


def add_iso27001_isms_appendix(blocks: Dict[str, Any], lang: str = 'ar') -> Dict[str, Any]:
    out = dict(blocks or {})
    appx = dict(out.get('appendices') or {})
    tables = [t for t in (appx.get('framework_tables') or [])
              if 'ISO/IEC 27001' not in str((t or {}).get('title', ''))]
    table = iso27001_isms_table(lang)
    # the appendix takes the letter after the ones already used
    used = 2 + bool(appx.get('gap_action_tables')) + bool(
        appx.get('kpi_guide_tables'))
    en = str(lang or '').strip().lower().startswith('en')
    letters = 'ABCDEF' if en else ('أ', 'ب', 'ج', 'د', 'هـ', 'و')
    letter = letters[min(used, len(letters) - 1)]
    table['title'] = (f'Appendix {letter} — {table["title"]}' if en
                      else f'ملحق {letter} — {table["title"]}')
    tables.append(table)
    appx['framework_tables'] = tables
    out['appendices'] = appx
    return out
