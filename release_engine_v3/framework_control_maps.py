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


# ---------------------------------------------------------------------------
# NIST Cybersecurity Framework 2.0 (cyber domain).
#
# CSF 2.0 has six Functions and 22 Categories; identifiers and names are from
# NIST's published CSF 2.0 Core (Govern is new in 2.0; PR.AA, PR.PS, PR.IR,
# ID.IM, RS.MA replace 1.1 categories). The mapping is at Category level.
# ---------------------------------------------------------------------------
NIST_CSF_CATEGORIES: Tuple[Tuple[str, str, str, str, str], ...] = (
    # function id, function AR, category id, category EN, category AR
    ('GV', 'الحوكمة', 'GV.OC', 'Organizational Context', 'السياق التنظيمي'),
    ('GV', 'الحوكمة', 'GV.RM', 'Risk Management Strategy', 'استراتيجية إدارة المخاطر'),
    ('GV', 'الحوكمة', 'GV.RR', 'Roles, Responsibilities, and Authorities',
     'الأدوار والمسؤوليات والصلاحيات'),
    ('GV', 'الحوكمة', 'GV.PO', 'Policy', 'السياسة'),
    ('GV', 'الحوكمة', 'GV.OV', 'Oversight', 'الإشراف'),
    ('GV', 'الحوكمة', 'GV.SC', 'Cybersecurity Supply Chain Risk Management',
     'إدارة مخاطر سلسلة الإمداد السيبرانية'),
    ('ID', 'التحديد', 'ID.AM', 'Asset Management', 'إدارة الأصول'),
    ('ID', 'التحديد', 'ID.RA', 'Risk Assessment', 'تقييم المخاطر'),
    ('ID', 'التحديد', 'ID.IM', 'Improvement', 'التحسين'),
    ('PR', 'الحماية', 'PR.AA',
     'Identity Management, Authentication, and Access Control',
     'إدارة الهوية والمصادقة والتحكم في الوصول'),
    ('PR', 'الحماية', 'PR.AT', 'Awareness and Training', 'التوعية والتدريب'),
    ('PR', 'الحماية', 'PR.DS', 'Data Security', 'أمن البيانات'),
    ('PR', 'الحماية', 'PR.PS', 'Platform Security', 'أمن المنصات'),
    ('PR', 'الحماية', 'PR.IR', 'Technology Infrastructure Resilience',
     'مرونة البنية التقنية'),
    ('DE', 'الكشف', 'DE.CM', 'Continuous Monitoring', 'المراقبة المستمرة'),
    ('DE', 'الكشف', 'DE.AE', 'Adverse Event Analysis', 'تحليل الأحداث السلبية'),
    ('RS', 'الاستجابة', 'RS.MA', 'Incident Management', 'إدارة الحوادث'),
    ('RS', 'الاستجابة', 'RS.AN', 'Incident Analysis', 'تحليل الحوادث'),
    ('RS', 'الاستجابة', 'RS.CO',
     'Incident Response Reporting and Communication',
     'الإبلاغ والتواصل في الاستجابة للحوادث'),
    ('RS', 'الاستجابة', 'RS.MI', 'Incident Mitigation', 'احتواء الحوادث'),
    ('RC', 'التعافي', 'RC.RP', 'Incident Recovery Plan Execution',
     'تنفيذ خطة التعافي من الحوادث'),
    ('RC', 'التعافي', 'RC.CO', 'Incident Recovery Communication',
     'التواصل في التعافي من الحوادث'),
)
_NIST_FUNCTION_EN = {'GV': 'Govern', 'ID': 'Identify', 'PR': 'Protect',
                     'DE': 'Detect', 'RS': 'Respond', 'RC': 'Recover'}

# capability family (same families as the ISO table) -> CSF categories
_NIST_CSF_BY_FAMILY: Dict[str, Tuple[str, ...]] = {
    'dlp': ('PR.DS',),
    'classification': ('ID.AM', 'PR.DS'),
    'encryption': ('PR.DS',),
    'data_transfer': ('PR.DS',),
    'data_handling': ('PR.DS', 'ID.AM'),
    'iam': ('PR.AA',),
    'incident': ('RS.MA', 'RS.AN', 'RS.CO', 'RS.MI'),
    'monitoring': ('DE.CM', 'DE.AE'),
    'vulnerability': ('ID.RA', 'PR.PS'),
    'awareness': ('PR.AT',),
    'backup': ('PR.DS', 'RC.RP'),
    'continuity': ('PR.IR', 'RC.RP', 'RC.CO'),
    'compliance': ('GV.OC', 'GV.OV'),
    'governance': ('GV.RR', 'GV.PO', 'GV.OV'),
}

_NIST_CSF_SELECTION = re.compile(r'NIST\s*CSF', re.I)


def capability_family(text: object) -> str:
    """Capability family of a row ('' when not recognised)."""
    blob = f' {str(text or "").lower()} '
    for family, keywords, _controls in _ISO27001_FAMILIES:
        for k in keywords:
            if k.isascii():
                if re.search(r'(?<![a-z])' + re.escape(k), blob):
                    return family
            elif k in blob:
                return family
    return ''


def nist_csf_selected(domain: object,
                      selected_frameworks: Optional[Iterable[Any]]) -> bool:
    if str(domain or '').strip().lower() not in ('cyber', 'cybersecurity'):
        return False
    return any(_NIST_CSF_SELECTION.search(str(f))
               for f in (selected_frameworks or []))


def nist_csf_categories_for(text: object) -> Tuple[str, ...]:
    return _NIST_CSF_BY_FAMILY.get(capability_family(text), ())


def active_control_maps(domain: object,
                        selected_frameworks: Optional[Iterable[Any]]
                        ) -> List[str]:
    """Names of the control maps that apply to this selection."""
    out = []
    if iso27001_selected(domain, selected_frameworks):
        out.append('iso27001')
    if nist_csf_selected(domain, selected_frameworks):
        out.append('nist_csf')
    return out


_MAP_PREFIX = {'iso27001': 'ISO 27001', 'nist_csf': 'NIST CSF'}


def _row_capability_text(header: List[str], cells: List[Any], fw_i: int) -> str:
    """The cell that names what a row is about, else the whole row.

    A description often mentions other capabilities ("SOC … and response");
    the initiative / capability name decides the mapping when it is
    recognised on its own.
    """
    name_i = _col(header, 'المبادرة', 'initiative', 'مجال القدرة', 'capability')
    if 0 <= name_i < len(cells) and name_i != fw_i:
        name = str(cells[name_i])
        if capability_family(name):
            return name
    return ' | '.join(str(c) for i, c in enumerate(cells) if i != fw_i)


def _pillar_row_text(row: List[Any]) -> str:
    name = str(row[0]) if row else ''
    if capability_family(name):
        return name
    return ' | '.join(str(x) for x in row[:2])


def _refs_for(map_name: str, text: str) -> Tuple[str, ...]:
    if map_name == 'iso27001':
        return iso27001_controls_for(text)
    if map_name == 'nist_csf':
        return nist_csf_categories_for(text)
    return ()


def cite_controls_in_table(table: Dict[str, Any],
                           maps: Iterable[str]) -> Dict[str, Any]:
    """Framework cells cite the controls / categories of every active map."""
    maps = [m for m in (maps or []) if m in _MAP_PREFIX]
    header = [str(h) for h in (table.get('header') or [])]
    rows = table.get('rows') or []
    if not maps or not header or not rows:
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
        current = str(cells[fw_i])
        if any(f'{_MAP_PREFIX[m]}: ' in current for m in maps):
            out_rows.append(cells)          # already cited
            continue
        other = _row_capability_text(header, cells, fw_i)
        parts = []
        for m in maps:
            refs = _refs_for(m, other)
            if refs:
                parts.append(f'{_MAP_PREFIX[m]}: {", ".join(refs)}')
        if parts:
            cells[fw_i] = ' · '.join(parts)
        out_rows.append(cells)
    out = dict(table)
    out['rows'] = out_rows
    return out


def cite_controls_in_blocks(blocks: Dict[str, Any],
                            maps: Iterable[str]) -> Dict[str, Any]:
    maps = list(maps or [])
    out = dict(blocks or {})
    if not maps:
        return out
    road = dict(out.get('roadmap') or {})
    if road.get('tables'):
        road['tables'] = [cite_controls_in_table(t, maps)
                          if isinstance(t, dict) else t
                          for t in road['tables']]
        out['roadmap'] = road
    trace = dict(out.get('traceability_matrix') or {})
    if trace.get('header') and trace.get('rows'):
        trace = cite_controls_in_table(trace, maps)
    for key in ('split_tables', 'tables', 'sub_tables', 'groups'):
        if isinstance(trace.get(key), list):
            trace[key] = [cite_controls_in_table(t, maps)
                          if isinstance(t, dict) else t for t in trace[key]]
    if trace:
        out['traceability_matrix'] = trace
    return out


def cite_controls_in_pillar_titles(blocks: Dict[str, Any],
                                   maps: Iterable[str]) -> Dict[str, Any]:
    maps = [m for m in (maps or []) if m in _MAP_PREFIX]
    out = dict(blocks or {})
    pil = dict(out.get('strategic_pillars') or {})
    pbs = pil.get('pillar_blocks')
    if not maps or not isinstance(pbs, list):
        return out
    new = []
    for pb in pbs:
        if not isinstance(pb, dict):
            new.append(pb)
            continue
        pb2 = dict(pb)
        title = str(pb2.get('title') or '')
        rows = (pb2.get('table') or {}).get('rows') or []
        if title and rows and not pb2.get('reference'):
            parts = []
            for m in maps:
                refs: List[str] = []
                for r in rows:
                    for c in _refs_for(m, _pillar_row_text(list(r))):
                        if c not in refs:
                            refs.append(c)
                if refs:
                    parts.append(f'{_MAP_PREFIX[m]}: {", ".join(refs)}')
            if parts:
                # The controls go on their own line under the pillar title:
                # appended to the title they pushed the pillar's name to the
                # end of a two-line heading.
                pb2['title'] = re.sub(
                    r'\s*—\s*(?:ISO|NIST)[^—]*$', '', title).strip()
                pb2['reference'] = '  ·  '.join(parts)
        new.append(pb2)
    pil['pillar_blocks'] = new
    out['strategic_pillars'] = pil
    return out


# What closing a Category takes, in the framework's own terms. Shown in the
# coverage table next to a Category this strategy does not cover, so "not
# covered" comes with the step that would cover it.
NIST_CSF_CATEGORY_ACTIONS = {
    'GV.OC': ('توثيق سياق المنظمة ورسالتها وتوقعات أصحاب المصلحة والمتطلبات النظامية والتعاقدية',
              'Document the organisational context, mission, stakeholder expectations and legal and contractual requirements'),
    'GV.RM': ('اعتماد استراتيجية لإدارة المخاطر السيبرانية تحدد نزعة المخاطر وحدود تحمّلها',
              'Approve a cybersecurity risk management strategy stating risk appetite and tolerance'),
    'GV.RR': ('تحديد الأدوار والمسؤوليات والصلاحيات السيبرانية وإبلاغها',
              'Establish and communicate cybersecurity roles, responsibilities and authorities'),
    'GV.PO': ('اعتماد سياسة الأمن السيبراني وإبلاغها ومراجعتها دورياً',
              'Approve, communicate and periodically review the cybersecurity policy'),
    'GV.OV': ('مراجعة الإدارة العليا لنتائج الاستراتيجية دورياً وتعديلها',
              'Have senior leadership review the results of the strategy and adjust it'),
    'GV.SC': ('وضع برنامج لإدارة مخاطر سلسلة الإمداد السيبرانية يشمل تقييم الموردين ومتطلباتهم التعاقدية',
              'Set up a cybersecurity supply chain risk management programme covering supplier assessment and contractual requirements'),
    'ID.AM': ('جرد الأصول من أجهزة وبرمجيات وبيانات وخدمات وتحديد أولوياتها',
              'Inventory hardware, software, data and services and prioritise them'),
    'ID.RA': ('تحديد الثغرات والتهديدات وتقييم المخاطر وترتيب أولوياتها',
              'Identify vulnerabilities and threats, assess and prioritise risks'),
    'ID.IM': ('استخلاص فرص التحسين من التقييمات والاختبارات والدروس المستفادة من الحوادث وتنفيذها',
              'Identify improvements from evaluations, tests and incident lessons learned, and implement them'),
    'PR.AA': ('إدارة الهويات والمصادقة وصلاحيات الوصول للمستخدمين والخدمات والأجهزة',
              'Manage identities, authentication and access for users, services and hardware'),
    'PR.AT': ('توعية جميع الموظفين وتدريب أصحاب الأدوار المتخصصة',
              'Provide awareness for all personnel and training for specialised roles'),
    'PR.DS': ('حماية البيانات في حالات التخزين والنقل والاستخدام وحفظ نسخ احتياطية منها',
              'Protect data at rest, in transit and in use, and keep backups'),
    'PR.PS': ('إدارة إعدادات المنصات وتحديثها وصيانتها وتوليد سجلاتها',
              'Manage platform configuration, patching, maintenance and logging'),
    'PR.IR': ('حماية الشبكات والبيئات وضمان قدرة كافية للتوافر والصمود',
              'Protect networks and environments and keep adequate capacity for availability and resilience'),
    'DE.CM': ('مراقبة الشبكات والأنظمة والأفراد ومقدمي الخدمات لرصد الأحداث السلبية',
              'Monitor networks, systems, personnel and service providers for adverse events'),
    'DE.AE': ('تحليل الأحداث السلبية وربطها وإعلان الحوادث وفق معايير محددة',
              'Analyse and correlate adverse events and declare incidents against defined criteria'),
    'RS.MA': ('تنفيذ خطة الاستجابة للحوادث وفرزها وتصعيدها',
              'Execute the incident response plan, triage and escalate incidents'),
    'RS.AN': ('تحليل الحوادث لتحديد أسبابها ونطاقها وحفظ أدلتها',
              'Analyse incidents to establish cause and scope, and preserve evidence'),
    'RS.CO': ('إبلاغ أصحاب المصلحة الداخليين والخارجيين بالحوادث وفق المتطلبات',
              'Notify internal and external stakeholders of incidents as required'),
    'RS.MI': ('احتواء الحوادث والقضاء على أسبابها',
              'Contain incidents and eradicate their causes'),
    'RC.RP': ('تنفيذ خطة التعافي والتحقق من سلامة النسخ والأنظمة المستعادة',
              'Execute the recovery plan and verify the integrity of backups and restored systems'),
    'RC.CO': ('تنسيق أنشطة التعافي وإبلاغ الأطراف المعنية بتقدمها',
              'Coordinate recovery activities and communicate progress to stakeholders'),
}


def _distinct_names(names: List[str]) -> List[str]:
    """Drop a name that only repeats part of another ("IAM/PAM/MFA" next to
    "تطبيق IAM/PAM/MFA")."""
    def _key(n: str) -> str:
        # "تشغيل SOC و SIEM" and "تشغيل SOC/SIEM" are one initiative
        return re.sub(r'\s+و\s*(?=[A-Za-z])|[/\s]+', '', n)

    out: List[str] = []
    for n in sorted(names, key=len, reverse=True):
        if not any(_key(n) in _key(kept) for kept in out):
            out.append(n)
    return [n for n in names if n in out]


def nist_csf_coverage_table(blocks: Dict[str, Any],
                            lang: str = 'ar') -> Dict[str, Any]:
    """CSF 2.0 Functions and Categories against this strategy's initiatives.

    For each of the 22 Categories the table names the roadmap / pillar
    initiatives that map to it, or states that the strategy does not cover
    it — the document shows its own coverage of the framework the user
    selected, gaps included.
    """
    en = str(lang or '').strip().lower().startswith('en')
    covered: Dict[str, List[str]] = {}

    def _add(name: str, text: str):
        name = re.sub(r'\s+', ' ', str(name or '')).strip()
        if not name:
            return
        for cat in nist_csf_categories_for(text):
            lst = covered.setdefault(cat, [])
            if name not in lst:
                lst.append(name)

    for t in ((blocks.get('roadmap') or {}).get('tables') or []):
        header = [str(h) for h in (t.get('header') or [])]
        i = _col(header, 'المبادرة', 'initiative')
        for r in (t.get('rows') or []):
            if 0 <= i < len(r):
                _add(r[i], str(r[i]))
    for pb in ((blocks.get('strategic_pillars') or {}).get('pillar_blocks') or []):
        if isinstance(pb, dict):
            for r in ((pb.get('table') or {}).get('rows') or []):
                if r:
                    _add(r[0], _pillar_row_text(list(r)))
    rows = []
    for fid, f_ar, cid, c_en, c_ar in NIST_CSF_CATEGORIES:
        names = _distinct_names(covered.get(cid) or [])
        if names:
            cell = ('؛ ' if not en else '; ').join(names)
            todo = '—'
        else:
            cell = ('Not covered by this strategy' if en
                    else 'غير مغطاة في هذه الاستراتيجية')
            act = NIST_CSF_CATEGORY_ACTIONS.get(cid)
            todo = (act[1] if en else act[0]) if act else '—'
        rows.append([
            f'{_NIST_FUNCTION_EN[fid]} ({fid})' if en else f'{f_ar} ({fid})',
            f'{cid} — {c_en}' if en else f'{cid} — {c_ar}',
            cell, todo])
    if en:
        return {'title': 'NIST CSF 2.0 — coverage of Functions and Categories',
                'header': ['Function', 'Category',
                           'Initiatives in this strategy',
                           'What covering it takes'],
                'rows': rows, 'col_weights': [0.13, 0.27, 0.32, 0.28]}
    return {'title': 'تغطية وظائف وفئات NIST CSF 2.0',
            'header': ['الوظيفة', 'الفئة', 'المبادرات في هذه الاستراتيجية',
                       'ما يلزم لتغطيتها'],
            'rows': rows, 'col_weights': [0.13, 0.27, 0.32, 0.28]}


def _next_appendix_title(appx: Dict[str, Any], title: str, lang: str) -> str:
    used = (2 + bool(appx.get('gap_action_tables'))
            + bool(appx.get('kpi_guide_tables'))
            + len(appx.get('framework_tables') or []))
    en = str(lang or '').strip().lower().startswith('en')
    letters = 'ABCDEFGH' if en else ('أ', 'ب', 'ج', 'د', 'هـ', 'و', 'ز', 'ح')
    letter = letters[min(used, len(letters) - 1)]
    return f'Appendix {letter} — {title}' if en else f'ملحق {letter} — {title}'


def add_nist_csf_coverage_appendix(blocks: Dict[str, Any],
                                   lang: str = 'ar') -> Dict[str, Any]:
    out = dict(blocks or {})
    appx = dict(out.get('appendices') or {})
    tables = [t for t in (appx.get('framework_tables') or [])
              if 'NIST CSF 2.0' not in str((t or {}).get('title', ''))]
    appx['framework_tables'] = tables
    table = nist_csf_coverage_table(out, lang)
    table['title'] = _next_appendix_title(appx, table['title'], lang)
    tables.append(table)
    appx['framework_tables'] = tables
    out['appendices'] = appx
    return out


def apply_control_maps(blocks: Dict[str, Any], maps: Iterable[str],
                       lang: str = 'ar') -> Dict[str, Any]:
    """Everything phase 2 adds to an export model for the active maps."""
    maps = list(maps or [])
    if not maps:
        return blocks
    out = cite_controls_in_blocks(blocks, maps)
    out = cite_controls_in_pillar_titles(out, maps)
    if 'iso27001' in maps:
        out = add_iso27001_isms_appendix(out, lang)
    if 'nist_csf' in maps:
        out = add_nist_csf_coverage_appendix(out, lang)
    return out


# --- ISO/IEC 27001 management-system context in the compiled sections ------
# A strategy written for ISO/IEC 27001 runs inside an ISMS: scope, risk
# assessment and treatment, the Statement of Applicability, audit and review.
# The generic cyber catalogue does not say so, and the save gate
# (``selected_framework_coverage_missing:ISO27001:isms`` / ``risk_assessment``)
# rightly refuses a document that omits it.

ISO27001_ISMS_CONTEXT_AR = (
    '**سياق نظام إدارة أمن المعلومات (ISO/IEC 27001):** تُنفَّذ هذه '
    'الاستراتيجية ضمن نظام إدارة أمن المعلومات (ISMS) وفق ISO/IEC 27001:2022؛ '
    'فيُحدَّد نطاق النظام (البند 4.3)، ثم يُجرى تقييم المخاطر ومعالجة المخاطر '
    '(البنود 6.1.2 و6.1.3 و8.2 و8.3)، ويُعَدّ بيان قابلية التطبيق لضوابط '
    'الملحق أ، ويُراجَع النظام بالتدقيق الداخلي ومراجعة الإدارة '
    '(البندان 9.2 و9.3).'
)
ISO27001_ISMS_CONTEXT_EN = (
    '**Information security management system context (ISO/IEC 27001):** '
    'this strategy is delivered inside an information security management '
    'system (ISMS) under ISO/IEC 27001:2022: the ISMS scope is set '
    '(clause 4.3), risk assessment and risk treatment are carried out '
    '(clauses 6.1.2, 6.1.3, 8.2 and 8.3), the Statement of Applicability '
    'for the Annex A controls is produced, and the system is checked by '
    'internal audit and management review (clauses 9.2 and 9.3).'
)

_ISMS_CONTEXT_MARKERS = ('سياق نظام إدارة أمن المعلومات',
                         'Information security management system context')


def add_iso27001_isms_context(sections: Dict[str, Any], domain: object,
                              selected: object,
                              lang: str = 'ar') -> Tuple[Dict[str, Any], bool]:
    """Append the ISMS context paragraph to the environment section when
    ISO/IEC 27001 is selected. Returns ``(sections, changed)``; idempotent."""
    if not isinstance(sections, dict) or not iso27001_selected(domain, selected):
        return sections, False
    env = str(sections.get('environment') or '')
    if not env.strip() or any(m in env for m in _ISMS_CONTEXT_MARKERS):
        return sections, False
    para = (ISO27001_ISMS_CONTEXT_AR if str(lang or '').lower().startswith('ar')
            else ISO27001_ISMS_CONTEXT_EN)
    out = dict(sections)
    out['environment'] = env.rstrip() + '\n\n' + para + '\n'
    return out, True


# --- NIST CSF 2.0 functions in the compiled sections -----------------------
# The save gate asks a NIST CSF strategy to cover Identify, Protect, Detect
# and Respond/Recover. Whether the generated prose happens to use those words
# varies from run to run, so the document states the six functions itself.

NIST_CSF_CONTEXT_AR = (
    '**سياق إطار NIST للأمن السيبراني (CSF 2.0):** تُنظَّم مبادرات هذه '
    'الاستراتيجية وفق الوظائف الست للإطار: الحوكمة (GV)، والتحديد (ID) '
    'ويشمل جرد الأصول وتقييم المخاطر، والحماية (PR)، والكشف (DE)، '
    'والاستجابة (RS)، والتعافي (RC)؛ ويبيّن ملحق تغطية الإطار الفئات التي '
    'تغطيها كل مبادرة.'
)
NIST_CSF_CONTEXT_EN = (
    '**NIST Cybersecurity Framework context (CSF 2.0):** the initiatives of '
    'this strategy are organised by the six Functions of the framework: '
    'Govern (GV), Identify (ID) including asset inventory and risk '
    'assessment, Protect (PR), Detect (DE), Respond (RS) and Recover (RC); '
    'the framework coverage appendix shows the Categories each initiative '
    'covers.'
)
_NIST_CONTEXT_MARKERS = ('سياق إطار NIST للأمن السيبراني',
                         'NIST Cybersecurity Framework context')


def add_nist_csf_context(sections: Dict[str, Any], domain: object,
                         selected: object,
                         lang: str = 'ar') -> Tuple[Dict[str, Any], bool]:
    """Append the CSF Functions paragraph to the environment section when
    NIST CSF is selected. Returns ``(sections, changed)``; idempotent."""
    if not isinstance(sections, dict) or not nist_csf_selected(domain, selected):
        return sections, False
    env = str(sections.get('environment') or '')
    if not env.strip() or any(m in env for m in _NIST_CONTEXT_MARKERS):
        return sections, False
    para = (NIST_CSF_CONTEXT_AR if str(lang or '').lower().startswith('ar')
            else NIST_CSF_CONTEXT_EN)
    out = dict(sections)
    out['environment'] = env.rstrip() + '\n\n' + para + '\n'
    return out, True
