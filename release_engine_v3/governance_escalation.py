"""Reporting and escalation lines for governance roles (AI domain).

Outside the cyber domain the governance table is derived from the owners
named in the strategy's KPI, pillar and roadmap tables, which gives a role
and its scope but no reporting line: the "Reporting / Escalation" column was
empty for every role.

The lines below are editorial content, drafted for review by the product
owner. They describe one consistent structure:

    AI Governance Committee / executive management
        Head of AI Governance
            AI Governance Manager, AI Ethics Officer, AI Compliance Lead,
            Model Risk Manager
                operational roles

A role that is not listed gets no line (the cell stays empty); nothing is
invented for owners the catalogue does not know.
"""
from __future__ import annotations

import re
from typing import Dict

AI_ESCALATION_AR: Dict[str, str] = {
    'رئيس حوكمة الذكاء الاصطناعي':
        'يرفع تقاريره إلى لجنة حوكمة الذكاء الاصطناعي والإدارة التنفيذية',
    'مدير حوكمة AI':
        'يرفع تقاريره إلى رئيس حوكمة الذكاء الاصطناعي',
    'مسؤول أخلاقيات الذكاء الاصطناعي':
        'يرفع تقاريره إلى رئيس حوكمة الذكاء الاصطناعي، ويصعّد حالات '
        'الاستخدام الحساسة إلى لجنة حوكمة الذكاء الاصطناعي',
    'قائد امتثال الذكاء الاصطناعي':
        'يرفع تقاريره إلى رئيس حوكمة الذكاء الاصطناعي، ويصعّد حالات عدم '
        'الامتثال إلى لجنة حوكمة الذكاء الاصطناعي',
    'مدير مخاطر النماذج':
        'يرفع تقاريره إلى رئيس حوكمة الذكاء الاصطناعي، ويصعّد المخاطر '
        'العالية إلى لجنة حوكمة الذكاء الاصطناعي',
    'مسؤول الإشراف البشري':
        'يرفع تقاريره إلى مسؤول أخلاقيات الذكاء الاصطناعي',
    'محلل AI':
        'يرفع تقاريره إلى مدير مخاطر النماذج',
    'مدير بيانات التدريب':
        'يرفع تقاريره إلى مدير حوكمة AI',
    'مهندس بيانات AI':
        'يرفع تقاريره إلى مدير بيانات التدريب',
    'مدير AI Ops':
        'يرفع تقاريره إلى مدير حوكمة AI، ويصعّد حوادث النماذج إلى مدير '
        'مخاطر النماذج',
    'مهندس MLOps':
        'يرفع تقاريره إلى مدير AI Ops',
    'مدير المشتريات':
        'يرفع تقاريره إلى الإدارة التنفيذية، وينسّق تقييم موردي الذكاء '
        'الاصطناعي مع قائد امتثال الذكاء الاصطناعي',
}

AI_ESCALATION_EN: Dict[str, str] = {
    'head of ai governance':
        'Reports to the AI Governance Committee and executive management',
    'ai governance manager':
        'Reports to the Head of AI Governance',
    'ai ethics officer':
        'Reports to the Head of AI Governance; escalates sensitive use '
        'cases to the AI Governance Committee',
    'ai compliance lead':
        'Reports to the Head of AI Governance; escalates non-compliance '
        'to the AI Governance Committee',
    'model risk manager':
        'Reports to the Head of AI Governance; escalates high risks to '
        'the AI Governance Committee',
    'human oversight officer':
        'Reports to the AI Ethics Officer',
    'ai analyst':
        'Reports to the Model Risk Manager',
    'training data manager':
        'Reports to the AI Governance Manager',
    'ai data engineer':
        'Reports to the Training Data Manager',
    'ai ops manager':
        'Reports to the AI Governance Manager; escalates model incidents '
        'to the Model Risk Manager',
    'mlops engineer':
        'Reports to the AI Ops Manager',
    'procurement manager':
        'Reports to executive management; coordinates AI supplier '
        'assessment with the AI Compliance Lead',
}

# Accountability statement per role: what the role answers for. Like the
# escalation lines, editorial content drafted for the product owner's
# review. Each statement follows the indicators and initiatives the AI
# catalogue assigns to that role.
AI_ACCOUNTABILITY_AR: Dict[str, str] = {
    'رئيس حوكمة الذكاء الاصطناعي':
        'مساءَل عن اعتماد إطار حوكمة الذكاء الاصطناعي وسياساته ومتابعة '
        'الالتزام بها على مستوى المنظمة',
    'مدير حوكمة AI':
        'مساءَل عن تطبيق سياسة حوكمة الذكاء الاصطناعي على النماذج وإدراجها '
        'ضمن نطاق الحوكمة',
    'مسؤول أخلاقيات الذكاء الاصطناعي':
        'مساءَل عن مراجعة حالات الاستخدام الحساسة وفق مبادئ أخلاقيات '
        'الذكاء الاصطناعي وتوثيق نتائج المراجعة',
    'قائد امتثال الذكاء الاصطناعي':
        'مساءَل عن متابعة الامتثال للمتطلبات التنظيمية للذكاء الاصطناعي '
        'ورفع تقارير الامتثال الدورية',
    'مدير مخاطر النماذج':
        'مساءَل عن اكتمال جرد النماذج وتقييم مخاطر النماذج عالية الخطورة '
        'قبل الإطلاق وبعده',
    'مسؤول الإشراف البشري':
        'مساءَل عن تطبيق نقاط المراجعة البشرية على القرارات الآلية الحرجة '
        'وتوثيقها',
    'محلل AI':
        'مساءَل عن تنفيذ اختبارات الانحياز والعدالة للنماذج الحرجة وتوثيق '
        'نتائجها',
    'مدير بيانات التدريب':
        'مساءَل عن توثيق مصادر بيانات التدريب وسلسلتها وضوابط جودتها',
    'مهندس بيانات AI':
        'مساءَل عن تسجيل سلسلة بيانات التدريب لكل مجموعة بيانات وتحديثها',
    'مدير AI Ops':
        'مساءَل عن تسجيل حوادث الذكاء الاصطناعي ومعالجتها وتحليل أسبابها '
        'الجذرية',
    'مهندس MLOps':
        'مساءَل عن مراقبة انحراف النماذج وأدائها في الإنتاج وضبط خطوط '
        'النشر المعتمدة',
    'مدير المشتريات':
        'مساءَل عن تقييم موردي الذكاء الاصطناعي قبل التعاقد ومتابعة '
        'التزاماتهم التعاقدية',
}

AI_ACCOUNTABILITY_EN: Dict[str, str] = {
    'head of ai governance':
        'Accountable for approving the AI governance framework and its '
        'policies and for adherence to them across the organization',
    'ai governance manager':
        'Accountable for applying the AI governance policy to models and '
        'bringing them within the scope of governance',
    'ai ethics officer':
        'Accountable for reviewing sensitive use cases against the AI '
        'ethics principles and documenting the outcome',
    'ai compliance lead':
        'Accountable for monitoring compliance with AI regulatory '
        'requirements and issuing the periodic compliance reports',
    'model risk manager':
        'Accountable for a complete model inventory and for risk '
        'assessment of high-risk models before and after release',
    'human oversight officer':
        'Accountable for applying and documenting human review points on '
        'critical automated decisions',
    'ai analyst':
        'Accountable for running bias and fairness tests on critical '
        'models and documenting the results',
    'training data manager':
        'Accountable for documenting training data sources, lineage and '
        'quality controls',
    'ai data engineer':
        'Accountable for recording and maintaining training data lineage '
        'for every dataset',
    'ai ops manager':
        'Accountable for logging and resolving AI incidents and for their '
        'root-cause analysis',
    'mlops engineer':
        'Accountable for monitoring model drift and performance in '
        'production and for controlled deployment pipelines',
    'procurement manager':
        'Accountable for assessing AI suppliers before contracting and '
        'following up their contractual obligations',
}

_WS = re.compile(r'\s+')


def _role_key(role: object, lang: str) -> str:
    key = _WS.sub(' ', str(role or '').strip())
    if str(lang or '').strip().lower().startswith('en'):
        return key.lower()
    return key


def accountability_statement(role: object, lang: str = 'ar',
                             domain: str = 'ai') -> str:
    """Accountability statement for ``role``, or '' when not defined."""
    if str(domain or '').strip().lower() != 'ai':
        return ''
    key = _role_key(role, lang)
    if not key:
        return ''
    if str(lang or '').strip().lower().startswith('en'):
        return AI_ACCOUNTABILITY_EN.get(key, '')
    return AI_ACCOUNTABILITY_AR.get(key, '')


def escalation_line(role: object, lang: str = 'ar',
                    domain: str = 'ai') -> str:
    """Reporting / escalation line for ``role``, or '' when not defined."""
    if str(domain or '').strip().lower() != 'ai':
        return ''
    key = _WS.sub(' ', str(role or '').strip())
    if not key:
        return ''
    if str(lang or '').strip().lower().startswith('en'):
        return AI_ESCALATION_EN.get(key.lower(), '')
    return AI_ESCALATION_AR.get(key, '')


def add_escalation_to_rows(rows, lang: str = 'ar', domain: str = 'ai',
                           framework_label: str = ''):
    """Extend derived ``(role, scope, accountability)`` rows.

    A row whose role has a defined line becomes a 5-tuple
    ``(role, scope, accountability, escalation, framework_label)``, with
    the role's own accountability statement in place of the generic
    sentence; the other rows are returned unchanged. Rows that already carry five cells
    (the cyber table) are never touched.
    """
    out = []
    for row in rows or []:
        cells = list(row)
        if len(cells) != 3:
            out.append(row)
            continue
        line = escalation_line(cells[0], lang, domain)
        if not line:
            out.append(row)
            continue
        # the role-specific statement replaces the generic sentence
        statement = accountability_statement(cells[0], lang, domain)
        if statement:
            cells[2] = statement
        out.append(tuple(cells + [line, framework_label or '']))
    return out
