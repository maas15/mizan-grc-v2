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

# ---------------------------------------------------------------------------
# SDAIA AI Ethics Principles (Version 1.0, September 2023) — entity roles.
#
# The principles name four entity-level roles: Head of the Entity / Chief
# Data Officer, Chief Compliance Officer / Compliance Officer, Responsible AI
# Officer and AI System Assessor. They name no committee; the Compliance
# Officer reports directly to the CDO, and the Head of the Entity / CDO
# resolves pending issues and escalates them to SDAIA when necessary.
#
# When the strategy selects SDAIA the structure above replaces the generic
# one for the roles it covers; the other (operational) roles keep their
# lines. Platform role names are kept; the official role each one maps to is
# named in its reporting line. The Responsible AI Officer is written in
# Arabic as «مسؤول أخلاقيات الذكاء الاصطناعي» (product owner's wording), which
# is the platform's existing AI Ethics Officer role.
# ---------------------------------------------------------------------------
SDAIA_HEAD_AR = 'رئيس الجهة / مسؤول إدارة البيانات'
SDAIA_HEAD_EN = 'Head of the Entity / Chief Data Officer'
SDAIA_ASSESSOR_AR = 'مقيّم نظام الذكاء الاصطناعي'
SDAIA_ASSESSOR_EN = 'AI System Assessor'

SDAIA_EXTRA_ROWS_AR = {
    'head': (
        SDAIA_HEAD_AR,
        'ممارسة أخلاقيات الذكاء الاصطناعي في الجهة',
        'مساءَل عن ممارسة أخلاقيات الذكاء الاصطناعي في الجهة واعتماد خطة '
        'أخلاقيات الذكاء الاصطناعي وتقريرها السنوي',
        'يحلّ القضايا العالقة المتعلقة بأخلاقيات الذكاء الاصطناعي ويصعّدها '
        'إلى سدايا عند الحاجة',
    ),
    'assessor': (
        SDAIA_ASSESSOR_AR,
        'تدقيق أنظمة الذكاء الاصطناعي',
        'مساءَل عن تدقيق أنظمة الذكاء الاصطناعي ومراجعة عملية أخلاقيات '
        'الذكاء الاصطناعي ووثائقها دوريًا وإصدار تقارير التدقيق',
        'يرفع نتائج التدقيق إلى ' + SDAIA_HEAD_AR + '، بصورة مستقلة عن '
        'الفرق التي طوّرت النظام أو تشغّله',
    ),
}
SDAIA_EXTRA_ROWS_EN = {
    'head': (
        SDAIA_HEAD_EN,
        'AI Ethics practice within the entity',
        'Accountable for the AI Ethics practice within the entity and for '
        'approving the AI Ethics Plan and its annual report',
        'Resolves pending AI Ethics issues and escalates them to SDAIA '
        'whenever necessary',
    ),
    'assessor': (
        SDAIA_ASSESSOR_EN,
        'Audit of AI systems',
        'Accountable for auditing AI systems, periodically reviewing the AI '
        'Ethics process and documentation, and issuing the audit reports',
        'Reports audit results to the ' + SDAIA_HEAD_EN + ', independently '
        'of the teams that built or operate the system',
    ),
}

SDAIA_ESCALATION_AR = {
    'رئيس حوكمة الذكاء الاصطناعي':
        'يرفع تقاريره إلى ' + SDAIA_HEAD_AR,
    'قائد امتثال الذكاء الاصطناعي':
        'يقابل دور «مسؤول الالتزام» في مبادئ سدايا؛ يتبع ' + SDAIA_HEAD_AR +
        ' مباشرة ويرفع إليه حالات عدم الالتزام',
    'مسؤول أخلاقيات الذكاء الاصطناعي':
        'يقابل دور Responsible AI Officer (RAIO) في مبادئ سدايا؛ يرفع '
        'تقاريره إلى رئيس حوكمة الذكاء الاصطناعي، ويصعّد حالات الاستخدام '
        'الحساسة إلى ' + SDAIA_HEAD_AR,
    'مدير مخاطر النماذج':
        'يرفع تقاريره إلى رئيس حوكمة الذكاء الاصطناعي، ويصعّد المخاطر '
        'العالية إلى ' + SDAIA_HEAD_AR,
    'مدير المشتريات':
        'يرفع تقاريره إلى الإدارة التنفيذية، وينسّق تقييم موردي الذكاء '
        'الاصطناعي مع قائد امتثال الذكاء الاصطناعي',
}
SDAIA_ESCALATION_EN = {
    'head of ai governance':
        'Reports to the ' + SDAIA_HEAD_EN,
    'ai compliance lead':
        'Maps to the Chief Compliance Officer / Compliance Officer in the '
        'SDAIA principles; reports directly to the ' + SDAIA_HEAD_EN +
        ' and raises non-compliance to them',
    'ai ethics officer':
        'Maps to the Responsible AI Officer (RAIO) in the SDAIA '
        'principles; reports to the Head of AI Governance and escalates '
        'sensitive use cases to the ' + SDAIA_HEAD_EN,
    'model risk manager':
        'Reports to the Head of AI Governance; escalates high risks to '
        'the ' + SDAIA_HEAD_EN,
}
SDAIA_ACCOUNTABILITY_AR = {
    'رئيس حوكمة الذكاء الاصطناعي':
        'مساءَل عن إعداد إطار حوكمة الذكاء الاصطناعي وسياساته ورفعها '
        'للاعتماد ومتابعة الالتزام بها على مستوى المنظمة',
}
SDAIA_ACCOUNTABILITY_EN = {
    'head of ai governance':
        'Accountable for preparing the AI governance framework and its '
        'policies, submitting them for approval, and for adherence to '
        'them across the organization',
}

_SDAIA_MARK = re.compile(r'sdaia|سدايا', re.IGNORECASE)


def is_sdaia(framework_label: object) -> bool:
    """True when the selected frameworks include SDAIA."""
    return bool(_SDAIA_MARK.search(str(framework_label or '')))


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


# ---------------------------------------------------------------------------
# Data, digital transformation and enterprise risk: the reviewed governance
# registries already state, for each role, whom it answers to, how it
# reports and which framework it serves. The derived governance table did
# not use them and printed one generic sentence for every role.
# ---------------------------------------------------------------------------
_REGISTRY_DOMAINS = ('data', 'dt', 'erm')


def _registry_entry(role: object, domain: str):
    try:
        from release_engine_v3.rel33_domain_substance import (
            DOMAIN_GOVERNANCE_REGISTRIES)
    except Exception:  # noqa: BLE001
        return None
    key = _WS.sub(' ', str(role or '').strip())
    if not key:
        return None
    registry = DOMAIN_GOVERNANCE_REGISTRIES.get(domain) or {}
    for entry in registry.values():
        name = _WS.sub(' ', str(entry.get('role') or '').strip())
        if not name:
            continue
        # "مسؤول حماية البيانات الشخصية" matches the registry's
        # "مسؤول حماية البيانات الشخصية DPO"; a shorter, different role
        # ("مدير البيانات") never matches a longer one by prefix alone.
        if key == name or name.startswith(key + ' ') or key.startswith(name + ' '):
            return entry
    return None


def _framework_cell(entry_fw: str, selected: list, label: str) -> str:
    fw = str(entry_fw or '').strip()
    if not selected:
        return fw
    for name in selected:
        if fw and (fw.lower() in name.lower() or name.lower() in fw.lower()):
            return name
    return label


def add_registry_lines_to_rows(rows, lang: str = 'ar', domain: str = '',
                               selected_frameworks=None):
    """Arabic data / dt / erm governance rows from the reviewed registry.

    A derived ``(role, scope, accountability)`` row whose role is in the
    domain's registry becomes ``(role, scope, accountability, escalation,
    framework)``: the accountability cell names whom the role answers to
    and for what, the escalation cell is the registry's reporting line, and
    the framework is the registry's when the strategy selected it, else the
    strategy's own selection. Unknown roles and five-cell rows are returned
    unchanged; English documents are not changed (the registry is Arabic).
    """
    d = str(domain or '').strip().lower()
    if d not in _REGISTRY_DOMAINS:
        return list(rows or [])
    if str(lang or '').strip().lower().startswith('en'):
        return list(rows or [])
    selected = [str(f).strip() for f in (selected_frameworks or [])
                if str(f).strip()]
    label = ' / '.join(selected[:3])
    out = []
    for row in rows or []:
        cells = list(row)
        if len(cells) != 3:
            out.append(row)
            continue
        entry = _registry_entry(cells[0], d)
        if not entry:
            out.append(row)
            continue
        answers_to = str(entry.get('accountability') or '').strip()
        scope = str(entry.get('scope') or '').strip()
        if answers_to and scope:
            cells[2] = f'مساءَل أمام {answers_to} عن {scope}'
        elif scope:
            cells[2] = f'مساءَل عن {scope}'
        out.append(tuple(cells + [
            str(entry.get('escalation') or '').strip(),
            _framework_cell(entry.get('framework'), selected, label)]))
    return out


def add_escalation_to_rows(rows, lang: str = 'ar', domain: str = 'ai',
                           framework_label: str = ''):
    """Extend derived ``(role, scope, accountability)`` rows.

    A row whose role has a defined line becomes a 5-tuple
    ``(role, scope, accountability, escalation, framework_label)``, with
    the role's own accountability statement in place of the generic
    sentence; the other rows are returned unchanged. Rows that already
    carry five cells (the cyber table) are never touched.

    When the selected frameworks include SDAIA, the reporting structure of
    the SDAIA AI Ethics Principles applies: the Head of the Entity / CDO
    row is placed first, the AI System Assessor row last, and the roles the
    principles cover report to the Head of the Entity / CDO instead of a
    committee.
    """
    en = str(lang or '').strip().lower().startswith('en')
    sdaia = (str(domain or '').strip().lower() == 'ai'
             and is_sdaia(framework_label))
    esc_over = (SDAIA_ESCALATION_EN if en else SDAIA_ESCALATION_AR) if sdaia else {}
    acc_over = (SDAIA_ACCOUNTABILITY_EN if en else SDAIA_ACCOUNTABILITY_AR) if sdaia else {}
    out = []
    touched = False
    seen = set()
    for row in rows or []:
        cells = list(row)
        key = _role_key(cells[0] if cells else '', lang)
        seen.add(key)
        if len(cells) != 3:
            out.append(row)
            continue
        line = esc_over.get(key) or escalation_line(cells[0], lang, domain)
        if not line:
            out.append(row)
            continue
        # the role-specific statement replaces the generic sentence
        statement = (acc_over.get(key)
                     or accountability_statement(cells[0], lang, domain))
        if statement:
            cells[2] = statement
        out.append(tuple(cells + [line, framework_label or '']))
        touched = True
    if sdaia and touched:
        extra = SDAIA_EXTRA_ROWS_EN if en else SDAIA_EXTRA_ROWS_AR
        head, assessor = extra['head'], extra['assessor']
        if _role_key(head[0], lang) not in seen:
            out.insert(0, tuple(list(head) + [framework_label or '']))
        if _role_key(assessor[0], lang) not in seen:
            out.append(tuple(list(assessor) + [framework_label or '']))
    return out
