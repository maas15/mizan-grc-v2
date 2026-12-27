"""What each selected framework itself asks of a cyber strategy.

The catalogue is written for NCA ECC and NCA DCC. For another selection the
save gate asked for the framework's own subjects (third-party risk for SAMA
CSF, remote access for NCA TCC …) while nothing in the document was written for
them, so saving depended on the words the AI happened to use in that run.

For each framework the user selected, and for no other, the environment section
states its scope and the roadmap gets one initiative for its own subject.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, NamedTuple, Tuple

INITIATIVE_PREFIX = 'متطلب '


class Requirement(NamedTuple):
    short: str
    selection: 're.Pattern[str]'
    context_ar: str
    context_en: str
    initiative: str
    owner: str
    output: str


def _sel(pattern: str) -> 're.Pattern[str]':
    return re.compile(r'(?<![A-Za-z])(?:' + pattern + r')(?![A-Za-z])', re.I)


REQUIREMENTS: Tuple[Requirement, ...] = (
    Requirement(
        'SAMA CSF', _sel(r'SAMA\s+(?:CSF|Cyber\s*security)'),
        'يخاطب الإطار المؤسسات المالية الخاضعة لإشراف البنك المركزي السعودي، '
        'ويشمل الحوكمة، وإدارة المخاطر والامتثال، والعمليات والتقنية ومنها '
        'حماية الخدمات المصرفية الإلكترونية وأنظمة الدفع من الاحتيال، وإدارة '
        'مخاطر الأطراف الثالثة.',
        'the framework addresses financial institutions supervised by the '
        'Saudi Central Bank and covers governance, risk management and '
        'compliance, operations and technology (including protection of '
        'electronic banking and payment systems against fraud) and '
        'third-party risk.',
        'تقييم مخاطر الأطراف الثالثة ومراقبتها', 'مدير مخاطر الموردين',
        'سجل موردين مصنف وتقييمات معتمدة'),
    Requirement(
        'NCA TCC', _sel('TCC'),
        'تخاطب الضوابط العمل عن بُعد، وتشمل الوصول عن بُعد عبر VPN أو ZTNA، '
        'والمصادقة متعددة العوامل، وحماية الأجهزة الطرفية، والتشفير.',
        'the controls address telework: remote access over VPN or ZTNA, '
        'multi-factor authentication, endpoint protection and encryption.',
        'تأمين الوصول عن بُعد وأجهزته الطرفية', 'مدير أمن البنية التحتية',
        'بوابة وصول عن بُعد مؤمنة ومراقبة'),
    Requirement(
        'NCA CCC', _sel('CCC'),
        'تخاطب الضوابط الحوسبة السحابية، وتشمل حوكمة السحابة، وهوية السحابة '
        'وصلاحياتها، ومواقع تخزين البيانات لدى مقدمي الخدمة.',
        'the controls address cloud computing: cloud governance, cloud '
        'identity and data residency at the service providers.',
        'حوكمة الخدمات السحابية ومواقع بياناتها', 'مدير أمن السحابة',
        'سجل خدمات سحابية بمواقع التخزين'),
    Requirement(
        'NCA CSCC', _sel('CSCC'),
        'تخاطب الضوابط الأنظمة الحساسة، وتشمل تحديدها، وإدارة الوصول المميز '
        'إليها، والمراقبة الأمنية لها، والاستجابة للحوادث، واستمرارية الأعمال.',
        'the controls address critical systems: identifying them, privileged '
        'access management, security monitoring, incident response and '
        'business continuity.',
        'حصر الأنظمة الحساسة ومراقبتها الأمنية', 'مدير الأنظمة الحساسة',
        'سجل أنظمة حساسة ومراقبة مفعلة'),
    Requirement(
        'NCA OTCC', _sel('OTCC'),
        'تخاطب الضوابط أنظمة التقنيات التشغيلية والتحكم الصناعي، وتشمل حصر '
        'أصولها، وعزل شبكاتها عن شبكات تقنية المعلومات، ومراقبتها.',
        'the controls address operational technology and industrial control '
        'systems: asset inventory, separation from IT networks and '
        'monitoring.',
        'عزل شبكات التقنيات التشغيلية ومراقبتها', 'مدير التقنيات التشغيلية',
        'شبكة تشغيلية معزولة وسجل أصول'),
    Requirement(
        'SAMA BCM', _sel(r'SAMA\s+(?:BCM|Business\s+Continuity)'),
        'يخاطب الإطار استمرارية الأعمال في المؤسسات المالية، ويشمل تحليل الأثر '
        'على الأعمال، وخطط التعافي من الكوارث، واختبارها.',
        'the framework addresses business continuity in financial '
        'institutions: business impact analysis, disaster recovery plans and '
        'their testing.',
        'تحليل الأثر على الأعمال وأهداف التعافي', 'مدير استمرارية الأعمال',
        'تحليل أثر معتمد بأهداف RTO وRPO'),
)


def short_names(selected: Iterable[Any]) -> List[str]:
    """«NCA ECC (Essential …)» -> «NCA ECC», as the user selected them."""
    names = [selected] if isinstance(selected, str) else list(selected or [])
    return [re.sub(r'\s*\(.*$', '', str(n)).strip() for n in names if str(n).strip()]


def selected_requirements(domain: Any, selected: Iterable[Any]
                          ) -> List[Requirement]:
    code = str(domain or '').strip().lower().replace(' ', '')
    if code not in ('cyber', 'cybersecurity'):
        return []
    names = [selected] if isinstance(selected, str) else list(selected or [])
    return [r for r in REQUIREMENTS
            if any(r.selection.search(str(n)) for n in names)]


def initiative_framework(name: object) -> str:
    """Framework a requirement initiative belongs to ('' for any other)."""
    text = str(name or '').strip()
    return next((r.short for r in REQUIREMENTS
                 if text.startswith(f'{INITIATIVE_PREFIX}{r.short}:')), '')


def is_requirement_initiative(name: object) -> bool:
    return bool(initiative_framework(name))


def own_framework_rows(table: Dict[str, Any]) -> Dict[str, Any]:
    """Roadmap table whose requirement rows cite their own framework."""
    rows = [[*r[:-1], initiative_framework(r[2]) or r[-1]]
            if len(r) >= 6 else r for r in table.get('rows') or []]
    return dict(table, rows=rows)


def roadmap_rows(domain: Any, selected: Iterable[Any]) -> List[Dict[str, str]]:
    return [{'name': f'{INITIATIVE_PREFIX}{r.short}: {r.initiative}',
             'owner': r.owner, 'output': r.output, 'framework': r.short}
            for r in selected_requirements(domain, selected)]


def add_framework_scope_context(sections: Dict[str, Any], domain: object,
                                selected: Any, lang: str = 'ar'
                                ) -> Tuple[Dict[str, Any], bool]:
    """Append one scope paragraph per selected framework to the environment
    section. Returns ``(sections, changed)``; idempotent."""
    if not isinstance(sections, dict):
        return sections, False
    env = str(sections.get('environment') or '')
    if not env.strip():
        return sections, False
    ar = str(lang or '').lower().startswith('ar')
    new = env
    for r in selected_requirements(domain, selected):
        head = (f'**نطاق {r.short}:** ' if ar else f'**{r.short} scope:** ')
        if head not in new:
            new = (new.rstrip() + '\n\n' + head
                   + (r.context_ar if ar else r.context_en) + '\n')
    if new == env:
        return sections, False
    return {**sections, 'environment': new}, True
