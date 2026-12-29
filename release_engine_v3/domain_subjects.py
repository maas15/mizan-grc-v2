"""How a gap of the organisation is placed in each domain other than cyber.

The compiled strategy of the AI, data, digital transformation, standards and
enterprise risk domains was written from the catalogue alone: two hospitals
with different challenges got the same gaps, objectives, pillars, roadmap,
indicators and risks. The cyber domain already puts the organisation's own
gaps first; this table lets the other five do the same.

One line per subject of a domain, in the order in which it is tried:
``(catalogue gap family or '', words that name the subject, objective family,
pillar number, risk theme)``.
"""
from __future__ import annotations

import re
from typing import Dict, List, Sequence, Tuple

Subject = Tuple[str, str, str, int, str]

SUBJECTS: Dict[str, Sequence[Subject]] = {
    'ai': (
        ('human_oversight', r'إشراف\s+(?:ال|لل|بال|ل|ب)?بشري|مراجعة\s+(?:ال|لل|بال|ل|ب)?بشرية|(?:ال|لل|بال|ل|ب)?بشري(?:ة)?\s+(?:ال|لل|بال|ل|ب)?موثق'
                            r'|دون\s+مراجعة|قرار(?:ات)?\s+(?:ال|لل|بال|ل|ب)?آلي', 'human_oversight', 2, 'capabilities'),
        ('bias_testing', r'تحي[ّ]?ز|انحياز|عدالة|إنصاف', 'bias_fairness', 1, 'data_protection'),
        ('explainability', r'تفسير|شفافية|إفصاح', 'explainability', 1, 'capabilities'),
        ('model_monitoring', r'(?:مراقبة|رصد|متابعة|انحراف|تراجع)\s+(?:\S+\s+){0,2}(?:ال|لل|بال|ل|ب)?(?:نموذج|نماذج|أداء)'
                             r'|دقة\s+(?:ال|لل|بال|ل|ب)?(?:نموذج|نماذج)', 'model_risk', 3, 'incident_response'),
        ('ai_incident_management', r'حوادث|حادث|أخطاء\s+(?:ال|لل|بال|ل|ب)?(?:نموذج|نماذج)', 'human_oversight', 2,
         'incident_response'),
        ('', r'مورد|مزود|طرف\s+ثالث|أطراف\s+ثالثة|خارجي|تعاقد', 'model_risk', 1, 'third_party'),
        ('model_inventory', r'(?:سجل|جرد|حصر|قائمة)\s+(?:\S+\s+){0,2}(?:ال|لل|بال|ل|ب)?(?:نموذج|نماذج|أنظمة)',
         'model_inventory', 0, 'compliance'),
        ('', r'بيانات|خصوصية', 'data_lineage', 2, 'data_protection'),
        ('', r'تدريب|كفاءات|مهارات|وعي|كوادر', 'ai_governance', 0, 'resource_capacity'),
        ('mlops_lifecycle', r'دورة\s+حياة|نشر|إصدار|MLOps', 'model_risk', 3, 'incident_response'),
        ('model_risk', r'مخاطر|تقييم\s+(?:ال|لل|بال|ل|ب)?(?:نموذج|نماذج)|اختبار|تحقق', 'model_risk', 1, 'capabilities'),
        ('', r'أمن|هجوم|اختراق|وصول', 'ai_security', 3, 'data_protection'),
        ('ai_compliance', r'امتثال|تنظيمي|سدايا|SDAIA', 'ai_governance', 3, 'compliance'),
        ('ai_governance', r'حوكمة|سياس|لجنة|هيكل|أدوار|مسؤولي', 'ai_governance', 0, 'compliance'),
    ),
    'data': (
        ('consent_management', r'موافق(?:ة|ات)|حقوق\s+أصحاب', 'privacy_pdpl', 2, 'compliance'),
        ('breach_notification', r'إبلاغ|تسرب|تسريب|انتهاك|خرق', 'privacy_pdpl', 2, 'compliance'),
        ('retention_disposal', r'احتفاظ|إتلاف|أرشفة|حذف', 'lifecycle_management', 0, 'compliance'),
        ('master_data_management', r'(?:ال|لل|بال|ل|ب)?بيانات\s+(?:ال|لل|بال|ل|ب)?(?:رئيسية|مرجعية|موحدة)|سجل(?:ات)?\s+(?:ال|لل|بال|ل|ب)?مكرر'
                                   r'|تكرار|ازدواج|تعدد\s+مصادر|توحيد', 'data_quality', 3, 'data_protection'),
        ('data_lineage', r'سلسلة\s+(?:ال|لل|بال|ل|ب)?بيانات|مصدر\s+(?:ال|لل|بال|ل|ب)?(?:تقرير|تقارير|أرقام)|تضارب\s+(?:ال|لل|بال|ل|ب)?تقارير',
         'metadata_catalog', 1, 'data_protection'),
        ('data_quality', r'جودة|اكتمال\s+(?:ال|لل|بال|ل|ب)?بيانات|دقة|أخطاء', 'data_quality', 1, 'data_protection'),
        ('data_catalog_metadata', r'كتالوج|فهرس|بيانات\s+وصفية|جرد|حصر', 'metadata_catalog', 1, 'capabilities'),
        ('data_stewardship', r'أمناء|مالك|ملاك|ملكية|مسؤول(?:ي)?\s+(?:عن\s+)?(?:ال|لل|بال|ل|ب)?بيانات', 'data_stewardship', 0,
         'capabilities'),
        ('', r'مشاركة|تبادل|طرف\s+ثالث|مورد', 'data_sharing', 3, 'compliance'),
        ('privacy_ropa', r'خصوصية|شخصية|سجل\s+(?:ال|لل|بال|ل|ب)?معالجة|PDPL', 'privacy_pdpl', 2, 'compliance'),
        ('', r'تصنيف|تشفير|وصول|صلاحي|حماية|أمن', 'data_security', 2, 'data_protection'),
        ('', r'تدريب|وعي|ثقافة|مهارات|كفاءات', 'data_stewardship', 3, 'awareness'),
        ('', r'انقطاع|توقف|نسخ\s+احتياط|استمراري|نظام|أنظمة|تكامل', 'data_sharing', 3, 'operational_continuity'),
        ('data_governance_framework', r'حوكمة|سياس|لجنة|هيكل|أدوار|مكتب', 'data_governance', 0, 'compliance'),
    ),
    'dt': (
        ('change_management', r'تغيير|مقاومة|عزوف|(?:تبني|استخدام|إقبال|التزام)\s+(?:ال|لل|بال|ل|ب)?(?:موظف|أطباء|طبيب|ممرض|كوادر|عاملين|فرق|مستخدمين)', 'digital_governance', 3, 'awareness'),
        ('digital_workforce', r'مهارات|كفاءات|كوادر|تدريب|موظف', 'agile_delivery', 3, 'resource_capacity'),
        ('integration_apis', r'تكامل|تكامل(?:ة)?|ربط|واجهات|API|تبادل|منفصلة|معزولة', 'api_integration', 2,
         'capabilities'),
        ('cloud_adoption', r'سحاب', 'cloud_adoption', 2, 'operational_continuity'),
        ('', r'قديم|متقادم|منتهية|تحديث\s+(?:ال|لل|بال|ل|ب)?(?:نظام|أنظمة)|بنية\s+تحتية', 'platform_modernization', 2,
         'operational_continuity'),
        ('user_experience', r'رضا|تجربة|شكاوى|انتظار', 'customer_experience', 1, 'capabilities'),
        ('digital_channels', r'قنوات|بوابة|تطبيق\s+(?:ال|لل|بال|ل|ب)?(?:جوال|هاتف)|دخول\s+موحد', 'service_digitization', 1,
         'capabilities'),
        ('automation', r'أتمتة|يدوي', 'service_digitization', 3, 'capabilities'),
        ('service_design', r'خدمات|خدمة|ورقي|رقمنة|رحلة|نماذج', 'service_digitization', 1, 'capabilities'),
        ('', r'توقف|انقطاع|استمراري', 'platform_modernization', 2, 'operational_continuity'),
        ('', r'مورد|تعاقد|طرف\s+ثالث', 'digital_governance', 0, 'third_party'),
        ('', r'مشاريع|تأخر|محفظة', 'agile_delivery', 0, 'capabilities'),
        ('enterprise_architecture', r'بنية\s+(?:ال|لل|بال|ل|ب)?مؤسسية|معمارية', 'digital_governance', 0, 'capabilities'),
        ('digital_strategy_alignment', r'استراتيجية|خارطة|مواءمة|أهداف', 'digital_strategy', 0, 'compliance'),
        ('', r'حوكمة|لجنة|مكتب|أدوار|سياس|امتثال', 'digital_governance', 0, 'compliance'),
    ),
    'global': (
        ('evidence_management', r'أدلة|دليل|شواهد|وثائق|توثيق', 'evidence_management', 2, 'data_protection'),
        ('framework_mapping', r'ربط|تداخل|ازدواج|مصفوفة|خريطة|تكرار', 'framework_mapping', 3, 'compliance'),
        ('remediation_planning', r'تصحيح|معالجة|إغلاق|عدم\s+المطابقة', 'remediation_planning', 2, 'incident_response'),
        ('stakeholder_alignment', r'أصحاب\s+المصلحة|مراجعة\s+الإدارة|التزام\s+الإدارة|دعم\s+الإدارة',
         'compliance_reporting', 3, 'awareness'),
        ('compliance_reporting', r'تقارير|متابعة|مؤشرات|قياس', 'compliance_reporting', 3, 'compliance'),
        ('current_state', r'تدقيق|تقييم|مراجعة|وضع\s+(?:ال|لل|بال|ل|ب)?حالي|ملاحظات', 'current_state', 1, 'capabilities'),
        ('target_state', r'مستهدف|نضج|شهادة|اعتماد', 'target_state', 1, 'compliance'),
        ('gap_scope', r'نطاق|فروع|وحدات|مواقع', 'gap_scope', 0, 'capabilities'),
        ('', r'كفاءات|كوادر|تدريب|وعي|مهارات', 'remediation_planning', 2, 'resource_capacity'),
        ('', r'توقف|انقطاع|استمراري|تعاف|مورد', 'remediation_planning', 2, 'incident_response'),
        ('framework_selection', r'اختيار|أطر|معايير|معيار', 'framework_selection', 0, 'compliance'),
        ('', r'حوكمة|سياس|لجنة|هيكل|أدوار', 'gap_scope', 0, 'compliance'),
    ),
    'erm': (
        ('kri_monitoring', r'KRI|مؤشر|إنذار', 'kri_monitoring', 3, 'incident_response'),
        ('risk_appetite', r'شهية|نزعة|تحمل|حدود', 'risk_appetite', 0, 'incident_response'),
        ('risk_ownership', r'مالك|ملاك|ملكية', 'risk_register', 1, 'capabilities'),
        ('risk_committee', r'لجنة', 'risk_governance', 0, 'compliance'),
        ('risk_reporting', r'تقارير|تقرير|رفع|إبلاغ', 'risk_reporting', 3, 'compliance'),
        ('', r'ثقافة|وعي|تدريب|كفاءات|مهارات', 'risk_culture', 3, 'awareness'),
        ('control_effectiveness', r'ضوابط|رقابة|تدقيق', 'treatment_plans', 2, 'data_protection'),
        ('', r'مورد|توريد|طرف\s+ثالث|أطراف\s+ثالثة|توقف|انقطاع|استمراري|تعاف', 'treatment_plans', 2,
         'incident_response'),
        ('treatment_plans', r'معالجة|خطط|متابعة', 'treatment_plans', 2, 'incident_response'),
        ('risk_register', r'سجل', 'risk_register', 1, 'capabilities'),
        ('risk_assessment', r'تقييم|تحديد|منهجية|قياس|تصنيف', 'risk_assessment', 1, 'capabilities'),
        ('risk_governance', r'حوكمة|إطار|سياس|هيكل|أدوار|إدارة\s+(?:مختصة\s+)?(?:بال|لل)?مخاطر', 'risk_governance', 0,
         'compliance'),
    ),
}

# catalogue initiative -> the gap family it closes
INITIATIVES: Dict[str, Dict[str, str]] = {
    'ai': {'إطار حوكمة الذكاء الاصطناعي': 'ai_governance', 'جرد النماذج': 'model_inventory',
           'تقييم مخاطر النماذج': 'model_risk', 'اختبار الانحياز والعدالة': 'bias_testing',
           'قابلية التفسير': 'explainability', 'الإشراف البشري': 'human_oversight',
           'إدارة حوادث الذكاء الاصطناعي': 'ai_incident_management',
           'خطوط النشر المعتمدة': 'mlops_lifecycle', 'مراقبة الانحراف': 'model_monitoring',
           'امتثال الذكاء الاصطناعي': 'ai_compliance'},
    'data': {'إطار حوكمة البيانات': 'data_governance_framework', 'أمناء البيانات': 'data_stewardship',
             'سياسات دورة الحياة': 'retention_disposal', 'قواعد جودة البيانات': 'data_quality',
             'كتالوج البيانات': 'data_catalog_metadata', 'سلسلة البيانات': 'data_lineage',
             'سجل عمليات المعالجة': 'privacy_ropa', 'إدارة الموافقات والحقوق': 'consent_management',
             'الإبلاغ عن الانتهاكات': 'breach_notification', 'البيانات الرئيسية': 'master_data_management'},
    'dt': {'خارطة التحول الرقمي': 'digital_strategy_alignment', 'البنية المؤسسية': 'enterprise_architecture',
           'رقمنة الخدمات': 'service_design', 'توحيد القنوات': 'digital_channels',
           'قياس تجربة المستفيد': 'user_experience', 'منصة التكامل': 'integration_apis',
           'الترحيل السحابي': 'cloud_adoption', 'بناء القدرات الرقمية': 'digital_workforce',
           'إدارة التغيير والتبني': 'change_management', 'أتمتة العمليات': 'automation'},
    'global': {'معايير اختيار الأطر': 'framework_selection', 'نطاق التقييم': 'gap_scope',
               'تقييم الوضع الحالي': 'current_state', 'توثيق الفجوات': 'gap_identification',
               'الوضع المستهدف': 'target_state', 'خطط المعالجة': 'remediation_planning',
               'مستودع الأدلة': 'evidence_management', 'مصفوفة ربط الأطر': 'framework_mapping',
               'تقارير الامتثال': 'compliance_reporting', 'مواءمة أصحاب المصلحة': 'stakeholder_alignment'},
    'erm': {'إطار حوكمة المخاطر': 'risk_governance', 'بيان نزعة المخاطر': 'risk_appetite',
            'لجنة المخاطر': 'risk_committee', 'سجل المخاطر المؤسسي': 'risk_register',
            'منهجية التقييم': 'risk_assessment', 'ملاك المخاطر': 'risk_ownership',
            'خطط معالجة المخاطر': 'treatment_plans', 'فعالية الضوابط': 'control_effectiveness',
            'مؤشرات المخاطر الرئيسية': 'kri_monitoring', 'تقارير المخاطر': 'risk_reporting'},
}


def subject_of(name: str, domain: str) -> Subject:
    """The subject of a gap: the first line whose words its name has, else the
    last line of the domain (its governance)."""
    lines = SUBJECTS[domain]
    text = re.sub(r'[\u064b-\u0650\u0652\u0640]', '', str(name or ''))
    return next((s for s in lines if re.search(s[1], text, re.I)), lines[-1])


def families_of(name: str, domain: str) -> List[str]:
    """The one catalogue family a gap covers, if any."""
    text = re.sub(r'[\u064b-\u0650\u0652\u0640]', '', str(name or ''))
    hit = next((s for s in SUBJECTS[domain] if re.search(s[1], text, re.I)), None)
    return [hit[0]] if hit and hit[0] else []
