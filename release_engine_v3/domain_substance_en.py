"""English wording for the Arabic domain catalogues used at export.

``rel33_domain_substance`` holds the traceability content of each domain
(capability, expected gap, initiative, metric, risk) and the default owners
in Arabic only. The release engine compiles, repairs and validates documents
against those Arabic strings, so they stay the single source of truth.

For a document in another language the Arabic text used to be printed as is:
an English strategy got an Arabic traceability matrix and Arabic owners.
This module maps each catalogue string to its English wording; it is applied
only when the visible tables of a non-Arabic document are built.

Wording of the AI domain follows the terms of SDAIA's "AI Ethics
Principles" (English edition, version 1.0, September 2023) where that
document has one: Fairness Assessment, bias detection, explanation methods,
human oversight, AI System Lifecycle, high risk, deploy / production model.
It has no term for a model inventory, drift, incident management or MLOps;
those are translated directly. Indicators read "% of ...".

Keys are the exact Arabic catalogue strings. ``tests/
test_english_domain_traceability_content.py`` fails when a catalogue string
of a covered domain has no entry here.
"""

from __future__ import annotations

import re
from typing import Dict

COVERED_DOMAINS = ('ai', 'data', 'dt')

_ARABIC_RE = re.compile('[\u0600-\u06ff]')

# ── Artificial Intelligence (SDAIA) ─────────────────────────────────────────
_AI: Dict[str, str] = {
    'حوكمة الذكاء الاصطناعي': 'AI governance',
    'غياب إطار حوكمة معتمد للذكاء الاصطناعي':
        'No approved AI governance framework',
    'تأسيس إطار حوكمة الذكاء الاصطناعي وفق SDAIA':
        'Establish an AI governance framework aligned with SDAIA',
    'نسبة النماذج الخاضعة للحوكمة': '% of governed AI models',
    'مخاطر حوكمة الذكاء الاصطناعي': 'AI governance risk',
    'جرد النماذج': 'Model inventory',
    'غياب جرد شامل لنماذج الذكاء الاصطناعي':
        'No complete inventory of AI models',
    'بناء سجل جرد النماذج الإنتاجية':
        'Build the inventory register of production AI models',
    'نسبة النماذج المسجلة': '% of registered AI models',
    'مخاطر نماذج غير مرئية': 'Risk of untracked AI models',
    'إدارة مخاطر النماذج': 'AI model risk management',
    'ضعف تقييم مخاطر النماذج عالية الخطورة':
        'Weak risk assessment of high risk AI models',
    'تفعيل تقييم مخاطر النماذج قبل الإطلاق':
        'Introduce risk assessment of AI models before deployment',
    'نسبة النماذج المقيمة': '% of assessed AI models',
    'مخاطر قرارات آلية': 'Automated decision risk',
    'اختبار الانحياز والعدالة': 'Fairness Assessment and bias detection',
    'غياب اختبارات انحياز وعدالة للنماذج الحرجة':
        'No Fairness Assessment or bias detection for critical AI models',
    'تفعيل اختبارات الانحياز الدورية للنماذج الحرجة':
        'Introduce periodic Fairness Assessments for critical AI models',
    'نسبة النماذج المختبرة': '% of AI models with a Fairness Assessment',
    'مخاطر انحياز القرارات': 'Decision bias risk',
    'قابلية التفسير': 'Explainability',
    'ضعف قابلية تفسير القرارات الآلية الحرجة':
        'Weak explainability of critical automated decisions',
    'تطبيق أدوات قابلية التفسير للحالات الحرجة':
        'Apply explanation methods to critical use cases',
    'نسبة القرارات القابلة للتفسير': '% of explainable decisions',
    'مخاطر شفافية': 'Transparency risk',
    'الإشراف البشري': 'Human oversight',
    'غياب إشراف بشري موثق على القرارات الآلية الحرجة':
        'No documented human oversight of critical automated decisions',
    'اعتماد نقاط مراجعة بشرية للقرارات الحرجة':
        'Adopt human oversight checkpoints for critical decisions',
    'نسبة الحالات بمراجعة بشرية': '% of cases with human oversight',
    'مخاطر قرارات دون رقابة': 'Risk of decisions without human oversight',
    'إدارة حوادث الذكاء الاصطناعي': 'AI incident management',
    'غياب إجراءات إدارة حوادث الذكاء الاصطناعي':
        'No AI incident management procedures',
    'تأسيس إجراءات تسجيل ومعالجة حوادث الذكاء الاصطناعي':
        'Establish procedures to record and handle AI incidents',
    'عدد الحوادث المفتوحة': 'Number of open incidents',
    'مخاطر حوادث نماذج': 'Model incident risk',
    'مراقبة النماذج والانحراف': 'Model performance and drift monitoring',
    'ضعف مراقبة انحراف النماذج في بيئة الإنتاج':
        'Weak monitoring of production model drift',
    'تفعيل مراقبة الانحراف والأداء للنماذج الإنتاجية':
        'Monitor production model performance and drift periodically',
    'نسبة النماذج المراقبة': '% of monitored AI models',
    'مخاطر انحراف النماذج': 'Model drift risk',
    'دورة حياة النماذج MLOps': 'AI System Lifecycle (MLOps)',
    'ضعف ضبط دورة حياة النماذج وإجراءات النشر':
        'Weak control of the AI System Lifecycle and deployment procedures',
    'اعتماد ممارسات MLOps موثقة لدورة حياة النماذج':
        'Adopt documented MLOps practices across the AI System Lifecycle',
    'نسبة النماذج ضمن خط النشر المعتمد':
        '% of AI models in the approved deployment pipeline',
    'مخاطر تشغيل النماذج': 'Model operations risk',
    'امتثال الذكاء الاصطناعي': 'AI compliance',
    'ضعف الامتثال لمتطلبات SDAIA التنظيمية':
        'Weak compliance with SDAIA regulatory requirements',
    'برنامج امتثال الذكاء الاصطناعي والتقارير الدورية':
        'AI compliance programme and periodic reports',
    'نسبة الامتثال': 'Compliance rate',
    'مخاطر امتثال تنظيمي': 'Regulatory compliance risk',
}

# ── Data Management (NDMO / PDPL) ───────────────────────────────────────────
_DATA: Dict[str, str] = {
    'حوكمة البيانات المؤسسية': 'Enterprise data governance',
    'غياب إطار حوكمة بيانات معتمد وأدوار واضحة':
        'No approved data governance framework or clear roles',
    'تأسيس إطار حوكمة البيانات وفق NDMO':
        'Establish a data governance framework aligned with NDMO',
    'نسبة تغطية الحوكمة': 'Governance coverage rate',
    'مخاطر حوكمة البيانات': 'Data governance risk',
    'جودة البيانات': 'Data quality',
    'ضعف جودة البيانات الحرجة واكتمالها':
        'Weak quality and completeness of critical data',
    'تفعيل قواعد ومعايير جودة البيانات':
        'Introduce data quality rules and standards',
    'نسبة اكتمال البيانات': 'Data completeness rate',
    'مخاطر جودة البيانات': 'Data quality risk',
    'كتالوج البيانات والبيانات الوصفية': 'Data catalogue and metadata',
    'غياب كتالوج بيانات وبيانات وصفية موثقة':
        'No data catalogue or documented metadata',
    'إطلاق كتالوج البيانات المؤسسي': 'Launch the enterprise data catalogue',
    'نسبة فهرسة الأصول': '% of catalogued assets',
    'مخاطر اكتشاف البيانات': 'Data discovery risk',
    'أمناء البيانات': 'Data stewards',
    'غياب أمناء بيانات معتمدين لمجالات البيانات':
        'No appointed data stewards for the data domains',
    'تعيين أمناء البيانات لكل مجال': 'Appoint data stewards for each domain',
    'نسبة تغطية الأمناء': 'Steward coverage rate',
    'مخاطر مساءلة البيانات': 'Data accountability risk',
    'سجل عمليات المعالجة RoPA': 'Record of processing activities (RoPA)',
    'غياب سجل معالجة موثق للبيانات الشخصية':
        'No documented processing record for personal data',
    'توثيق سجل RoPA لعمليات المعالجة':
        'Document the RoPA for processing activities',
    'نسبة العمليات الموثقة': '% of documented processing activities',
    'مخاطر خصوصية': 'Privacy risk',
    'إدارة الموافقات وحقوق الأفراد':
        'Consent and data subject rights management',
    'ضعف إدارة موافقات أصحاب البيانات وحقوقهم':
        'Weak management of data subject consent and rights',
    'أتمتة إدارة الموافقات وطلبات أصحاب البيانات':
        'Automate consent management and data subject requests',
    'نسبة الموافقات المدارة': '% of managed consents',
    'مخاطر امتثال PDPL': 'PDPL compliance risk',
    'الإبلاغ عن انتهاكات البيانات الشخصية':
        'Personal data breach notification',
    'غياب إجراءات إبلاغ عن انتهاكات البيانات الشخصية':
        'No personal data breach notification procedures',
    'تأسيس إجراءات الإبلاغ عن الانتهاكات خلال 72 ساعة':
        'Establish breach notification procedures within 72 hours',
    'زمن الإبلاغ': 'Notification time',
    'مخاطر انتهاكات البيانات': 'Data breach risk',
    'الاحتفاظ والإتلاف': 'Retention and disposal',
    'غياب سياسات احتفاظ وإتلاف معتمدة للبيانات':
        'No approved data retention and disposal policies',
    'اعتماد سياسات دورة حياة البيانات والاحتفاظ':
        'Adopt data lifecycle and retention policies',
    'نسبة الفئات المغطاة': '% of covered data categories',
    'مخاطر احتفاظ': 'Retention risk',
    'سلسلة البيانات Lineage': 'Data lineage',
    'ضعف توثيق سلسلة البيانات للتقارير الحرجة':
        'Weak documentation of data lineage for critical reports',
    'توثيق سلسلة البيانات من المصدر إلى الاستهلاك':
        'Document data lineage from source to consumption',
    'نسبة التدفقات الموثقة': '% of documented data flows',
    'مخاطر تتبع البيانات': 'Data traceability risk',
    'إدارة البيانات الرئيسية MDM': 'Master data management (MDM)',
    'ضعف إدارة البيانات الرئيسية وتوحيدها':
        'Weak management and consolidation of master data',
    'تأسيس برنامج البيانات الرئيسية للنطاقات الحرجة':
        'Establish a master data programme for the critical domains',
    'نسبة السجلات الموحدة': '% of consolidated records',
    'مخاطر ازدواجية البيانات': 'Data duplication risk',
}

# ── Digital Transformation (DGA) ────────────────────────────────────────────
_DT: Dict[str, str] = {
    'مواءمة الاستراتيجية الرقمية': 'Digital strategy alignment',
    'غياب خارطة تحول رقمي معتمدة ومواءمة مع الأهداف':
        'No approved digital transformation roadmap aligned with the '
        'objectives',
    'اعتماد خارطة التحول الرقمي وفق DGA':
        'Approve the digital transformation roadmap aligned with DGA',
    'نسبة المبادرات المواءمة': '% of aligned initiatives',
    'مخاطر مواءمة استراتيجية': 'Strategic alignment risk',
    'البنية المؤسسية': 'Enterprise architecture',
    'ضعف توثيق البنية المؤسسية للأنظمة الحرجة':
        'Weak documentation of the enterprise architecture for critical '
        'systems',
    'توثيق واعتماد البنية المؤسسية المستهدفة':
        'Document and approve the target enterprise architecture',
    'نسبة الأنظمة الموثقة': '% of documented systems',
    'مخاطر بنية تقنية': 'Technology architecture risk',
    'تصميم الخدمات': 'Service design',
    'ضعف تصميم الخدمات الرقمية حول رحلة المستفيد':
        'Digital services are weakly designed around the beneficiary '
        'journey',
    'اعتماد منهجية تصميم الخدمات الرقمية':
        'Adopt a digital service design methodology',
    'نسبة الخدمات المعاد تصميمها': '% of redesigned services',
    'مخاطر تجربة المستفيد': 'Beneficiary experience risk',
    'القنوات الرقمية': 'Digital channels',
    'ضعف تكامل القنوات الرقمية وتوحيد الدخول':
        'Weak integration of digital channels and single sign-on',
    'توحيد القنوات الرقمية وبوابة الخدمات':
        'Unify the digital channels and the services portal',
    'نسبة الخدمات عبر القنوات الموحدة':
        '% of services delivered through unified channels',
    'مخاطر تشتت القنوات': 'Channel fragmentation risk',
    'التشغيل البيني والتكامل الحكومي':
        'Interoperability and government integration',
    'ضعف التشغيل البيني والتكامل الحكومي عبر واجهات موحدة':
        'Weak interoperability and government integration through '
        'unified interfaces',
    'تفعيل منصة التكامل وواجهات API الموحدة للتشغيل البيني':
        'Introduce the integration platform and unified APIs for '
        'interoperability',
    'نسبة الأنظمة المتكاملة': '% of integrated systems',
    'مخاطر جزر تقنية': 'Risk of technology silos',
    'الحوسبة السحابية': 'Cloud computing',
    'ضعف تبني الحوسبة السحابية للأعباء المؤهلة':
        'Weak cloud adoption for eligible workloads',
    'خطة الترحيل السحابي للأعباء المؤهلة':
        'Cloud migration plan for eligible workloads',
    'نسبة الأعباء السحابية': '% of workloads in the cloud',
    'مخاطر مرونة تشغيلية': 'Operational resilience risk',
    'تجربة المستخدم': 'User experience',
    'ضعف قياس وتحسين تجربة المستخدم الرقمية':
        'Weak measurement and improvement of the digital user experience',
    'برنامج قياس وتحسين تجربة المستخدم':
        'User experience measurement and improvement programme',
    'درجة رضا المستفيدين': 'Beneficiary satisfaction score',
    'مخاطر عزوف المستفيدين': 'Risk of low beneficiary uptake',
    'الأتمتة': 'Automation',
    'ضعف أتمتة العمليات المؤهلة عالية التكرار':
        'Weak automation of eligible high-volume processes',
    'برنامج أتمتة العمليات ذات الأولوية':
        'Automation programme for priority processes',
    'نسبة العمليات المؤتمتة': '% of automated processes',
    'مخاطر كفاءة تشغيلية': 'Operational efficiency risk',
    'إدارة التغيير': 'Change management',
    'ضعف إدارة التغيير المصاحبة للتحول الرقمي':
        'Weak change management alongside the digital transformation',
    'خطة إدارة التغيير والتواصل المؤسسي':
        'Change management and corporate communication plan',
    'نسبة تبني الخدمات الجديدة': 'Adoption rate of new services',
    'مخاطر مقاومة التغيير': 'Risk of resistance to change',
    'القدرات الرقمية': 'Digital capabilities',
    'ضعف القدرات والمهارات الرقمية للكوادر':
        'Weak digital capabilities and skills of the workforce',
    'برنامج بناء القدرات الرقمية للكوادر':
        'Digital capability building programme for the workforce',
    'نسبة الكوادر المدربة': '% of trained staff',
    'مخاطر فجوة مهارات': 'Skills gap risk',
}

# ── Owners (default owners and gap owners) ──────────────────────────────────
_OWNERS: Dict[str, str] = {
    'رئيس حوكمة الذكاء الاصطناعي': 'Head of AI Governance',
    'مدير مخاطر النماذج': 'Model Risk Manager',
    'مدير حوكمة البيانات': 'Data Governance Manager',
    'مسؤول حماية البيانات الشخصية': 'Personal Data Protection Officer',
    'مدير التحول الرقمي': 'Digital Transformation Manager',
    'رئيس التحول الرقمي': 'Head of Digital Transformation',
    'رئيس إدارة المخاطر': 'Head of Risk Management',
    'مالك المبادرة': 'Initiative Owner',
    'مالك المؤشر': 'Indicator Owner',
}

CATALOG_TEXT_EN: Dict[str, str] = {**_AI, **_DATA, **_DT, **_OWNERS}


def catalog_text_for_language(text: object, lang: str = 'ar') -> str:
    """Return the catalogue string in the document language.

    Arabic documents, text without Arabic letters and strings that are not
    catalogue entries are returned unchanged.
    """
    s = str(text if text is not None else '')
    if str(lang or 'ar').lower().startswith('ar'):
        return s
    if not _ARABIC_RE.search(s):
        return s
    return CATALOG_TEXT_EN.get(s.strip(), s)
