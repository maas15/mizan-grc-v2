"""Prompt instructions from the existing CCC provider validation contract.

This module supplies structure, counts and early sufficiency decisions only.
It never creates strategy rows, changes accepted text or dispatches a provider.
The final compiler, DQS, guide and source-preservation gates remain authoritative.
"""

from __future__ import annotations

from release_engine_v3.domain_codes import normalize_domain_code
from release_engine_v3.document_quality_spec import (
    MAX_RISKS,
    MIN_RISKS,
    MIN_RISK_TREATMENT_WORDS,
    MAX_PILLAR_INITIATIVES,
    MAX_ROADMAP_ROWS,
    MIN_PILLAR_DESC_WORDS,
    MIN_PILLAR_INITIATIVES,
    MIN_ROADMAP_ROWS,
    REQUIRED_PILLAR_TITLES,
    REQUIRED_KPI_FAMILIES,
    REQUIRED_SO_FAMILIES,
    check_so_families_present,
    check_pillar_positive_model,
    missing_cyber_pillar_numbers,
    _kpi_duplicate_codes,
    _kpi_inspection_cells,
    check_kpi_row_schema,
    check_kpi_semantic_defects,
    check_roadmap_coverage,
    check_strategic_objectives_positive_model,
)
from release_engine_v3.rel32_compiler import (
    PROVIDER_SECTION_MIN_ROWS, SCOPED_PROVIDER_MIN_GAP_ROWS,
    PROVIDER_SECTION_SCHEMAS,
    _canonicalize_provider_tables,
    _provider_table_authority_enabled,
    validate_provider_strategy_sections,
)
from release_engine_v3.rel32_table_schema_binding import schema_header_labels, schema_keys
from release_engine_v3.rel32_registries import resolve_roadmap_families


_ROW_UNITS_AR = {
    'vision': 'صفوف أهداف استراتيجية مستقلة',
    'pillars': 'صفوف مبادرات إجمالاً عبر جداول الركائز، وليس عدد الركائز',
    'gaps': 'صفوف تحليل جوهرية، تشمل الفجوات المثبتة ومسائل التحقق المطلوبة',
    'roadmap': 'صفوف مبادرات تنفيذية إجمالاً عبر مراحل خارطة الطريق',
    'kpis': 'صفوف مؤشرات أداء مستقلة',
    'governance': 'صفوف أدوار ومسؤوليات حوكمة',
    'traceability': 'صفوف ربط الأطر بالمبادرات',
}

_SO_FAMILY_LABELS_AR = {
    'governance_ciso': 'الحوكمة وصلاحيات مدير الأمن السيبراني CISO',
    'framework_compliance': 'الامتثال للأطر المطلوبة',
    'soc_siem': 'الرصد والكشف الأمني SOC وSIEM',
    'iam_pam_mfa': 'إدارة الهوية والوصول IAM وPAM وMFA',
    'vulnerability_management': 'إدارة الثغرات الأمنية',
    'awareness_training': 'التوعية والتدريب الأمني',
    'csirt_incident_response': 'الاستجابة للحوادث CSIRT',
    'data_protection_dcc': 'حماية البيانات وفق الضوابط المختارة ذات الصلة',
}

_ROADMAP_FAMILY_LABELS_AR = {
    **_SO_FAMILY_LABELS_AR,
    'governance_committee': 'لجنة حوكمة الأمن السيبراني',
    'backup_dr_resilience': 'النسخ الاحتياطي والتعافي واستمرارية الأعمال',
    'data_classification': 'تصنيف البيانات',
    'encryption_key_management': 'التشفير وإدارة المفاتيح',
    'dlp': 'منع تسرب البيانات DLP',
    'sensitive_data_handling': 'معالجة البيانات الحساسة',
}


_KPI_FAMILY_LABELS_AR = {
    'governance': 'الحوكمة',
    'compliance': 'الامتثال التنظيمي',
    'soc_mttd': 'زمن اكتشاف الحوادث MTTD',
    'incident_response_mttr': 'زمن الاستجابة للحوادث MTTR',
    'iam_mfa_pam': 'إدارة الهوية والصلاحيات',
    'vulnerability_sla': 'معالجة الثغرات ضمن المهلة',
    'awareness_phishing': 'التوعية والتصيد',
    'backup_dr': 'النسخ الاحتياطي والتعافي',
    'data_classification': 'تصنيف البيانات',
    'encryption': 'التشفير وإدارة المفاتيح',
    'dlp': 'منع تسرب البيانات',
    'third_party_risk': 'مخاطر الموردين',
}


def _requested_framework_snapshot(context, seen=None):
    """Mirror request snapshot precedence without aliasing or changing labels."""
    if not isinstance(context, dict):
        return None
    seen = set() if seen is None else seen
    if id(context) in seen:
        return None
    seen.add(id(context))
    if context.get('requested_frameworks') is not None:
        return context['requested_frameworks']
    for key in ('_contract_meta', 'contract_meta', 'saved_strategy_metadata',
                'payload', 'strategy_context'):
        found = _requested_framework_snapshot(context.get(key), seen)
        if found is not None:
            return found
    return None


def provider_contract_enabled(domain, lang, selected_frameworks=None,
                              request_context=None):
    """Opt in only with the caller's already-resolved consulting mode.

    The initial API historically defaults to consulting; direct synthesis
    historically defaults to drafting. Each caller must pass its resolved mode,
    so this shared predicate deliberately supplies no new mode default.
    """
    context = request_context if isinstance(request_context, dict) else {}
    document_type = str(context.get('document_type') or context.get('doc_type')
                        or 'strategy').strip().lower()
    subtype = str(context.get('doc_subtype') or 'technical').strip().lower()
    if (lang != 'ar' or normalize_domain_code(domain) != 'cyber'
            or document_type not in ('strategy', 'strategy document')
            or subtype != 'technical'
            or context.get('generation_mode') != 'consulting'):
        return False
    requested = _requested_framework_snapshot(context)
    selected = (selected_frameworks if selected_frameworks is not None
                else context.get('frameworks'))
    from release_engine_v3.request_fidelity import nca_frameworks
    if requested is not None:
        return bool(nca_frameworks(requested))
    return _provider_table_authority_enabled('cyber', {
        'requested_frameworks': requested,
        'selected_frameworks': selected,
    })


def provider_section_header(section_key, lang='ar'):
    """Return the compiler's exact main-table header, without extra columns."""
    schema = PROVIDER_SECTION_SCHEMAS[section_key]
    return '| ' + ' | '.join(schema_header_labels(schema, lang=lang)) + ' |'


# Shape, source and execution are separate gates. These instructions are
# consumed by generation and repair; existing validators remain authoritative.
CCC_KPI_REQUIREMENT_AR = (
    'عند اختيار CCC، أدرج مؤشراً تشغيلياً مستقلاً في جدول الأداء يقيس ضابطاً '
    'سحابياً محدداً: حوكمة السحابة أو المسؤولية المشتركة، أو موقع استضافة البيانات، '
    'أو الهوية والوصول السحابي. ضع الاسم التشغيلي ونطاق السحابة في اسم المؤشر '
    'وفي حدود القياس في الصيغة والمصدر، وليس في اسم المالك أو اسم الإطار وحدهما. '
    'عند استخدام نسبة، اجعل البسط والمقام من المجموعة السحابية نفسها القابلة للجرد؛ '
    'حدّد المستهدف الرقمي بوصفه مقترحاً، والمالك والدورية والسجل المرجعي. '
    'لا تُعلن النجاح عند غياب الأدلة أو عندما يكون المقام صفراً. '
    'ميّز نسبة تنفيذ هذا الضابط عن نسبة امتثال الأطر العامة.'
)
CCC_ROADMAP_REQUIREMENT_AR = (
    'عند اختيار CCC، غطِ حوكمة السحابة والمسؤولية المشتركة، والتحقق من موقع استضافة '
    'البيانات وفق ما ينطبق على الجهة، والهوية والوصول السحابي عبر أعمال يمكن تنفيذها '
    'والتحقق منها. اجمع القدرة السحابية مع العمل المحدد والمسؤول والفترة والمخرج في '
    'صف تنفيذي. لا تحوّل المتطلب إلى ادعاء امتثال أو منع عام غير موثق.'
)

def provider_foundation_prompt(full_prompt, later_sections):
    """Split a bounded first response from the existing per-section generation path."""
    if not later_sections or full_prompt.count(later_sections) != 1:
        raise ValueError('provider_foundation_boundary_invalid')
    head = full_prompt.split(later_sections, 1)[0].rstrip()
    directive = 'اكتب الأقسام السبعة التالية بالترتيب وافصل بينها بعلامة [SECTION].'
    if head.count(directive) != 1:
        raise ValueError('provider_foundation_instruction_missing')
    # Split at the explicit template boundary, not the first mention of
    # pillars in diagnostic data or guidance. Never give vision and the
    # four pillar tables a shared provider output allowance.
    pillar_boundary = '\n[SECTION]\n\n## 2. الركائز الاستراتيجية'
    if head.count(pillar_boundary) != 1:
        raise ValueError('provider_foundation_pillar_boundary_invalid')
    head = head.split(pillar_boundary, 1)[0].rstrip()
    return head.replace(
        directive,
        'اكتب الآن القسم الأول فقط: الرؤية والأهداف، مع بطاقة التعريف. '
        'اكتب جدول الأهداف كاملاً ولا تبدأ الركائز أو أي قسم لاحق. '
        'لا ترفق كتلة مزامنة أو أقساماً أخرى.')

def provider_confidence_contract(min_csf_rows=5, min_risk_rows=MIN_RISKS):
    """Shared instructions for initial generation, section recovery and repair."""
    from release_engine_v3.pr146_maturity import MATURITY_CONDITION_CONTRACT_AR
    return '\n'.join([
        '## 7. تقييم الثقة والمخاطر',
        '**درجة الثقة:** NN%',
        'احتفظ بدرجة الثقة الحالية الصحيحة إذا كانت قيمة مئوية صحيحة واحدة '
        'بين 0 و 100؛ لا تغيرها عند استكمال الأجزاء الناقصة. '
        'عند غياب درجة صحيحة واضحة فقط، يكون NN عددًا صحيحًا بين 40 و 95.',
        '### مبررات التقييم',
        'اكتب جملتين تربطان الدرجة بالأدلة والفجوات الفعلية وسياق المنظمة. '
        'اذكر صراحة مستوى النضج الحالي ثم مستوى النضج المستهدف خلال 12–24 شهرًا '
        'والشروط والإطار الزمني. احتفظ بقيمة النضج الحالي الصريح إذا كانت معروفة وواضحة.',
        'في فقرة مسار النضج، التزم بقالب الحقول التالي دون إبقاء الأقواس أو الرموز النائبة:',
        'مستوى النضج الحالي: المستوى [رقم موثق من 1 إلى 5]. '
        'مستوى النضج المستهدف: المستوى [رقم مقترح من 1 إلى 5] خلال [عدد] شهراً، '
        'بشرط [إجراء فعلي ودليل تحقق خاص بالجهة].',
        'انسخ مستوى النضج الحالي من المصدر؛ لا تجعل المستهدف نتيجة متحققة. '
        'اربط المستهدف بفترة واحدة بين 12 و24 شهراً وبشرط تحقق قابل للإثبات. '
        'ضع الأرقام مباشرة بعد كلمة المستوى، لا تكتف باسم المستوى أو عنوان بلا قيمة.',
        MATURITY_CONDITION_CONTRACT_AR,
        '### عوامل النجاح الحرجة',
        '| # | العامل | الوصف | الأهمية |',
        '|---|---|---|---|',
        f'بحد أدنى {max(5, min_csf_rows)} صفوف ترتبط بعوامل نجاح خاصة بالمنظمة.',
        '### المخاطر الرئيسية',
        '| # | المخاطر | الاحتمالية | التأثير | خطة المعالجة | المالك |',
        '|---|---|---|---|---|---|',
        f'بحد أدنى {max(MIN_RISKS, min_risk_rows)} صفوف. لا يتجاوز سجل المخاطر {MAX_RISKS} صفوف.',
        'لكل خطر سمِّ في خلية خطة المعالجة عائلة الضوابط ذات الصلة وبيّن كيف يعالج '
        f'إجراء محدد هذا الخطر في {MIN_RISK_TREATMENT_WORDS} كلمات على الأقل، '
        'وفق الفجوة أو المتطلب الفعلي. لا يكفي ذكر اختصار '
        'إطار أو اسم فريق. اذكر المسؤول عن الإجراء في خلية المالك.',
        'احتفظ بكل قيم عوامل النجاح والمخاطر وخطط المعالجة والمالكين الموجودة؛ '
        'أكمل الحقائق الناقصة فقط ولا تستبدل الحقائق المعتمدة.',
    ])


def provider_section_contract(section_key, lang='ar', *, first_guide_batch=False, kpi_main_only=False,
                              new_kpi_table=False, selected_ccc=False):
    """One authoritative Arabic structural contract, with no strategy content."""
    schema = PROVIDER_SECTION_SCHEMAS[section_key]
    minimum = PROVIDER_SECTION_MIN_ROWS[section_key]
    labels = schema_header_labels(schema, lang=lang)
    lines = [
        ('للجداول الجديدة أو الناقصة: استخدم هذه الأعمدة حصراً وبالترتيب نفسه:'
         if section_key == 'traceability' else
         'العقد البنيوي للقسم — استخدم هذه الأعمدة حصراً وبالترتيب نفسه:'),
        provider_section_header(section_key, lang=lang),
        '|' + '|'.join('---' for _ in labels) + '|',
    ]
    if section_key == 'vision':
        lines.append('غطِ كل أولوية مطلوبة أدناه بهدف قابل للقياس. '
                     'أضف أهدافاً أخرى عند وجود نتائج تشغيلية مختلفة تبررها حاجة الجهة، '
                     'ولو كانت من العائلة نفسها. لا تكرر النتيجة أو المستهدف بصياغة أخرى:')
        lines.extend(f'- {_SO_FAMILY_LABELS_AR[family]} ({family}).'
                     for family in REQUIRED_SO_FAMILIES)
        lines.append('سمّ النتيجة التشغيلية الأساسية في عنوان كل هدف. خصص هدفاً واحداً '
                     'لقياس الامتثال للأطر المختارة. عند ربط هدف تشغيلي بضوابط إطار، '
                     'اذكر مرجع الإطار في المبرر أو بعد النتيجة التشغيلية التي يقيسها المستهدف.')
        lines.append('المعرفات بين الأقواس لتحديد المتطلبات فقط؛ لا تنسخها '
                     'إلى نص الأهداف ولا تستخدمها بديلاً عن أهداف خاصة بالمنظمة.')
        lines.append('لا تضع نصاً نائباً في الرؤية أو جدول الأهداف. التزم بالأطر المختارة، '
                     'وعند نقص الدليل صف إجراء التحقق ومصدره دون افتراض وضع حالي أو امتثال.')
        lines.append('لكل هدف مستهدف قابل للقياس يحدد نطاق القياس ومبرر خاص '
                     'بالمنظمة وإطار زمني واضح؛ لا تضع الزمن في عمود الهدف.')
        lines.append('قبل كتابة صفوف الأهداف، اربط كل أولوية مطلوبة بقرار للجهة. ثم حدد '
                     'لكل هدف ما الذي يُعد نجاحاً، وما المجموعة أو الخدمة التي تُقاس، '
                     'ووحدة القياس ودليل التحقق والفترة. عند غياب خط أساس موثق، صرّح بأنه غير مقاس '
                     'وقدّم أي قيمة جديدة كمستهدف مقترح، لا كنتيجة حالية. '
                     'أكمل هذه الخطة قبل الصياغة؛ لا تطبعها كقسم إضافي.')
        lines.append('في عمود الإطار الزمني، اكتب مدة رقمية محددة ملائمة لهذا الهدف '
                     'مع وحدتها (أيام، أسابيع، أشهر أو سنوات)، محسوبة من بدء التنفيذ '
                     'أو من مرحلة لها موعد معلوم. لا تكتفِ باسم مرحلة أو ربع سنة '
                     'بلا تاريخ مرجعي، ولا تضع موعداً فعلياً غير مؤكد.')
    elif section_key == 'gaps':
        lines.append('يتحدد عدد الصفوف بالمسائل الجوهرية المثبتة أو المطلوب التحقق منها في نطاق الطلب. '
                     'ادمج التكرار، واربط كل صف بمدخل محدد أو التزام منطبق؛ لا تخترع فجوات.')
    else:
        lines.append(f'الحد الأدنى: {minimum} {_ROW_UNITS_AR[section_key]}.')
    if section_key == 'kpis':
        lines.append('اربط المؤشرات بالأهداف، مع السماح بأكثر من مؤشر للهدف؛ '
                     'لا تقصر عدد المؤشرات على عدد الأهداف. يجب اكتمال النوع '
                     'والمصدر والتكرار والمالك مع المستهدف والصيغة لكل مؤشر.')
        lines.append('استخدم عائلات قياس متميزة؛ لا تكرر MTTD أو MTTR أو '
                     'المؤشر نفسه بصياغة أخرى. لكل نسبة مئوية بسط ومقام '
                     'واضحان من نطاق القياس نفسه، مع معادلة فعلية خاصة بالمؤشر. '
                     'لا تستخدم صيغة عامة ولا تبدل صيغة منع التسرب بصيغة التشفير.')
        families = [_KPI_FAMILY_LABELS_AR[family] for family in REQUIRED_KPI_FAMILIES]
        if new_kpi_table:
            # A new table has no inherited framework-specific measures to reconcile.
            # Separate this task from repairing an existing pair of distinct denominators.
            lines.append('خطة الجدول الجديد: خصص صفاً واحداً لكل نتيجة تشغيلية أدناه، وبالترتيب. '
                         'لا تنسخ عناوين الخطة إلى الجدول؛ صغ اسم كل مؤشر ومعادلته من حقائق الجهة.')
            lines.extend(f'{number}. {family}' for number, family in enumerate(families, 1))
            lines.append('اجمع متابعة امتثال الضوابط المختارة في مؤشر واحد. '
                         'غطِ التزامات الأطر الأخرى بقياس العمل المنفذ نفسه في صف العائلة المعنية. '
                         'عند طلب مؤشرات سحابية، حدّد ما تعدّه فعلياً: الخدمات ذات توزيع مسؤوليات موثق، '
                         'أو مجموعات البيانات ذات موقع استضافة متحقق منه، أو الحسابات المميزة التي اكتملت مراجعتها. '
                         'سمِّ الشيء المعدود نفسه في بسط النسبة ومقامها ومصدر إثباته. '
                         'خصّص صفاً واحداً لتصنيف البيانات. إذا كان القياس الثاني لإقامة البيانات '
                         'أو موقع الاستضافة فلا تسمّه تصنيفاً ولا تعدّ نجاح التصنيف في صيغته. '
                         'لا تنشئ صفاً آخر يختلف فقط باسم الإطار أو المالك أو الدورية. '
                         'قبل كتابة الأدلة، راجع كل نسبة: هل تقيس نتيجة أخرى وعلى مجموعة مستقلة '
                         'يمكن التحقق منها في المصدر، أم تعيد نسبة الضوابط المستوفاة من المنطبقة؟ '
                         'أضف نتيجة مستقلة إذا تطلبتها الجهة ولم يغطها صف قائم؛ لا تكرر نسبة الامتثال باسم كل إطار.')
        else:
            lines.append('راجع صفوف جدول المؤشرات قبل تسليم القسم. لكل عائلة مطلوبة '
                     'قياس مستقل، مع احتساب الصفوف الأصلية ضمن القائمة: '
                     + '، '.join(families)
                     + '. اختر قياس كل عائلة من سياق المنظمة. ميّز اسم القياس عن '
                       'الإطار المرجعي؛ اذكر رمز الإطار في وصف المصدر عند الحاجة '
                       'دون تكرار المؤشر نفسه لكل إطار. استخدم مؤشراً عاماً واحداً للامتثال. '
                       'إذا كانت مجموعتان منفصلتان فعلاً، سمّ نطاق الضوابط المعتمدة في اسم كل مؤشر '
                       'وفي بسط حسابه ومقامه، مثل ضوابط ECC المنطبقة وضوابط DCC المنطبقة. '
                       'يجب أن تؤيد بيانات المصدر هذا الفصل؛ اختلاف الاسم أو الهدف أو المالك وحده لا يكفي. '
                       'في مؤشر التشفير أو التصنيف قِس الأصول أو السجلات المتأثرة في المقام، وفق البيانات الفعلية. '
                       'عند وجود مقياسين موثقين للتوعية، ميّز إتمام التدريب بين الموظفين عن تفاعل المستلمين '
                       'مع رسائل محاكاة التصيد. احتفظ بكليهما فقط إذا حدد الاسم والصيغة النتيجة المقاسة '
                       'والمقام المستقل لكل منهما. لا تكرر قياس التدريب نفسه باسم آخر.')
        if selected_ccc:
            lines.append(CCC_KPI_REQUIREMENT_AR)
        if kpi_main_only:
            return '\n'.join(lines)
        lines.extend([
            'أدرج العنوان التالي مرة واحدة فقط:',
            '### أدلة تقييم مؤشرات الأداء',
            ('لهذا الرد الأول، اكتب جدول المؤشرات كاملاً ثم أدلة أول 4 صفوف فقط. '
             'ستُطلب أدلة الصفوف الباقية على دفعات بأرقامها وأسمائها من الجدول.'
             if first_guide_batch else 'لكل صف مؤشر، أدرج دليلاً واحداً بالرقم والاسم الأصليين:'),
            'انسخ رقم الصف واسم المؤشر من الجدول حرفياً إلى كل عنوان. استخدم صيغة العنوان التالية:',
            '#### دليل تقييم المؤشر رقم N: <اسم المؤشر كما ورد في الجدول>',
            '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |',
            '|---|---|---|---|---|',
            'بحد أدنى 4 خطوات لكل دليل، ثم سطر **الصيغة:** بالمعادلة الدقيقة.',
            ('أكمل جميع خلايا الأدلة الأربعة قبل إنهاء الرد.'
             if first_guide_batch else 'يجب أن يساوي عدد الأدلة عدد صفوف المؤشرات، مع اكتمال كل الخلايا.'),
        ])
    elif section_key == 'gaps':
        labels = schema_header_labels('gap_action', lang=lang)
        lines.extend([
            ('لهذا الرد الأول، اكتب جدول الفجوات كاملاً ثم أدلة أول 4 صفوف فقط (أو جميع الصفوف إذا كان عددها أقل). '
             'ستُطلب أدلة الصفوف الباقية على دفعات بأرقامها وأسمائها من الجدول.'
             if first_guide_batch else 'لكل صف تحليل، أدرج دليلاً واحداً برقمه واسمه الأصليين:'),
            'انسخ رقم الصف واسم الفجوة من الجدول حرفياً إلى كل عنوان. استخدم صيغة العنوان التالية:',
            '#### دليل تنفيذ الفجوة رقم N: <اسم الفجوة كما ورد في الجدول>',
            '| ' + ' | '.join(labels) + ' |',
            '|' + '|'.join('---' for _ in labels) + '|',
            'للأدلة الجديدة أو التي تحتاج استكمالاً: بحد أدنى 4 خطوات لكل '
            'دليل مع إجراء ومسؤول وإطار زمني وناتج محدد في كل خطوة. '
            'احتفظ بالأدلة المقبولة مسبقاً وعناوينها ومعرفاتها ونصوصها كما هي.',
        ])
    elif section_key == 'pillars':
        lines.extend([
            'استخدم عناوين Markdown الأربعة التالية بالترتيب. اذكر القدرة المطلوبة '
            'داخل عنوانها نفسه؛ لا يكفي تفسيرها في الجدول أو وصفها بعنوان عام.',
            *(f'### الركيزة {i}: {title}' for i, title in enumerate(REQUIRED_PILLAR_TITLES, 1)),
            'أدرج قبل جدول كل ركيزة فقرة مركزة من جملتين إلى ثلاث تشرح منطقها '
            'الاستراتيجي الخاص بالمنظمة. أجب عن الركائز الأربع فقط بلا تمهيد أو خاتمة. '
            'أكمل جميع الجداول قبل نهاية الرد ولا تكرر السياق أو تعيد سرد الأهداف.',
            f'وزع المبادرات على الركائز، مع {MIN_PILLAR_INITIATIVES} إلى '
            f'{MAX_PILLAR_INITIATIVES} مبادرات جوهرية لكل ركيزة ومخرج قابل '
            'للقياس ومسؤول محدد لكل مبادرة.',
            f'يتضمن وصف كل مبادرة {MIN_PILLAR_DESC_WORDS} كلمات عربية على الأقل '
            'توضح العمل الفعلي والأدلة المطلوبة، دون حشو أو خلايا نائبة.',
            'اربط كل ركيزة بمتطلبات ECC أو DCC الفعلية ضمن الأطر المطلوبة '
            'وبدليل تنفيذ قابل للمراجعة؛ لا تكرر السرد نفسه بين الركائز.',
        ])
    elif section_key == 'roadmap':
        if selected_ccc:
            lines.append(CCC_ROADMAP_REQUIREMENT_AR)
        lines.append(f'لا يتجاوز العدد {MAX_ROADMAP_ROWS} صفاً؛ النطاق المقبول '
                     f'هو {minimum}–{MAX_ROADMAP_ROWS} صفاً تنفيذياً.')
        lines.append('أدرج المرحلة والفترة والإطار المرتبط في كل صف؛ عناوين '
                     'المراحل أو ذكر الأطر في السرد لا يحل محل هذه الأعمدة.')
        lines.append('غطِ جميع عائلات التنفيذ المطلوبة بأعمال وأدلة خاصة بالمنظمة:')
        lines.extend(f'- {_ROADMAP_FAMILY_LABELS_AR[family]} ({family}).'
                     for family in resolve_roadmap_families('cyber'))
        lines.append('المعرفات بين الأقواس لتحديد المتطلبات فقط، ولا تدرجها '
                     'في نص الوثيقة أو تحل بها محل مبادرة فعلية.')
    elif section_key == 'traceability':
        labels = schema_header_labels('trace_fw_gap', lang=lang)
        lines.extend([
            'احتفظ بمصفوفة الربط المدمجة المقبولة ذات الأعمدة الستة '
            'وبخلاياها الأصلية كما هي؛ لا تفصلها أو تعيد صياغتها لمجرد '
            'مطابقة شكل الجداول الجديدة.',
            'عند الحاجة إلى جدول جديد لربط الفجوات بالأطر والمبادرات، '
            'استخدم الرأس التالي:',
            '| ' + ' | '.join(labels) + ' |',
            '|' + '|'.join('---' for _ in labels) + '|',
            'استخدم اسم الفجوة الأصلي المقبول حرفياً دون إنشاء اسم بديل أو '
            'استبداله باسم من كتالوج. احتفظ بخلايا الربط المقبولة كما هي؛ '
            'الاسم الفريد يحدد معرفه الأصلي دون إضافة تعليق إليه.',
            'عند إنشاء رابط جديد يمكن إيضاح الهوية بصيغة <اسم الفجوة الأصلي> '
            '(فجوة #N)، حيث N المعرف الأصلي المطابق. إذا تكرر الاسم فحدد '
            'معرفاً واحداً مطابقاً؛ لا تجمع فجوتين أو معرفين في الخلية نفسها.',
            'غطِ الفجوات المقبولة كلها. اربط كل قدرة بوصف الفجوة المقبول '
            'فعلياً وبالإطار المطلوب المناسب، دون استعارة المعنى من مؤشر '
            'أو مبادرة أخرى أو اختراع فجوة جديدة.',
        ])
    lines.append('استند إلى سياق المنظمة والأطر المطلوبة؛ لا تضف صفوفاً '
                 'شكلية أو ادعاءات عن أعمال منجزة لم يثبتها المصدر.')
    return '\n'.join(lines)


def admit_fresh_pillar_reply(response, lang='ar'):
    """Accept one complete pillar response, independent of its Markdown wrapper.

    Structural normalization is confined to the outer label and four independently
    identified capability headings. Never repair, synthesize, or drop table rows.
    Unexpected or ambiguous sections fail closed before dependent generation.
    """
    import re
    from release_engine.rel27_export_checks import REQUIRED_PILLAR_NAME_VARIANTS
    from release_engine_v3.document_quality_spec import _cyber_pillar_title

    if lang != 'ar':
        raise ValueError('pillar_reply_language_unsupported')
    text = str(response or '').lstrip('\ufeff').strip()
    fence = re.fullmatch(r'```(?:markdown|md)?[ \t]*\r?\n([\s\S]+)\r?\n```', text, re.I)
    if fence:
        text = fence[1].strip()
    # A single delimiter at either edge is a presentation marker. An
    # internal delimiter might separate unrelated or incomplete sections.
    text = re.sub(r'^\[SECTION\][ \t]*\r?\n', '', text, count=1)
    text = re.sub(r'\r?\n[ \t]*\[SECTION\]$', '', text, count=1)
    if re.search(r'^\s*(?:```|~~~|\[SECTION\])', text, re.M):
        raise ValueError('pillar_reply_unexpected_wrapper')
    lines = text.splitlines(keepends=True)
    if not lines:
        raise ValueError('pillar_reply_empty')

    outer = {'الركائز الاستراتيجية', 'الركائز الإستراتيجية',
             'الركائز الاستراتيجيّة', 'المحاور الاستراتيجية'}
    foreign = {
        'الرؤية والأهداف الاستراتيجية', 'الرؤية والأهداف', 'البيئة التنظيمية والتهديدات',
        'البيئة التنظيمية', 'السياق التنظيمي', 'تحليل الفجوات', 'خارطة الطريق التنفيذية',
        'خارطة الطريق', 'خارطة التنفيذ', 'مؤشرات الأداء', 'مؤشرات الأداء الرئيسية',
        'تقييم الثقة والمخاطر', 'تقييم الجاهزية والمخاطر', 'تقييم الثقة',
        'الحوكمة والمتابعة', 'مصفوفة التتبع',
    }
    caps = []
    normalized = []
    first = True
    has_outer = False
    for line in lines:
        label = line.strip()
        if not label:
            normalized.append(line)
            continue
        heading = re.match(r'^(#{1,6})[ \t]+(.+?)\s*#*$', label)
        level, raw_label = (len(heading[1]), heading[2]) if heading else (0, label)
        bold = raw_label.startswith('**') and raw_label.endswith('**')
        title = raw_label.strip('* ').rstrip(' :：').strip()
        num = re.match(r'^(\d+)[.)\-–][ \t]*(.+)$', title)
        if num:
            title = num[2]
        title = ' '.join(title.strip('* ').rstrip(' :：').split())
        section = re.fullmatch(r'القسم[ \t]+(?:الثاني|[2٢۲])[ \t]*[:：.\-–—][ \t]*(.+)', title)
        if title in outer or (section and section[1] in outer):
            if not first or (num and int(num[1]) != 2):
                raise ValueError('pillar_reply_unexpected_outer')
            has_outer = True
            first = False
            continue
        if title in foreign:
            raise ValueError('pillar_reply_foreign_section')

        numbered = re.fullmatch(
            r'الركيزة(?: الاستراتيجية)?(?: رقم)?[ \t]+([1-4١-٤۱-۴])[ \t]*[:：.\-–—][ \t]*(.+)',
            title)
        cap = _cyber_pillar_title(numbered[2] if numbered else title)
        # For headings promoted outside H3, admit only whole known names
        # of the resolved capability (or the existing explicit pillar ordinal).
        # A matching phrase inside a different major heading is not a pillar.
        known_names = (REQUIRED_PILLAR_NAME_VARIANTS[REQUIRED_PILLAR_TITLES.index(cap)]
                       if cap in REQUIRED_PILLAR_TITLES else ())
        qualifying = cap and (level == 3 or ((level or bold or num)
                        and (numbered or title == cap or title in known_names)))
        if qualifying:
            ordinal = int(numbered[1]) if numbered else int(num[1]) if num else None
            if ordinal is not None and not 1 <= ordinal <= len(REQUIRED_PILLAR_TITLES):
                raise ValueError('pillar_reply_invalid_ordinal')
            if ordinal is not None and REQUIRED_PILLAR_TITLES[ordinal - 1] != cap:
                raise ValueError('pillar_reply_wrong_ordinal')
            if cap in caps:
                raise ValueError('pillar_reply_duplicate_capability')
            caps.append(cap)
            original_ending = line[len(line.rstrip('\r\n')):]
            normalized.append(line if level == 3 else '### ' + raw_label.strip('* ') + original_ending)
        elif level or not has_outer and not caps:
            raise ValueError('pillar_reply_unexpected_section')
        else:
            normalized.append(line)
        first = False
    if caps != list(REQUIRED_PILLAR_TITLES):
        raise ValueError('pillar_reply_capabilities_incomplete')
    candidate = '## 2. الركائز الاستراتيجية\n' + ''.join(normalized).lstrip('\r\n')
    if not section_meets_provider_contract('pillars', candidate, lang):
        codes = provider_section_contract_defects('pillars', candidate, lang)
        raise ValueError('pillar_reply_contract_incomplete:' + ','.join(codes))
    return candidate


def provider_pillar_contract_defects(text, lang='ar'):
    """Explain existing pillar blockers without returning source-cell text.

    This is diagnostic only. The unchanged sufficiency predicate and final
    compiler/DQS gates still make every acceptance decision.
    """
    defects = list(validate_provider_strategy_sections(
        {'pillars': text}, lang=lang).get('pillars', []))
    defects.extend(f'pillar_required_title_missing:{index}'
                   for index in missing_cyber_pillar_numbers(text))
    safe_codes = {
        'pillar_missing_capability_family', 'pillar_duplicate_narrative',
        'pillar_framework_mapping_missing', 'pillar_initiative_count_invalid',
        'weak_pillar_description', 'missing_evidence_artifact',
        'pillar_owner_missing',
    }
    for diagnostic in check_pillar_positive_model(text, domain='cyber'):
        code, _, detail = diagnostic.partition(':')
        if code not in safe_codes:
            code = 'pillar_positive_model_invalid'
        elif code == 'pillar_initiative_count_invalid' and detail.isdecimal():
            code += ':' + detail
        # Other DQS suffixes may contain initiative names or source headings.
        defects.append(code)
    return list(dict.fromkeys(defects))[:32]


def immutable_compliance_duplicate_ids(text, lang):
    """Prove an unchanged compliance measure from its original row and register."""
    from release_engine.kpi_compliance import compliance_measure
    from release_engine.kpi_model import resolve_kpi_canonical_family
    from release_engine_v3.pr146_kpi_guides import identifiable_main_rows
    from release_engine_v3.rel32_table_schema_binding import schema_keys

    _, bound, errors = _canonicalize_provider_tables(text, 'kpi_main', lang=lang, preserve_row_numbers=True)
    rows = [row for _, row in bound]
    if errors or not rows or len(identifiable_main_rows(text)) != len(rows):
        return []
    ids = [row['row_num'] for row in rows]
    if (not all(key.isdecimal() and int(key) > 0 for key in ids)
            or len(set(int(key) for key in ids)) != len(ids)):
        return []
    by_measure = {}
    for row in rows:
        if (not all(row.get(field) for field in schema_keys('kpi_main'))
                or resolve_kpi_canonical_family(row['indicator']) != 'compliance'):
            continue
        # A differently worded title still measures the same thing when both
        # labels, both sides of the identical equation and the evidence register
        # bind the same control population. A title alone cannot prove this.
        measure = compliance_measure({'name': row['indicator'], 'formula': row['formula'],
                                      'source': row['source']})
        population = ((measure.subject, measure.framework_cohorts)
                      if measure.framework_cohorts else row['indicator'].strip())
        identity = (population, row['formula'].strip(), row['source'].strip())
        by_measure.setdefault(identity, []).append(row['row_num'])
    return [key for members in by_measure.values() if len(members) > 1 for key in members]


def _provider_kpi_defects(text, lang):
    """Inspect bound indicator rows, excluding guide steps and formula tables."""
    _, rows, _ = _canonicalize_provider_tables(text, 'kpi_main', lang=lang)
    keys = ('row_num', 'indicator', 'target', 'formula', 'source', 'owner', 'frequency')
    labels = dict(zip(schema_keys('kpi_main'), schema_header_labels('kpi_main', lang=lang)))
    inspection = '\n'.join([
        '| ' + ' | '.join(labels[key] for key in keys) + ' |',
        '|---|---|---|---|---|---|---|',
        *('| ' + ' | '.join(row[key].replace('|', r'\|') for key in keys) + ' |'
          for _, row in rows),
    ])
    names = [row['indicator'] for _, row in rows]
    duplicates = _kpi_duplicate_codes(_kpi_inspection_cells(rows))
    defects = []
    if duplicates or len(names) != len(set(names)):
        defects.append('kpi_duplicate_metric_labels')
        # Fixed family names can be logged safely; provider labels cannot.
        family_codes = {'soc_mttd': 'duplicate_mttd', 'incident_response_mttr': 'duplicate_mttr'}
        defects.extend('kpi_duplicate_family:' + family for family in REQUIRED_KPI_FAMILIES
                       if family_codes.get(family, 'duplicate_' + family) in duplicates)
    if check_kpi_row_schema(inspection):
        defects.append('kpi_row_schema_invalid')
    if check_kpi_semantic_defects(text):
        defects.append('kpi_semantic_invalid')
    return defects


# Also used by the final save gate. Keep the original fail-closed patterns.
VISION_PLACEHOLDER_PATTERNS = (
    r'\*\*Frameworks?:\*\*\s*Not specified',
    r'\*\*Frameworks?:\*\*\s*\s*$',
    r'Regulatory Context[\s\S]{0,200}?Not specified',
    r'غير محدد',
)


def vision_has_unresolved_placeholder(text):
    import re
    return any(re.search(pattern, text or '', re.IGNORECASE)
               for pattern in VISION_PLACEHOLDER_PATTERNS)


def _provider_vision_defects(text, lang):
    defects = []
    if vision_has_unresolved_placeholder(text):
        defects.append('so_unresolved_placeholder')
    missing, _ = check_so_families_present(
        text, domain='cyber', require_named_outcomes=True)
    defects.extend('so_required_family_missing:' + family for family in missing)
    defects.extend(check_strategic_objectives_positive_model(text, domain='cyber'))
    return defects


def provider_section_contract_defects(section_key, text, lang='ar'):
    """Bounded diagnostic codes only; the existing predicate still decides.

    Do not expose DQS suffixes: those can contain provider cell values.
    KPI checks use the same temporary inspection view as the predicate.
    """
    import re
    if section_key == 'pillars':
        diagnostics = provider_pillar_contract_defects(text, lang)
    else:
        diagnostics = list(validate_provider_strategy_sections(
            {section_key: text}, lang=lang, scoped_gaps=lang == 'ar').get(section_key, []))
    # Compiler codes contain schema identifiers and optional numeric counts,
    # not headings or cells. Reject any future unrecognized diagnostic shape.
    safe = [code for code in diagnostics if re.fullmatch(
        r'(?:rel32_provider_schema:[a-z_]+(?::[a-z_]+)?(?::[0-9]+)?'
        r'|pillar_[a-z_]+(?::[0-9]+)?|weak_pillar_description|missing_evidence_artifact)',
        str(code))]
    if section_key == 'vision':
        safe.extend(_provider_vision_defects(text, lang))
    if section_key == 'kpis':
        safe.extend(_provider_kpi_defects(text, lang))
    return list(dict.fromkeys(safe))[:32]


def section_meets_provider_contract(section_key, text, lang='ar'):
    """Check the same source schema/minima; keep independent gates separate.

    Callers must still enforce their guide coverage and governance contracts.
    This helper neither rewrites source nor authorizes a final save/export.
    """
    if section_key not in PROVIDER_SECTION_SCHEMAS:
        return False
    if section_key in validate_provider_strategy_sections(
            {section_key: text}, lang=lang, scoped_gaps=lang == 'ar'):
        return False
    if section_key == 'vision':
        return not _provider_vision_defects(text, lang)
    elif section_key == 'pillars':
        if (missing_cyber_pillar_numbers(text)
                or check_pillar_positive_model(text, domain='cyber')):
            return False
    elif section_key == 'gaps' and lang == 'ar':
        from release_engine_v3.pr146_gap_guides import inspect_gap_guides
        coverage = inspect_gap_guides(text, lang=lang, min_steps=1)
        return coverage.complete and coverage.row_count >= SCOPED_PROVIDER_MIN_GAP_ROWS
    elif section_key == 'roadmap':
        _, rows, _ = _canonicalize_provider_tables(
            text, PROVIDER_SECTION_SCHEMAS[section_key], lang=lang)
        if len(rows) > MAX_ROADMAP_ROWS:
            return False
        coverage = check_roadmap_coverage(text, domain='cyber')
        if (coverage.get('missing_families')
                or not MIN_ROADMAP_ROWS <= int(coverage.get('visible_row_count') or 0)
                <= MAX_ROADMAP_ROWS):
            return False
    elif section_key == 'kpis' and _provider_kpi_defects(text, lang):
        return False
    return True
