"""Regression for three simultaneous objective defects observed in staging."""

import json

import pytest

from tests.test_pr146_arabic_source_preservation import (
    _contract_context, _contract_sections, _run_contract_synth, contract_application,
)


@pytest.mark.parametrize('invalid_slot', [None, 'compliance', 'unscoped', 'wrong_id', 'vague',
                                          'inventory', 'inventory_with_mfa', 'not_enforced',
                                          'no_evidence'])
def test_access_objective_joint_repair_replays_live_defect_shape(
        contract_application, monkeypatch, invalid_slot):
    from release_engine_v3.pr146_objective_scope import objective_scope_prompt
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    sections = _contract_sections()
    lines = sections['vision'].replace(
        'متوسط MTTD للحوادث الحرجة ≤ 12 دقيقة', '≤ 12 دقيقة').splitlines()
    number = next(i for i, line in enumerate(lines) if line.startswith('| 4 |'))
    lines[number] = (
        '| 4 | رفع امتثال NCA CCC غيم-73 | 85% من ضوابط NCA CCC المنطبقة '
        'لها إثبات في سجل الاختبارات السحابية | ضبط نطاق الأدلة المنطبقة | 6 أشهر |')
    sections['vision'] = source = '\n'.join(lines)
    codes = provider_section_contract_defects('vision', source)
    assert set(codes) == {
        'so_required_family_missing:iam_pam_mfa', 'so_target_without_scope',
        'so_duplicate_family:framework_compliance',
    }
    calls = []

    def provider(**kwargs):
        plan = kwargs['objective_scope']
        calls.append(plan)
        assert plan.scope_ids == ('3',)
        assert plan.compliance_ids == ('2', '4')
        assert plan.iam_id == '9' and plan.dcc_id is None and plan.awareness_id is None
        assert '"access_management": {"id": "9"' in objective_scope_prompt(plan, 'غيم-73', ','.join(codes))
        prompt = objective_scope_prompt(plan, 'غيم-73', ','.join(codes))
        assert 'البسط على الحسابات التي ثبت فرض المصادقة' in prompt
        targets = {
            'unscoped': '90%',
            'vague': 'مقترح: 90% تحسن مستوى إدارة الوصول',
            'inventory': 'مقترح: 90% من الحسابات المميزة مدرجة في سجل الجرد',
            'inventory_with_mfa': 'مقترح: 90% من الحسابات المميزة مدرجة في سجل الجرد، لمن ثبت فرض المصادقة متعددة العوامل عليهم',
            'not_enforced': 'مقترح: 90% من الحسابات المميزة لم تجتز اختبار فرض المصادقة متعددة العوامل في سجل التحقق',
            'no_evidence': 'مقترح: 90% من الحسابات المميزة ثبت فرض المصادقة متعددة العوامل عليها',
        }
        return json.dumps({
            'scopes': [{'id': '3', 'scope': 'متوسط زمن كشف الحوادث الحرجة في سجل التنبيهات',
                        'proposed_measure': None}],
            'awareness': None,
            'access_management': {
                'id': '4' if invalid_slot == 'wrong_id' else '9',
                'objective': ('رفع امتثال NCA CCC بأدلة IAM' if invalid_slot == 'compliance'
                              else 'ضبط IAM والمصادقة متعددة العوامل للحسابات المميزة'),
                'target': targets.get(invalid_slot,
                            'مقترح: 90% من حسابات المستأجر السحابي المميزة تجتاز اختبار فرض المصادقة متعددة العوامل في سجل التحقق'),
                'rationale': 'التحقق من الوصول إلى خدمات غيم-73 قبل إزالة الاستثناءات',
                'timeframe': '6 أشهر',
            },
        }, ensure_ascii=False)

    monkeypatch.setattr(contract_application, 'ai_repair_strategy_section', provider)
    if invalid_slot:
        with pytest.raises(contract_application.RepairError, match='access_management_invalid'):
            _run_contract_synth(contract_application, 'vision', sections, _contract_context())
        assert sections['vision'] == source
    else:
        result = _run_contract_synth(contract_application, 'vision', sections, _contract_context())
        assert result['rebuilt'] and result['total_after'] == 8
        output = sections['vision']
        assert provider_section_contract_defects('vision', output) == []
        assert '≤ 12 دقيقة (متوسط زمن كشف الحوادث الحرجة في سجل التنبيهات)' in output
        assert '95% من الضوابط المختارة' in output
        assert '85% من ضوابط NCA CCC' in output
        for n in (1, 5, 6, 7, 8):
            assert next(line for line in lines if line.startswith(f'| {n} |')) in output
    assert len(calls) == 1


@pytest.mark.parametrize(('objective','target','matches'), [
    ('فرض MFA على الحسابات المميزة',
     'مقترح: ٩٠٪ من الحسابات المميزة ثبت تطبيق المصادقة متعددة العوامل عليها وفق تقرير التحقق', True),
    ('ضبط مراجعة IAM للحسابات المميزة',
     'مقترح: 90% من الحسابات المميزة مدرجة في سجل المراجعة', True),
    ('فرض MFA على الحسابات المميزة',
     'مقترح: 90% من الحسابات المميزة مدرجة في الجرد؛ ثبت فرض المصادقة متعددة العوامل وفق تقرير التحقق', False),
    ('فرض MFA على الحسابات المميزة',
     'مقترح: 90% من الحسابات المميزة ثبت تطبيق MFA عليها؛ الدليل: تقرير التحقق', True),
    ('فرض MFA على الحسابات المميزة',
     'مقترح: 90% من الحسابات المميزة ثبت تطبيق سياسة IAM عليها وفق سجل التحقق', False),
])
def test_access_measure_uses_outcome_named_by_the_objective(objective, target, matches):
    from release_engine_v3.pr146_objective_scope import _mfa_percentage_measures_enforcement

    assert _mfa_percentage_measures_enforcement(objective, target) is matches


@pytest.mark.parametrize('variant', ['recovered', 'wrong_id', 'unscoped', 'retry_spent'])
def test_dcc_objective_and_missing_measure_repair_is_bounded(
        contract_application, monkeypatch, variant):
    from release_engine_v3.pr146_objective_scope import objective_scope_prompt
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    sections = _contract_sections()
    lines = sections['vision'].replace(
        'متوسط MTTD للحوادث الحرجة ≤ 12 دقيقة', 'جاهزية مستدامة').splitlines()
    anchor = next(i for i, line in enumerate(lines) if line.startswith('| 8 |'))
    lines[anchor] = (
        '| 8 | مراجعة عقود الخدمات الحرجة غيم-73 | 90% من عقود الخدمات في سجل المراجعة '
        'لها توثيق مستقل لنتيجة المراجعة | مراقبة أثر الاعتماد على الموردين | 6 أشهر |')
    sections['vision'] = source = '\n'.join(lines)
    codes = provider_section_contract_defects('vision', source)
    assert set(codes) == {'so_required_family_missing:data_protection_dcc', 'so_target_without_scope'}
    scope = 'زمن كشف الحوادث الحرجة في سجل التنبيهات'
    data = {'scopes': [{'id': '3', 'scope': scope, 'proposed_measure': None}],
            'awareness': None,
            'data_protection': {'id': '9', 'objective': 'توسيع تغطية تصنيف البيانات الحساسة',
                                'target': 'مقترح: 95% من مجموعات البيانات الحساسة مصنفة في جرد الجهة',
                                'rationale': 'ربط سجلات التصنيف بمالكي البيانات الحساسة',
                                'timeframe': '6 أشهر'}}
    calls = []

    def first_reply(**kwargs):
        plan = kwargs['objective_scope']
        calls.append('plan')
        assert plan.proposal_ids == ('3',) and plan.dcc_id == '9'
        prompt = objective_scope_prompt(plan, 'غيم-73', ','.join(codes))
        assert '"id": "3", "action": "propose"' in prompt and 'لا تستخدم null' in prompt
        return json.dumps(data, ensure_ascii=False)

    def field_retry(prompt, **kwargs):
        calls.append('measure')
        assert kwargs['structured_objective_scope'] is True
        assert prompt.startswith('PR146_OBJECTIVE_MEASURE_RETRY\n')
        evidence = json.loads(prompt.split('REQUESTED_MEASURES_JSON:\n')[1].split('\n',1)[0])
        assert [r['id'] for r in evidence] == ['3']
        assert evidence[0]['scope'] == scope
        assert '6 خدمات' in prompt
        assert data['data_protection']['objective'] not in prompt
        return json.dumps({'scopes': [{
            'id': '9' if variant == 'wrong_id' else '3', 'scope': scope,
            'proposed_measure': ('12' if variant == 'unscoped' else
                                'متوسط زمن كشف الحوادث الحرجة لا يتجاوز 12 دقيقة وفق سجل التنبيهات'),
        }]}, ensure_ascii=False)

    monkeypatch.setattr(contract_application, 'ai_repair_strategy_section', first_reply)
    monkeypatch.setattr(contract_application, 'generate_ai_content', field_retry)
    context = _contract_context(challenges='سجل التشغيل يغطي 6 خدمات ضمن نطاق الفحص.')
    if variant == 'retry_spent':
        context['_pr146_objective_measure_retry_used'] = True
    if variant == 'recovered':
        result = _run_contract_synth(contract_application, 'vision', sections, context)
        assert result['rebuilt'] and not provider_section_contract_defects('vision', sections['vision'])
        assert data['data_protection']['objective'] in sections['vision']
        assert 'جاهزية مستدامة' in sections['vision'] and '12 دقيقة' in sections['vision']
        for line in lines:
            if line.startswith('| ') and not line.startswith('| 3 |'):
                assert line in sections['vision']
    else:
        with pytest.raises(contract_application.RepairError, match={
            'wrong_id': 'recovery_identity', 'unscoped': 'measure_unverifiable',
            'retry_spent': 'measure_null'}[variant]):
            _run_contract_synth(contract_application, 'vision', sections, context)
        assert sections['vision'] == source
    assert calls == (['plan'] if variant == 'retry_spent' else ['plan','measure'])


def test_shared_authoring_contract_plans_every_supported_type_without_changing_output_shape():
    from release_engine_v3.authored_document_contract import (
        DOCUMENT_TYPES, DOC_TYPE_PLANNING, authoring_instruction,
    )
    assert set(DOC_TYPE_PLANNING) == DOCUMENT_TYPES
    for kind, criteria in DOC_TYPE_PLANNING.items():
        for language, baseline in zip(('ar', 'en'), criteria):
            full = authoring_instruction(language, kind)
            partial = authoring_instruction(language, kind, partial=True)
            assert baseline in full and baseline not in partial
    assert 'لا تحوّل الوظائف إلى عناوين ثابتة' in authoring_instruction('ar', 'strategy')
    assert 'do not turn those functions into fixed headings' in authoring_instruction('en', 'procedure')


def test_document_plan_varies_with_evidence_scope_and_audience_without_changing_language_contract():
    from release_engine_v3.authored_document_contract import bilingual_prompt, document_case_plan

    base = {'purpose': 'إعادة الخدمة', 'scope': 'بوابة المستفيدين', 'audience': 'مدير التشغيل'}
    richer = {**base, 'evidence': 'DR-01', 'operating_context': 'فريق التشغيل ينفذ التحقق',
              'frameworks': ['NCA ECC']}
    base_plan = document_case_plan('procedure', base)['checks']
    case_plan = document_case_plan('procedure', richer)['checks']
    assert 'do_not_infer_evidence_or_current_results' in base_plan
    assert 'link_claims_to_examinable_evidence' not in base_plan
    assert set(case_plan) - set(base_plan) == {
        'link_claims_to_examinable_evidence', 'bind_roles_to_operating_context',
        'trace_applicable_framework_requirements'}
    assert document_case_plan('executive_summary', richer)['checks'] != case_plan
    for lang in ('ar', 'en'):
        prompt = bilingual_prompt(richer, 'procedure', lang)
        plan, user_data = prompt.split('CASE_PLAN_JSON:\n')[1].split('\nINPUT_CONTEXT_JSON:\n')
        assert json.loads(plan)['checks'] == case_plan
        assert json.loads(user_data)['audience'] == base['audience']


@pytest.mark.parametrize('compliance_rows', [2, 3])
def test_ten_row_scope_and_two_missing_outcomes_repaired_without_rewriting(
        contract_application, monkeypatch, compliance_rows):
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
    sections = _contract_sections()
    lines = sections['vision'].replace(
        'متوسط MTTD للحوادث الحرجة ≤ 12 دقيقة', '≤ 12 دقيقة').splitlines()
    def row(n, title, target):
        return f'| {n} | {title} | {target} | تحقق مستقل من نتيجة الضبط | 6 أشهر |'
    alterations = {
        4: row(4, 'رفع امتثال NCA CCC للخدمات السحابية',
               '85% من ضوابط NCA CCC المنطبقة لها دليل اختبار سحابي'),
        6: row(6, 'اختبار استعادة الخدمات الحرجة والنسخ الاحتياطي',
               'اختبار استعادة 5 خدمات وفق سجل اختبارات الاستمرارية'),
    }
    lines = [next((new for n, new in alterations.items() if line.startswith(f'| {n} |')), line)
             for line in lines]
    lines.extend([
        row(9, 'مراجعة أدلة استمرارية عقود الموردين',
            '90% من عقود الموردين الحرجة لها دليل مراجعة مستقل في السجل'),
        row(10, 'رفع امتثال NCA DCC للضوابط ذات الأولوية' if compliance_rows == 3
            else 'التحقق من أمان تكامل التطبيقات الحرجة',
            '82% من أنظمة النطاق لها دليل فحص موثق في سجل الاختبارات'),
    ])
    sections['vision'] = source = '\n'.join(lines)
    codes = provider_section_contract_defects('vision', source)
    assert set(codes) == {
        'so_required_family_missing:iam_pam_mfa', 'so_required_family_missing:awareness_training',
        'so_target_without_scope', 'so_duplicate_family:framework_compliance',
    }
    calls = []
    def provider(**kwargs):
        plan = kwargs['objective_scope']
        calls.append(plan)
        assert plan.scope_ids == ('3',)
        assert plan.compliance_ids == (('2', '4', '10') if compliance_rows == 3 else ('2', '4'))
        assert plan.awareness_id == '11' and plan.iam_id == '12'
        return json.dumps({
            'scopes': [{'id': '3', 'scope': 'متوسط زمن كشف الحوادث الحرجة في سجل التنبيهات',
                        'proposed_measure': None}],
            'awareness': {'id': '11', 'objective': 'رفع التوعية والتدريب ضد التصيد',
                          'target': 'مقترح: 90% من الموظفين المشمولين يبلغون محاكاة التصيد حسب سجل البلاغات',
                          'rationale': 'اختبار سرعة التعامل مع الرسائل المشتبه بها', 'timeframe': '6 أشهر'},
            'access_management': {
                'id': '12', 'objective': 'ضبط IAM والمصادقة متعددة العوامل للحسابات المميزة',
                'target': 'مقترح: 90% من الحسابات المميزة تجتاز اختبار فرض المصادقة متعددة العوامل وفق سجل التحقق',
                'rationale': 'التحقق من أثر ضوابط الوصول قبل إغلاق الاستثناءات',
                'timeframe': '6 أشهر',
            },
        }, ensure_ascii=False)
    monkeypatch.setattr(contract_application, 'ai_repair_strategy_section', provider)
    result = _run_contract_synth(contract_application, 'vision', sections, _contract_context())
    assert len(calls) == 1 and result['rebuilt'] and result['total_after'] == 13 - compliance_rows
    output = sections['vision']
    assert provider_section_contract_defects('vision', output) == []
    for n in (1, 5, 6, 7, 8, 9):
        assert next(line for line in lines if line.startswith(f'| {n} |')) in output
    for n in ('95%', '85%', '82%', '≤ 12 دقيقة'):
        assert n in output
