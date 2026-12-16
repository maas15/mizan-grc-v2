"""Regression for three simultaneous objective defects observed in staging."""

import json

import pytest

from tests.test_pr146_arabic_source_preservation import (
    _contract_context, _contract_sections, _run_contract_synth, contract_application,
)


@pytest.mark.parametrize('invalid_slot', [None, 'compliance', 'unscoped', 'wrong_id'])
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
        return json.dumps({
            'scopes': [{'id': '3', 'scope': 'متوسط زمن كشف الحوادث الحرجة في سجل التنبيهات',
                        'proposed_measure': None}],
            'awareness': None,
            'access_management': {
                'id': '4' if invalid_slot == 'wrong_id' else '9',
                'objective': ('رفع امتثال NCA CCC بأدلة IAM' if invalid_slot == 'compliance'
                              else 'ضبط IAM والمصادقة متعددة العوامل للحسابات المميزة'),
                'target': ('90%' if invalid_slot == 'unscoped' else
                           'مقترح: 90% من حسابات المستأجر السحابي المميزة تجتاز اختبار المصادقة في سجل الوصول'),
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
