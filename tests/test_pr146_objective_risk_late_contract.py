"""Offline checks for objective prompt parity and value-free risk diagnostics."""
import json
import unittest

from release_engine_v3.pr146_objective_scope import (
    merge_objective_scope, objective_scope_prompt, plan_objective_scope,
)
from release_engine_v3.pr146_risk_control import (
    RiskControlError, append_control_evidence, missing_control_target,
)

OBJECTIVES = (
    '| # | الهدف الاستراتيجي | المستهدف القابل للقياس | المبرر | الإطار الزمني |\n'
    '|---|---|---|---|---|\n'
    '| 1 | اعتماد مراجعة النفاذ | 95% | حفظ سجل اعتماد المراجعة | 12 شهراً |\n'
    '| 2 | اعتماد خطة التعافي | مطابقة خمس خدمات في سجل اختبار الاستعادة | اختبار الخطة | 18 شهراً |\n'
)
SCOPE = 'جميع حسابات الموظفين النشطة'

RISK_ID = 'R-٤٢'
RISK = 'تعرض الملفات للتسرب'
TREATMENT = 'مراجعة تداول الملفات وإقرار ضوابط تبادلها قبل إتاحتها للفريق المعني'
OWNER = 'رئيس القسم'
FAMILY = 'حماية البيانات'
ACTION = 'تشفير تداول الملفات ومراجعة الاستثناءات قبل إتاحتها للفريق المعني'
EVIDENCE = 'محضر فحص تداول الملفات يبيّن مطابقة الإعدادات لخطة المعالجة'


def risk_fixture():
    source = (
        '### المخاطر الرئيسية\n\n'
        '| # | المخاطر | الاحتمالية | التأثير | خطة المعالجة | المالك |\n'
        '|---|---|---|---|---|---|\n'
    )
    source += ''.join(
        f'| {i} | خطر الخدمة {i} | متوسط | عالٍ | اختبار استعادة الخدمة وفق NCA DCC '
        f'مع توثيق أدلة النسخ الاحتياطي واعتماد مالك الخدمة ضمن خطة التعافي | مالك الخدمة {i} |\n'
        for i in range(1, 7)
    )
    source += f'| {RISK_ID} | {RISK} | متوسط | عالٍ | {TREATMENT} | {OWNER} |\n'
    target = missing_control_target(source, [
        'risk_missing_control_family', 'risk_missing_control_family_row:7',
    ])
    return source, target


def risk_reply(family=FAMILY, action=ACTION, evidence=EVIDENCE):
    return f'| {RISK_ID} | {RISK} | {family} | {action} | {evidence} |'


class ObjectiveRiskLateContracts(unittest.TestCase):
    def test_objective_prompt_keeps_target_and_documents_type_and_word_floor(self):
        plan = plan_objective_scope(OBJECTIVES, ['so_target_percent_only'], 1)
        self.assertEqual(plan.scope_ids, ('1',))
        prompt = objective_scope_prompt(plan, 'الأدلة تشمل جميع حسابات الموظفين النشطة', 'نطاق ناقص')
        self.assertIn('ما لا يقل عن 4 كلمات عربية', prompt)
        self.assertIn('كسلسلة JSON نصية', prompt)
        payload = {'scopes': [{'id': '1', 'scope': SCOPE}], 'awareness': None}
        self.assertEqual(merge_objective_scope(plan, json.dumps(payload)),
                         OBJECTIVES.replace('95% |', f'95% ({SCOPE}) |', 1))

    def test_objective_refusals_are_specific_and_do_not_echo_values(self):
        plan = plan_objective_scope(OBJECTIVES, ['so_target_percent_only'], 1)
        entry = {'id': '1', 'scope': SCOPE}
        for inputs, suffix in [
            ([{**entry, 'id': 1}], 'id_not_string'),
            ([{**entry, 'id': '2'}], 'id_not_requested'),
            ([entry, entry], 'id_duplicate'),
            ([{**entry, 'scope': SCOPE + '|'}], 'scope_text'),
            ([{**entry, 'scope': SCOPE + ' 123'}], 'scope_new_figure'),
            ([{**entry, 'scope': 'جميع حسابات الموظفين'}], 'scope_arabic_word_floor'),
        ]:
            with self.subTest(suffix=suffix), self.assertRaisesRegex(
                    ValueError, '^objective_scope_row_invalid:' + suffix + '$'):
                merge_objective_scope(plan, json.dumps({'scopes': inputs, 'awareness': None}))

    def test_risk_claims_are_append_only_with_narrow_refusal_codes(self):
        source, target = risk_fixture()
        self.assertEqual(target.facts[0], RISK_ID)
        self.assertEqual(append_control_evidence(source, target, risk_reply()),
                         source.replace(TREATMENT, f'{TREATMENT} — {FAMILY}: {ACTION}. دليل التحقق: {EVIDENCE}'))
        for changes, suffix in [
            ({'family': 'ضابط غير معروف'}, 'family_unrecognized'),
            ({'action': 'فحص تداول الملفات'}, 'action_not_substantive'),
            ({'action': 'اختبار صلاحيات الدخول وحصر سجلات البوابة واعتماد قائمة المستخدمين ومراجعتها'}, 'action_not_source_bound'),
            ({'evidence': 'سجل نتائج اختبار صلاحيات البوابة الإلكترونية'}, 'evidence_not_source_bound'),
            ({'evidence': 'تداول الملفات'}, 'evidence_not_substantive'),
            ({'evidence': 'تداول الملفات ومراجعة الاستثناءات'}, 'duplicated_material'),
        ]:
            with self.subTest(suffix=suffix), self.assertRaisesRegex(
                    RiskControlError, '^risk_control_evidence_incomplete:' + suffix + '$'):
                append_control_evidence(source, target, risk_reply(**changes))

    def test_incidental_monitoring_keyword_is_a_distinct_existing_binding_failure(self):
        source, target = risk_fixture()
        with self.assertRaisesRegex(RiskControlError, '^risk_control_family_binding_mismatch$'):
            append_control_evidence(source, target, risk_reply(evidence=EVIDENCE + ' ضمن مراقبة التنفيذ'))


def test_multirow_objectives_preserve_original_and_only_add_proposal_to_nonnumeric_row():
    from release_engine_v3.document_quality_spec import _so_target_has_scope
    source = OBJECTIVES + '| 3 | توحيد صلاحيات البوابة | جاهزية مستدامة | رفع جودة الإثبات | 6 أشهر |\n'
    plan = plan_objective_scope(source, ['so_target_percent_only', 'so_target_without_scope'], 1)
    assert plan.scope_ids == ('1', '3') and plan.proposal_ids == ('3',)
    numerical = {'id': '1', 'scope': SCOPE}
    qualitative = {'id': '3', 'scope': 'مراجعات صلاحيات مستخدمي البوابة الداخلية',
                   'proposed_measure': '90% من الصلاحيات يوثق اعتمادها'}
    reply = {'scopes': [numerical, qualitative], 'awareness': None}
    result = merge_objective_scope(plan, json.dumps(reply, ensure_ascii=False))
    assert '95% (' + SCOPE + ')' in result
    assert 'جاهزية مستدامة (مراجعات صلاحيات مستخدمي البوابة الداخلية)؛ مقياس قبول مقترح: 90%' in result
    assert source.splitlines()[3] in result
    assert not _so_target_has_scope('جاهزية مستدامة (مراجعات صلاحيات مستخدمي البوابة الداخلية)', '6 أشهر')
    for rows, code in (
            ([numerical, {k: v for k, v in qualitative.items() if k != 'proposed_measure'}], 'measure_missing'),
            ([numerical, {**qualitative, 'proposed_measure': None}], 'measure_null'),
            ([numerical, {**qualitative, 'proposed_measure': '0'}], 'measure_unverifiable'),
            ([numerical, {**qualitative, 'proposed_measure': 'معالجة حالات النفاذ'}], 'measure_unverifiable'),
            ([{**numerical, 'extra': '99%'}, qualitative], 'unknown_field')):
        with unittest.TestCase().assertRaisesRegex(ValueError, code):
            merge_objective_scope(plan, json.dumps({'scopes': rows, 'awareness': None}, ensure_ascii=False))


def test_uniform_nullable_and_unrequested_text_preserve_numeric_target():
    plan = plan_objective_scope(OBJECTIVES, ['so_target_percent_only'], 1)
    for choice in (None, '100% من الصلاحيات المعتمدة'):
        row = {'id': '1', 'scope': SCOPE, 'proposed_measure': choice}
        result = merge_objective_scope(plan, json.dumps({'scopes': [row], 'awareness': None}, ensure_ascii=False))
        assert result == OBJECTIVES.replace('95% |', f'95% ({SCOPE}) |', 1)
        assert '100%' not in result


def test_named_zero_measure_allowed_without_changing_original_target():
    source = OBJECTIVES + '| 3 | توحيد صلاحيات البوابة | جاهزية مستدامة | رفع جودة الإثبات | 6 أشهر |\n'
    plan = plan_objective_scope(source, ['so_target_percent_only', 'so_target_without_scope'], 1)
    result = merge_objective_scope(plan, json.dumps({'scopes': [
        {'id': '1', 'scope': SCOPE, 'proposed_measure': None},
        {'id': '3', 'scope': 'مراجعات صلاحيات مستخدمي البوابة الداخلية',
         'proposed_measure': '0 حالات منح صلاحية غير معتمدة'}], 'awareness': None}, ensure_ascii=False))
    assert 'مقياس قبول مقترح: 0 حالات منح صلاحية غير معتمدة' in result
    assert 'جاهزية مستدامة' in result and '6 أشهر' in result
