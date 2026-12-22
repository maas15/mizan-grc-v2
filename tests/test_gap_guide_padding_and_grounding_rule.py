import professional_strategy_render as psr


def _spec(action, owner='مدير حماية البيانات'):
    return {'schema': 'gap_action',
            'header': list(psr.SCHEMA_GAP_ACTION_AR),
            'rows': [['1', action, owner, '6-12 شهراً', 'إغلاق الفجوة']]}


def test_added_steps_name_the_guide_own_action_and_owner():
    a = psr.ensure_gap_action_table_min_rows(_spec('تفعيل DLP'), 'ar')
    b = psr.ensure_gap_action_table_min_rows(
        _spec('تطبيق التشفير وإدارة المفاتيح'), 'ar')
    assert len(a['rows']) >= 3 and len(b['rows']) >= 3
    assert 'تفعيل DLP' in a['rows'][1][1] and 'تفعيل DLP' in a['rows'][2][1]
    assert a['rows'][1][2] == 'مدير حماية البيانات'
    # two guides no longer share identical filler steps
    assert a['rows'][1][1] != b['rows'][1][1]
    assert a['rows'][2][1] != b['rows'][2][1]


def test_guide_without_a_first_action_keeps_the_generic_steps():
    out = psr.ensure_gap_action_table_min_rows(
        {'schema': 'gap_action', 'header': list(psr.SCHEMA_GAP_ACTION_AR),
         'rows': []}, 'ar')
    assert len(out['rows']) >= 3
    assert all('«' not in r[1] for r in out['rows'])


def test_complete_guides_are_not_touched():
    spec = _spec('أ')
    spec['rows'] += [['2', 'ب', 'م', 'ز', 'ن'], ['3', 'ج', 'م', 'ز', 'ن']]
    assert psr.ensure_gap_action_table_min_rows(spec, 'ar') is spec


def test_grounding_rule_text_forbids_unprovided_registers_and_counts():
    import re
    src = open('app.py', encoding='utf-8').read()
    assert 'system_prompt += GROUNDING_RULE_AR if lang_key' in src
    m = re.search(r'GROUNDING_RULE_EN = \((.*?)\n\)\n', src, re.S)
    assert m and 'NEVER cite a register' in m.group(1)
    m = re.search(r'GROUNDING_RULE_AR = \((.*?)\n\)\n', src, re.S)
    assert m and 'الطلب هو المصدر الوحيد' in m.group(1)
