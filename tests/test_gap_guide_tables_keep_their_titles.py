import professional_strategy_render as psr

_GAPS = ('## 4. تحليل الفجوات\n\n'
         '| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
         '| 1 | ضعف التصنيف | و | متوسطة | مفتوحة |\n\n'
         '#### دليل تطبيق الفجوة 1: ضعف التصنيف\n'
         '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n|---|---|---|---|---|\n'
         '| 1 | جرد | مدير حماية البيانات | 6 أشهر | سجل |\n\n'
         '#### دليل تطبيق الفجوة 2: ضعف التشفير\n'
         '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n|---|---|---|---|---|\n'
         '| 1 | تشفير | مدير حماية البيانات | 6 أشهر | ضوابط |\n')


def test_each_action_table_carries_the_heading_that_introduces_it():
    tables = psr.normalize_gap_tables(_GAPS, 'ar')
    assert [t['schema'] for t in tables] == ['gap_main', 'gap_action', 'gap_action']
    assert tables[1]['title'] == 'دليل تطبيق الفجوة 1: ضعف التصنيف'
    assert tables[2]['title'] == 'دليل تطبيق الفجوة 2: ضعف التشفير'
    assert not tables[0].get('title')


def test_tables_without_a_guide_heading_are_unchanged():
    text = ('| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n|---|---|---|---|---|\n'
            '| 1 | أ | ب | ج | د |\n')
    tables = psr.normalize_gap_tables(text, 'ar')
    assert len(tables) == 1 and not tables[0].get('title')


def test_english_guide_heading_is_kept():
    text = ('### Implementation Guide — Gap 1: No AI office\n'
            '| Step | Action | Owner | Timeframe | Output |\n|---|---|---|---|---|\n'
            '| 1 | a | b | c | d |\n')
    assert psr.normalize_gap_tables(text, 'en')[0]['title'].startswith(
        'Implementation Guide')
