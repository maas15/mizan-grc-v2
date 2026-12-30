"""An initiative that no roadmap activity carries out gets a row of its own."""
from release_engine_v3 import written_strategy as ws

SECTIONS = {
    'pillars': '### الركيزة 1: الحوكمة\n\n| # | المبادرة | الوصف | المخرج المتوقع |\n'
               '|---|---|---|---|\n| 1 | إنشاء إدارة الامتثال | و | م |\n'
               '| 2 | إعداد سياسة الجودة | و | م |\n',
    'roadmap': '## 5. خارطة الطريق\n\n### المرحلة 1: التأسيس\n\n'
               '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
               '| 1 | تعيين مدير الامتثال | الإدارة | الأشهر 1-3 | قرار |\n\n'
               '### المرحلة 2: البناء\n\nنص.\n\n'
               '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
               '| 1 | خطة الاستمرارية | المدير | الأشهر 7-9 | خطة |\n'}


def test_the_missing_initiative_joins_its_phase():
    assert 'إعداد سياسة الجودة' in ws.schedule_prompt(SECTIONS, 'ar')
    out = ws.schedule(SECTIONS, '| رقم المبادرة | رقم المرحلة | المسؤول | الأشهر | المخرج |\n'
                      '|---|---|---|---|---|\n| ٢ | 1 | مدير الامتثال | ٣–٤ | سياسة معتمدة |', 'ar')
    assert out['roadmap'] == SECTIONS['roadmap'].replace(
        '| قرار |\n', '| قرار |\n| 2 | إعداد سياسة الجودة | مدير الامتثال | الأشهر 3-4 '
        '| سياسة معتمدة |\n')
    assert out['pillars'] == SECTIONS['pillars']


def test_nothing_else_is_added():
    for answer in ('لا يوجد', '', '| 9 | 1 | م | 3-4 | مخرج |', '| 2 | 5 | م | 3-4 | مخرج |',
                   '| 2 | 1 | م | 20-30 | مخرج |', '| 2 | 1 | — | 3-4 | مخرج |',
                   '| 2 | 1 | م | لاحقاً | مخرج |'):
        assert ws.schedule(SECTIONS, answer, 'ar') == SECTIONS, answer


def test_a_phase_lasts_as_long_as_its_work():
    body = SECTIONS['roadmap'].replace('التأسيس', 'التأسيس (الأشهر 1-2)').replace(
        'البناء', 'البناء (الأشهر 6-12)')
    out = ws.fit_phases({'roadmap': body})['roadmap']
    assert out == body.replace('(الأشهر 1-2)', '(الأشهر 1-3)')
    assert ws.fit_phases({'roadmap': 'نص'})['roadmap'] == 'نص'


def test_the_main_work_of_a_gap_is_an_initiative():
    sections = dict(SECTIONS, gaps='| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
                    '| 1 | غياب الإدارة | و | حرجة | مفتوحة |\n| 2 | غياب خطة الاستمرارية | و | عالية | مفتوحة |\n')
    assert ws.trace_lists(sections)['gaps'] == ['غياب الإدارة', 'غياب خطة الاستمرارية']
    row = '| 2 | 1 | إعداد خطة الاستمرارية | توثيق البدائل | خطة معتمدة | 2 |'
    out = ws.schedule(sections, 'لا يوجد\n\n' + row, 'ar')
    assert out['roadmap'] == sections['roadmap']
    assert out['pillars'] == sections['pillars'] + (
        '| 3 | إعداد خطة الاستمرارية | معالجة الفجوة 2: توثيق البدائل | خطة معتمدة |\n')
    for bad in (row.replace('| 2 | 1', '| 7 | 1'), row.replace('| 2 | 1', '| 2 | 4'),
                row.replace('إعداد خطة الاستمرارية', 'إعداد سياسة الجودة')):
        assert ws.schedule(sections, bad, 'ar') == sections


def _roadmap(first, second):
    head = '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
    return {'roadmap': f'### المرحلة 1: أ\n\n{head}{first}\n### المرحلة 2: ب\n\n{head}{second}'}


def test_the_same_work_in_two_phases_is_one_row():
    a, z = '| 1 | عمل أول | م | الأشهر 4-9 | و |\n', '| 9 | عمل أخير | م | الأشهر 18-20 | و |\n'
    out = ws.one_row(_roadmap(
        a + '| 2 | إعداد خطة التعافي — الفجوة 6 | م | الأشهر 13-17 (يمتد إلى المرحلة 2) | مسودة |\n',
        '| 1 | استكمال خطة التعافي واختبارها بتمرينين — الفجوة 6 | م | الأشهر 13-17 | خطة مختبرة |\n' + z))
    assert out == _roadmap(a, '| 1 | إعداد خطة التعافي واختبارها بتمرينين — الفجوة 6 | م '
                           '| الأشهر 13-17 | مسودة، خطة مختبرة |\n' + z.replace('9 |', '2 |', 1))
    # work that began beside the rest of the first phase stays there
    out = ws.one_row(_roadmap(
        a + '| 2 | توسيع النظام القائم — الفجوة 5 | م | الأشهر 4-7 | هيكل |\n',
        '| 1 | استكمال توسيع النظام — الفجوة 5 | م | الأشهر 4-7 | نظام |\n' + z))
    assert out == _roadmap(
        a + '| 2 | توسيع النظام القائم — الفجوة 5 | م | الأشهر 4-7 | هيكل، نظام |\n',
        z.replace('9 |', '1 |', 1))
    # a later test of the same gap is other work
    two = _roadmap(a, '| 1 | إعادة اختبار الخطة — الفجوة 1 | م | الأشهر 18-19 | و |\n')
    assert ws.one_row(two) == two
