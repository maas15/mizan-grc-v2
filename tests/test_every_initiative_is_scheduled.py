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
