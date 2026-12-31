"""What a strategy and a board paper of 31 December still got wrong on staging.
The rows are the ones the model wrote."""
import json

import pytest

from release_engine_v3 import board_summary as bs
from release_engine_v3 import gap_diagnosis as gd
from release_engine_v3 import written_strategy as ws

HEAD = '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
BIA = ('| 3 | إجراء تحليل الأثر على الأعمال (BIA) لجميع فروع البيع وفق ISO 22301:2019 (الفجوة 4) — '
       'يُسند إلى مدير استمرارية الأعمال بعد شغل المنصب | مدير استمرارية الأعمال | الأشهر 3-5 | تقرير |')
PLAN = ('| 4 | بناء خطة استمرارية الأعمال للمستودع المركزي وتفعيلها (الفجوة 3) — يبدأ بعد اعتماد نتائج BIA '
        '| مدير استمرارية الأعمال | الأشهر {} | خطة |')
DR = ('| 5 | توثيق إجراءات التعافي من الكوارث واختبارها بعد الانتهاء من BIA وخطة المستودع (الفجوة 6) '
      '| مدير استمرارية الأعمال | الأشهر {} | إجراءات |')


@pytest.mark.parametrize('activity,gaps', [
    ('تطبيق منهجية (الفجوة 5) — يبدأ بعد تأسيس إدارة الامتثال', ['5']),
    ('بناء — يعالج الفجوة 3', ['3']), ('Build the plan (Gap 3)', ['3']),
    ('إعادة اختبار الإجراءات (الفجوة 6)', []),
    ('تدريب الملاك بعد تعيينهم (الفجوة 6)', [])])
def test_a_gap_in_brackets_is_the_gap_it_closes(activity, gaps):
    assert ws._closed(activity) == gaps


def test_the_dates_of_such_a_row_are_the_agreed_ones():
    prompt = '- الفجوة 3 (خطة): بناؤها — الأشهر 6-11\n- الفجوة 4 (أثر): تحليله — الأشهر 3-5\n'
    out = ws.on_time({'roadmap': HEAD + BIA + '\n' + PLAN.format('3-8')}, prompt)['roadmap']
    assert '| الأشهر 6-11 |' in out and '| الأشهر 3-5 |' in out


def test_a_row_does_not_come_after_what_is_not_ready():
    road = HEAD + '\n'.join((BIA, PLAN.format('6-8'), DR.format('6-11')))
    out = ws.after_what_is_ready({'roadmap': road})['roadmap'].split('\n')
    assert 'يبدأ بعد اعتماد نتائج BIA' in out[3]
    assert 'واختبارها (الفجوة 6) |' in out[4]
    kept = {'roadmap': HEAD + '\n'.join((BIA, PLAN.format('6-8'), DR.format('9-11')))}
    assert ws.after_what_is_ready(kept) == kept
    early = ws.after_what_is_ready({'roadmap': HEAD + BIA + '\n' + PLAN.format('3-8')})
    assert 'يبدأ بعد' not in early['roadmap'] and '(الفجوة 3) |' in early['roadmap']


def test_the_team_is_trained_before_the_audit():
    audit = '| 3 | تشغيل دورة المراجعة الداخلية الكاملة وفق ISO 9001:2015 | مدير | الأشهر 18-20 | ت |'
    train = '| 7 | تدريب فريق الامتثال على تنفيذ المراجعات الداخلية | مدير | الأشهر {} | س |'
    out = ws.taught_first({'roadmap': HEAD + audit + '\n' + train.format('21-24')})['roadmap']
    assert '| الأشهر 14-17 |' in out and '| الأشهر 18-20 |' in out
    for ok in (HEAD + audit + '\n' + train.format('12-14'), HEAD + train.format('21-24')):
        assert ws.taught_first({'roadmap': ok}) == {'roadmap': ok}


def test_an_owner_is_found_when_the_gap_is_in_brackets():
    s = {'vision': '| 1 | تطبيق | نسبة | يُغلق الفجوة 1 | 6 |', 'pillars': '',
         'gaps': '| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
                 '| 1 | تكرار الشكاوى | و | عالية | مفتوحة |',
         'roadmap': HEAD + '| 1 | تطبيق منهجية (الفجوة 1) | مدير الامتثال | الأشهر 3-6 | م |',
         'kpis': '| # | وصف المؤشر | النوع | المستهدف | المالك |\n|---|---|---|---|---|\n'
                 '| 1 | نسبة الشكاوى | لاحق | 15% | مدير الجودة |'}
    assert '| 15% | مدير الامتثال |' in ws.owners_exist(s)['kpis']


def test_an_agreed_indicator_is_missed():
    plan = ('- الفجوة 1 (ا): ب — الأشهر 1-3 — المؤشر والمستهدف: نسبة كذا: 90%\n'
            '- الفجوة 2 (ج): د — الأشهر 1-3 — المؤشر والمستهدف: نسبة كذا: 85%\n')
    kpis = '| # | وصف المؤشر | المستهدف |\n|---|---|---|\n| 1 | نسبة كذا | 90% |\n'
    assert ws.unmeasured({'kpis': kpis}, plan) == 1
    assert ws.unmeasured({'kpis': kpis + '| 2 | نسبة أخرى | 85% |'}, plan) == 0
    assert ws.unmeasured({'kpis': kpis}, '') == 0


def test_a_plan_waits_for_the_manager_and_the_analysis():
    rows = [('شغور منصب مدير الاستمرارية', 'تعيين مدير استمرارية الأعمال', '1-2', 0),
            ('انعدام خطة بديلة لتعطل المستودع', 'بناء خطة على نتائج تحليل الأثر واختبارها', '3-8', 1),
            ('غياب تحليل الأثر على الأعمال للفروع', 'إجراء تحليل الأثر للفروع', '3-5', 1),
            ('غياب تدريب موظفي الفروع', 'تدريب الموظفين على العمل', '9-12', 2)]
    got = gd.parse(json.dumps([{
        'name': n, 'description': 'وصف كافٍ لهذه الفجوة وأثرها', 'priority': 'high',
        'action': a, 'months': m, 'after': f} for n, a, m, f in rows], ensure_ascii=False))
    assert [g['months'] for g in got] == ['1-2', '6-11', '3-5', '12-15']


OPTIONS = ('| الأول: الامتثال الطارئ | ن | 9 | 1 | و |\n'
           '| الثاني: التأسيس التدريجي المتوازن *(الموصى به)* | ن | 24 | 2 | و |')


@pytest.mark.parametrize('was,now', [
    ('هو **الخيار الثاني: المعالجة المتسلسلة المُدارة**، إذ', 'هو **الخيار الثاني: التأسيس التدريجي المتوازن**، إذ'),
    ('الخيار الثاني «المعالجة المتسلسلة» أولى', 'الخيار الثاني «التأسيس التدريجي المتوازن» أولى'),
    ('**الخيار الثاني:** المعالجة المتسلسلة، إذ', '**الخيار الثاني:** التأسيس التدريجي المتوازن، إذ'),
    ('**الخيار الثاني: التأسيس التدريجي المتوازن** باستثمار', '**الخيار الثاني: التأسيس التدريجي المتوازن** باستثمار'),
    ('الخيار الثاني: التوازن بين السرعة والكلفة وقدرة الجامعة، لذا',
     'الخيار الثاني: التوازن بين السرعة والكلفة وقدرة الجامعة، لذا'),
    ('الخيار الثاني هو الأنسب، لأن', 'الخيار الثاني هو الأنسب، لأن'),
    ('الخيار الأول: الامتثال الطارئ، ثم', 'الخيار الأول: الامتثال الطارئ، ثم')])
def test_the_option_is_named_as_in_the_table(was, now):
    assert bs.one_option({'gaps': OPTIONS, 'confidence': was})['confidence'] == now


def _paper():
    return {
        'vision': '| # | الهدف | المستهدف | المبرر | الإطار الزمني |\n|---|---|---|---|---|\n'
                  '| 1 | إنشاء المكتب وتعيين أمناء البيانات | كاملاً | م | الشهر الثالث |\n'
                  '| 2 | إيقاف إرسال البيانات دون تشفير نهائياً | صفر | م | الشهر التاسع |',
        'roadmap': '| # | المرحلة | النشاط | المالك | المدة | ما يراجعه المجلس |\n|---|---|---|---|---|---|\n'
                   '| 1 | الأولى (0 — 6 أشهر) | تعيين مدير البيانات | الإدارة التنفيذية | الشهر الثالث | قرار |\n'
                   '| 2 | الثانية (6 — 18 شهراً) | تعيين أمناء البيانات | مدير البيانات | الشهر الحادي عشر | قائمة |\n'
                   '| 3 | الثانية (6 — 18 شهراً) | إجراء الإبلاغ | مدير البيانات | الشهر الخامس عشر | إجراء |',
        'kpis': '| # | المؤشر | الوضع | بعد 12 | بعد 24 | الدورية |\n|---|---|---|---|---|---|\n'
                '| 1 | الإجراء | لا يوجد | إجراء مُعتمَد بحلول الشهر الخامس عشر | معتمد | سنوية |\n'
                '| 2 | التشفير | غير مقاس | صفر % | صفر % | شهرية |'}


COVER = ('| 1 | 2 | - | - | - | - | - |\n'
         # the model put month 9 into phase 1
         '| 2 | 0 | 1 | تطبيق ضوابط التشفير على البريد | مدير البيانات | 9 | تقرير التشفير |')


def test_an_objective_without_work_gets_an_activity():
    out, link = bs.covered(_paper(), COVER, 'ar')
    rows = out['roadmap'].split('\n')
    assert rows[3].startswith('| 2 | الثانية (6 — 18 شهراً) | تطبيق ضوابط التشفير على البريد | مدير البيانات | الشهر 9 |')
    assert [r.split('|')[1].strip() for r in rows[2:]] == ['1', '2', '3', '4']
    assert link == {1: 3, 2: 2}
    done = bs.on_the_day(out, link, 'ar')
    assert '| م | الشهر 11 |' in done['vision'] and '| الشهر التاسع |' in done['vision']
    assert '| لم يحن موعده: يكتمل في الشهر 15 | معتمد |' in done['kpis']
    assert '| صفر % | صفر % |' in done['kpis']


@pytest.mark.parametrize('answer', [
    'no', '| 2 | 0 | 2 | تطبيق ضوابط التشفير | مدير التشفير الجديد | 9 | تقرير |',
    '| 2 | 0 | 9 | تطبيق ضوابط التشفير | مدير البيانات | 29 | تقرير |', '| 7 | 1 | - | - | - | - | - |'])
def test_an_unusable_answer_changes_nothing(answer):
    assert bs.covered(_paper(), answer, 'ar') == (_paper(), {})


def test_months_in_words():
    assert ws.months_in('الشهر الرابع والعشرون') == [24]
    assert ws.months_in('الشهر الحادي والعشرين') == [21]
    assert ws.months_in('Month 12, month 3') == [12, 3]
