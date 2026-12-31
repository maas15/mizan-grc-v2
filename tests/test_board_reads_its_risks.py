"""The board paper and the strategy of 31 December, second reading. The rows
are the ones the model wrote on staging."""
import json

import pytest

from release_engine_v3 import board_summary as bs
from release_engine_v3 import gap_diagnosis as gd
from release_engine_v3 import written_strategy as ws

GAPS = '''### المخاطر الاستراتيجية
| # | مجال الخطر | الأثر على الأعمال | الالتزام التنظيمي المتأثر | الأولوية |
|---|---|---|---|---|
| 1 | الاستمرار في إرسال البيانات الصحية بقنوات غير مشفّرة | عقوبات | PDPL | حرجة — لا تحتمل التأجيل |
| 2 | إهمال طلبات حذف بيانات الطلاب | شكاوى | PDPL | حرجة — لا تحتمل التأجيل |
| 3 | غياب إجراءات الإبلاغ | مخالفة | PDPL | عالية |

### الخيارات أمام المجلس
| الخيار | النهج | المدة | مستوى الاستثمار | ما يترتب على اختياره |
|---|---|---|---|---|
| الأول: الامتثال الأساسي الطارئ | معالجة | 12 شهراً | 1 – 1.8 مليون ريال | أ |
| الثاني: التأسيس والامتثال المتسارع (الموصى به) | تأسيس | 24 شهراً | 2.5 – 3.5 مليون ريال | ب |
'''
ROAD = '''| # | المرحلة | النشاط | المالك التنفيذي | المدة | ما يراجعه المجلس |
|---|---|---|---|---|---|
| 1 | الأولى (0 – 6 أشهر) | تعيين مسؤول حماية البيانات DPO | رئيس الجامعة | الشهر 3 | عقود التعيين |
| 2 | الثانية (6 – 18 شهراً) | توثيق أغراض معالجة بيانات الطلاب وأسسها القانونية، وبناء آلية الموافقة عند التسجيل | مسؤول حماية البيانات DPO | الشهر 18 | سجل الموافقات المعتمد |
| 3 | الثالثة (18 – 24 شهراً) | توثيق إجراءات الكشف عن انتهاكات البيانات والإبلاغ عنها واختبارها | مسؤول حماية البيانات DPO | الشهر 21 | تقرير المحاكاة |'''
VISION = '''| # | الهدف الاستراتيجي | المستهدف | المبرر | الإطار الزمني |
|---|---|---|---|---|
| 1 | بناء آلية الموافقة | توثيق أغراض المعالجة | شرط | الشهر 18 |'''
KPIS = '''| # | المؤشر | الوضع الحالي | المستهدف بعد 12 شهراً | المستهدف بعد 24 شهراً | دورية الرفع |
|---|---|---|---|---|---|
| 1 | توافر إجراءات موثّقة للإبلاغ عن الانتهاكات | لا توجد | {} | {} | نصف سنوي |'''


def _paper(year='إجراءات موثّقة ومعتمدة من اللجنة', end='موثّقة ومُختبَرة'):
    return {'vision': VISION, 'pillars': '', 'gaps': GAPS, 'roadmap': ROAD,
            'kpis': KPIS.format(year, end), 'confidence': 'التوصية'}


def test_the_last_reading_sees_the_option_and_every_critical_risk():
    text = bs.align_prompt(_paper(), 'ar')
    assert 'الخيار الثاني: التأسيس والامتثال المتسارع، 24 شهراً، 2.5 – 3.5 مليون ريال' in text
    assert '1. الاستمرار في إرسال البيانات الصحية' in text
    assert '2. إهمال طلبات حذف بيانات الطلاب' in text and 'غياب إجراءات الإبلاغ' not in text
    bare = bs.align_prompt(dict(_paper(), gaps=''), 'ar')
    assert 'مخاطر القسم 3 الحرجة' not in bare and '{told}' not in text + bare


def test_it_sees_them_in_english():
    gaps = ('| 1 | Unencrypted email | fines | PDPL | Critical |\n\n'
            '| Option | Approach | Duration | Investment | Outcome |\n|---|---|---|---|---|\n'
            '| Two: Build and comply (recommended) | x | 24 months | SAR 2.5m | y |')
    text = bs.align_prompt(dict(_paper(), gaps=gaps), 'en')
    assert 'Option Two: Build and comply, 24 months, SAR 2.5m' in text
    assert '1. Unencrypted email' in text


@pytest.mark.parametrize('was,now', [
    ('هو الخيار الثاني — التحوّل المرحلي المُدار خلال 24 شهراً باستثمار 3 ملايين — وقد',
     'هو الخيار الثاني — التأسيس والامتثال المتسارع خلال 24 شهراً باستثمار 3 ملايين — وقد'),
    ('اعتماد الخيار الثاني — التحوّل المرحلي، فوراً', 'اعتماد الخيار الثاني — التأسيس والامتثال المتسارع، فوراً'),
    ('الخيار الثاني — لأنه يعالج الفجوات، ويناسب', None),
    ('الخيار الثاني — وهو الأنسب للجامعة — يعالج', None),
    ('الخيار الثاني — التأسيس والامتثال المتسارع خلال 24 شهراً', None)])
def test_the_name_after_a_dash(was, now):
    assert bs.one_option(dict(_paper(), confidence=was))['confidence'] == (now or was)


ANSWER = ('| 1 | {} | 2 | {} | مسؤول حماية البيانات DPO | 18 | {} |\n\n'
          '| رقم المؤشر | رقم النشاط |\n|---|---|\n| 1 | 3 |')


def _through(paper, answer):
    out, link = bs.covered(paper, answer, 'ar')
    return bs.on_the_day(out, link, 'ar')


def test_twelve_months_do_not_show_the_work_of_month_21():
    done = ANSWER.format('2', '-', '-')
    for answer in (done, done.replace('| 1 | 3 |', '| 1 | 2 و3 |')):
        assert '| لم يحن موعده: يكتمل في الشهر 21 |' in _through(_paper(), answer)['kpis']
    for year, end in (('خط أساس مقاس: بدء التوثيق', '100%'), ('40% من الوحدات', '100% من الوحدات')):
        assert f'| {year} |' in _through(_paper(year, end), done)['kpis']
    assert '| لم يحن موعده' in _through(_paper('100%', '100% مع سجل'), done)['kpis']


def test_work_that_is_there_is_not_added_in_other_words():
    twin = 'توثيق أغراض المعالجة والأسس القانونية لعمليات جمع البيانات'
    for review in ('سجل الموافقات المعتمد', 'تقرير آخر'):
        out = _through(_paper(), ANSWER.format('0', twin, review))
        assert out['roadmap'] == ROAD and out['vision'] == VISION
    other = _through(_paper(), ANSWER.format('0', 'تفعيل قناة نقل مشفرة لكشوف الدرجات', 'تقرير القناة'))
    assert 'تفعيل قناة نقل مشفرة' in other['roadmap']


def test_the_months_of_another_work_stay():
    head = '| # | المبادرة | الوصف | المخرج |\n|---|---|---|---|\n'
    road = ('### المرحلة 1: البناء (الأشهر 1-14)\n| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n'
            '|---|---|---|---|---|\n| 1 | برنامج تدريبي لأصحاب العمليات | مدير | الأشهر 10-14 | ت |')
    row = '| 1 | برنامج تدريبي لأصحاب العمليات | تدريب {} الأشهر 4-6 | سجلات |'
    theirs = head + row.format('وفق نتائج تحليل الأثر على الأعمال المُعدّ في')
    assert ws.same_months({'pillars': theirs, 'roadmap': road})['pillars'] == theirs
    own = ws.same_months({'pillars': head + row.format('الفرق خلال'), 'roadmap': road})['pillars']
    assert 'الأشهر 10-14' in own and '4-6' not in own


@pytest.mark.parametrize('measure,months', [
    ('عدد مراجعات الإدارة المنعقدة سنوياً: لا تقل عن مرتين', '8-14'),
    ('عدد التمارين السنوية: تمرينان', '8-14'), ('Reviews held per year: two', '8-14'),
    ('نسبة الفروع المبلّغة: 100%', '8-10')])
def test_two_reviews_a_year_are_half_a_year_apart(measure, months):
    gap = {'months': '8-10', 'measure': measure}
    gd._room_for_two(gap)
    assert gap['months'] == months
