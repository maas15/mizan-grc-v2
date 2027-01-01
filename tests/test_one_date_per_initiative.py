"""The reading of 1 January, second round: rows as the model wrote them."""
import pytest

from release_engine_v3 import board_summary as bs
from release_engine_v3 import gap_diagnosis as gd
from release_engine_v3 import written_strategy as ws

HEAD = '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
TEAM = 'تأهيل فريق إدارة المخاطر المؤسسية على إدارة مخاطر سلسلة التوريد في قطاع التصنيع — معالجة الفجوة 2'
TOP = 'بناء وعي الإدارة العليا بدورها في مراجعة المخاطر الاستباقية — معالجة الفجوة 4'
ERM = 'تفعيل نظام إدارة مخاطر مؤسسية (ERM Software) مركزي وتحديث سجل المخاطر فيه — معالجة الفجوة 3'
REPORT = 'بناء نموذج تقرير مخاطر دوري آلي ورفعه للإدارة العليا — معالجة الفجوة 4'
PLAN = {
    'pillars': '### الركيزة 3: الكوادر\n| # | المبادرة | الوصف | المخرج المتوقع |\n|---|---|---|---|\n'
               f'| 1 | {TEAM} | تدريب المدير والمحللين على أساليب التقييم | الفريق مؤهل خلال الشهر 8 |\n'
               f'| 2 | {TOP} | ورشة توجيهية للإدارة العليا | ورشة موثقة |\n'
               f'| 3 | {ERM} | اختيار حل وترحيل السجل إليه | سجل جاهز للاستخدام خلال الشهر 6 |\n'
               f'| 4 | {REPORT} | نموذج ربع سنوي | أول تقرير خلال الشهر 7، وجلسات منتظمة من الشهر 7 إلى 16 |',
    'roadmap': '### المرحلة 1: التأسيس (الأشهر 1-8)\n' + HEAD +
               '| 1 | إنشاء إدارة المخاطر وتعيين المدير — يُغلق الفجوة 1 | الإدارة | الأشهر 1-3 | هيكل |\n'
               '| 2 | إجراء تقييم مخاطر سلسلة التوريد، وتنفيذ عملية تأهيل موردين بديلين — يُغلق الفجوة 2 | CRO | الأشهر 4-8 | موردان |\n\n'
               '### المرحلة 2: البناء (الأشهر 7-16)\n' + HEAD +
               '| 1 | بناء نموذج تقرير مخاطر دوري وإعداد الجلسة الأولى مع الإدارة العليا — يُغلق الفجوة 4 | CRO | الأشهر 7-16 | محاضر |\n'
               f'| 2 | {ERM} | CRO | الأشهر 8-11 | نظام |\n'
               f'| 3 | {REPORT} | CRO | الأشهر 8-11 | نموذج |\n'
               f'| 4 | {TEAM} | CRO | الأشهر 9-12 | محاضر |\n\n'
               '### المرحلة 3: التحسين (الأشهر 13-24)\n' + HEAD +
               '| 1 | مراجعة سنوية | CRO | الأشهر 13-15 | تقرير |\n'
               f'| 2 | {TOP} | CRO | الأشهر 17-19 | محاضر |'}


def test_training_named_with_its_gap_comes_in_time():
    road = ws.in_its_phase(ws.taught_in_time(PLAN))['roadmap']
    one, two, three = road.split('### ')[1:]
    assert f'| {TEAM} | CRO | الأشهر 4-5 |' in one
    assert f'| {TOP} | CRO | الأشهر 7-8 |' in two and TOP not in three


def test_an_initiative_has_the_date_of_its_row():
    lines = ws.same_months(ws.taught_in_time(PLAN))['pillars'].split('\n')
    assert 'الفريق مؤهل خلال الشهر 5 |' in lines[3]
    assert 'سجل جاهز للاستخدام خلال الشهر 11 |' in lines[5]
    # several dates are not one promise
    assert lines[6].endswith('أول تقرير خلال الشهر 7، وجلسات منتظمة من الشهر 7 إلى 16 |')


@pytest.mark.parametrize('measure,months,now', [
    ('نسبة وحدات التصنيع المطبقة للمنهجية الموحدة: 100%', '4-7', '4-9'),
    ('نسبة وحدات الإنتاج التي أكملت التقييم: 80%', '8-13', '8-13'),
    ('Share of business units that apply the method: 90%', '22-23', '19-24'),
    ('نسبة المناصب المشغولة: 100%', '1-3', '1-3')])
def test_use_in_every_unit_takes_longer_than_approval(measure, months, now):
    gap = {'measure': measure, 'months': months}
    gd._room_for_two(gap)
    assert gap['months'] == now


def test_reports_until_month_24_are_not_due_in_18():
    row = '| # | الهدف | المستهدف | المبرر | الإطار |\n|---|---|---|---|---|\n| 5 | تفعيل التقارير | {} | م | الشهر 18 |'
    road = ('| # | المرحلة | النشاط | المالك | المدة | المراجعة |\n|---|---|---|---|---|---|\n'
            '| 1 | الثانية | تصميم القالب | مدير المخاطر | الشهر 18 | قالب |')
    for said, due in (('أربعة تقارير خلال الشهر الثاني عشر إلى الرابع والعشرين', 24),
                      ('أربعة تقارير من الشهر 12 إلى 24', 24),
                      ('رفع أول تقريرين رسميين إلى المجلس بحلول الشهر الرابع والعشرين', 24),
                      ('رفع أربعة تقارير إلى المجلس خلال الشهر السادس', 18),
                      ('رفع النسبة إلى 20% في الشهر 9', 18)):
        out = bs.on_the_day({'vision': row.format(said), 'roadmap': road, 'kpis': ''}, {5: 1}, 'ar')
        assert out['vision'].endswith(f'| الشهر {due} |'), said
