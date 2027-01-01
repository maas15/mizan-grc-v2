"""The reading of 1 January: rows as the model wrote them."""
import pytest

from release_engine_v3 import board_summary as bs
from release_engine_v3 import gap_diagnosis as gd
from release_engine_v3 import written_strategy as ws

HEAD = '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
PLAN = {
    'pillars': '### الركيزة 3: الكوادر\n| # | المبادرة | الوصف | المخرج المتوقع |\n|---|---|---|---|\n'
               '| 1 | برنامج تأهيل ملاك المخاطر في وحدات الإنتاج | معالجة الفجوة 6 والفجوة 4: تدريب الملاك على المنهجية | شهادات |\n'
               '| 2 | تدريب مسؤولي التوريد على تقييم مخاطر التركز وتأهيل الموردين | معالجة الفجوة 2: تزويدهم بالأدوات | سجل |\n'
               '| 3 | تدريب المراجعين على السياسة | معالجة الفجوة 1: تدريب | سجل |',
    'roadmap': '### المرحلة 1: التأسيس (الأشهر 1-7)\n' + HEAD +
               '| 1 | إنشاء إدارة المخاطر: تعيين المدير وتطبيق الهيكل بما يُغلق الفجوة 1 | الإدارة | الأشهر 1-3 | هيكل |\n'
               '| 2 | تقييم مخاطر سلسلة التوريد وتأهيل موردين بديلين، مما يُغلق الفجوة 2 | CRO | الأشهر 4-7 (يمتد إلى المرحلة 2) | موردان |\n\n'
               '### المرحلة 2: البناء (الأشهر 8-12)\n' + HEAD +
               '| 1 | اعتماد منهجية موحدة وتطبيقها على جميع الوحدات، مما يُغلق الفجوة 6 | CRO | الأشهر 8-12 | منهجية |\n\n'
               '### المرحلة 3: التحسين (الأشهر 13-24)\n' + HEAD +
               '| 1 | إعداد خطط معالجة، مما يُغلق الفجوة 7 | CRO | الأشهر 13-18 | خطط |\n'
               '| 2 | برنامج تأهيل ملاك المخاطر في وحدات الإنتاج | CRO | الأشهر 13-15 | شهادات |\n'
               '| 3 | تدريب مسؤولي التوريد على تقييم مخاطر التركز وتأهيل الموردين | CRO | الأشهر 13-15 | سجل |\n'
               '| 4 | تدريب المراجعين على السياسة | CRO | الأشهر 13-15 | سجل |'}


def test_those_who_apply_a_method_are_trained_as_it_begins():
    road = ws.in_its_phase(ws.taught_in_time(PLAN))['roadmap']
    one, two, three = road.split('### ')[1:]
    assert '| تدريب مسؤولي التوريد على تقييم مخاطر التركز وتأهيل الموردين | CRO | الأشهر 4-5 |' in one
    assert '| برنامج تأهيل ملاك المخاطر في وحدات الإنتاج | CRO | الأشهر 8-9 |' in two
    # an appointment is not a method, whatever else its row says
    assert '| تدريب المراجعين على السياسة | CRO | الأشهر 13-15 |' in three


def test_training_on_a_tool_waits_for_the_tool():
    plan = {'pillars': PLAN['pillars'].replace('برنامج تأهيل ملاك المخاطر في وحدات الإنتاج', 'تدريب الملاك على منصة GRC'),
            'roadmap': PLAN['roadmap'].replace('برنامج تأهيل ملاك المخاطر في وحدات الإنتاج', 'تدريب الملاك على منصة GRC')}
    assert '| تدريب الملاك على منصة GRC | CRO | الأشهر 13-15 |' in ws.taught_in_time(plan)['roadmap']
    plan = dict(PLAN, roadmap=PLAN['roadmap'].replace(
        'اعتماد منهجية موحدة وتطبيقها على جميع الوحدات', 'تطبيق نظام مراقبة'))
    assert '| برنامج تأهيل ملاك المخاطر في وحدات الإنتاج | CRO | الأشهر 13-15 |' in ws.taught_in_time(plan)['roadmap']


def test_months_do_not_name_another_phase():
    assert '| الأشهر 4-7 |' in ws.waits_fit(PLAN)['roadmap']


@pytest.mark.parametrize('measure,months,now', [
    ('عدد تقارير المخاطر المرفوعة للإدارة العليا سنوياً: 4 تقارير', '8-11', '8-17'),
    ('عدد اجتماعات اللجنة في السنة: أربعة اجتماعات', '4-6', '4-13'),
    ('Risk reports to the board per year: 4', '20-22', '15-24'),
    ('عدد التمارين سنوياً: مرتين', '8-10', '8-14'),
    ('عدد توقفات الإنتاج سنوياً: 4', '8-11', '8-11'),
    ('نسبة التقارير السنوية المرفوعة في موعدها: 94%', '8-11', '8-11'),
    ('عدد التقارير سنوياً: 24 تقريراً', '8-11', '8-11')])
def test_the_reports_of_a_year_take_a_year(measure, months, now):
    gap = {'measure': measure, 'months': months}
    gd._room_for_two(gap)
    assert gap['months'] == now


PAPER = {
    'vision': '| # | الهدف | المستهدف | المبرر | الإطار |\n|---|---|---|---|---|\n'
              '| 1 | إنشاء هيكل الحوكمة | تعيين CDO | م | الشهر الثالث |',
    'pillars': '| # | المبادرة | الفجوات | النتيجة |\n|---|---|---|---|\n'
               '| 1 | اعتماد ميثاق حوكمة البيانات المؤسسي | غياب السياسات | إطار مرجعي موثَّق للصلاحيات |',
    'gaps': 'x', 'kpis': '', 'confidence': 'x',
    'roadmap': '| # | المرحلة | النشاط | المالك | المدة | ما يراجعه المجلس |\n|---|---|---|---|---|---|\n'
               '| 1 | الأولى (0 — 6 أشهر) | تعيين CDO وتشكيل لجنة حوكمة البيانات | الرئيس التنفيذي | الشهر الأول — الشهر الثالث | اعتماد الهيكل |\n'
               '| 2 | الثانية (6 — 18 شهراً) | جرد مواقع البيانات | CDO | الشهر السادس — الشهر التاسع | تقرير |'}
SAID = '| 1 | 1 | - | - | - | - | - |\n| 2 | 1 | - | - | - | - | - |'


def test_a_charter_is_not_adopted_by_an_appointment():
    out, link = bs.covered(PAPER, SAID, 'ar')
    assert ('| 2 | الأولى (0 — 6 أشهر) | اعتماد ميثاق حوكمة البيانات المؤسسي | الرئيس التنفيذي '
            '| الشهر 3 | إطار مرجعي موثَّق للصلاحيات |') in out['roadmap']
    assert '| 3 | الثانية' in out['roadmap'] and link == {1: 1, 2: 2}
    named = dict(PAPER, roadmap=PAPER['roadmap'].replace('وتشكيل', 'وإصدار ميثاقه وتشكيل'))
    assert bs.covered(named, SAID, 'ar')[0]['roadmap'] == named['roadmap']


def test_a_level_has_the_name_of_the_form():
    out = ws.levels_named({'vision': 'من مستوى نضج ابتدائي إلى مستوى مُدار يُوثّق امتثالها، وعمل مُدار جيداً',
                           'kpis': '| ابتدائي (مستوى 1) | مُدار (مستوى 3) — عمليات موثّقة |'})
    assert out['vision'] == 'من مستوى نضج ابتدائي إلى مستوى «محدد» يُوثّق امتثالها، وعمل مُدار جيداً'
    assert out['kpis'] == '| ابتدائي (مستوى 1) | محدد (مستوى 3) — عمليات موثّقة |'
    for right in ('مُدار (مستوى 4)', 'Managed (level 4)', 'المستوى 3 (محدد)', 'مستوى مُدار'):
        assert ws.levels_named({'a': right}) == {'a': right}
    assert ws.levels_named({'a': 'Managed (Level 3)'}) == {'a': 'Defined (Level 3)'}
