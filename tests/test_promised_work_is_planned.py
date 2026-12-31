"""The third reading of 31 December: rows as the model wrote them."""
import pytest

from release_engine_v3 import board_summary as bs
from release_engine_v3 import gap_diagnosis as gd
from release_engine_v3 import written_strategy as ws

NAME = 'الامتثال المُسرَّع مع مؤسسية مستدامة'
OPTIONS = ('| الخيار | النهج | المدة | مستوى الاستثمار | ما يترتب |\n|---|---|---|---|---|\n'
           '| **الخيار الثاني — ' + NAME + '** *(موصى به)* | أ | 24 شهراً | 3 – 4 ملايين ريال | ب |')
PAPER = {
    'vision': '| # | الهدف | المستهدف | المبرر | الإطار |\n|---|---|---|---|---|\n'
              '| 1 | إيقاف إرسال البيانات بقنوات غير مشفَّرة | صفر رسائل | م | الشهر الثالث |',
    'pillars': '| # | المبادرة | الفجوات | النتيجة |\n|---|---|---|---|\n'
               '| 1 | تقييد الإرسال بالبريد فوراً وتفعيل قنوات مشفَّرة بديلة | الإرسال | توقف الانتهاك ابتداءً من الشهر الثالث |',
    'gaps': OPTIONS,
    'roadmap': '| # | المرحلة | النشاط | المالك | المدة | ما يراجعه المجلس |\n|---|---|---|---|---|---|\n'
               '| 1 | الأولى (0 – 6 أشهر) | تقييد إرسال كشوف الدرجات بالبريد فوراً | الإدارة التنفيذية | الشهر الثالث | تأكيد |\n'
               '| 2 | الأولى (0 – 6 أشهر) | تعيين CDO | مجلس الإدارة | الشهر السادس | قرار |',
    'kpis': '', 'confidence': 'x'}


def test_the_initiatives_are_asked_about():
    ask = bs.cover_prompt(PAPER, 'ar')
    assert '2. تقييد الإرسال بالبريد فوراً وتفعيل قنوات مشفَّرة بديلة (توقف الانتهاك ابتداءً من الشهر الثالث)' in ask
    assert '\n1. إيقاف إرسال البيانات بقنوات غير مشفَّرة (صفر رسائل)\n2. ' in ask and 'عددها 1' in ask
    assert '{works}' not in ask + bs.cover_prompt(PAPER, 'en')


def test_promised_work_gets_an_activity():
    answer = ('| 1 | 1 | - | - | - | - | - |\n'
              '| 2 | 0 | 1 | تفعيل قنوات نقل مشفَّرة بديلة لكشوف الدرجات | الإدارة التنفيذية | 3 | تقرير تشغيل القنوات |')
    out, link = bs.covered(PAPER, answer, 'ar')
    assert '| 2 | الأولى (0 – 6 أشهر) | تفعيل قنوات نقل مشفَّرة بديلة لكشوف الدرجات | الإدارة التنفيذية | الشهر 3 |' in out['roadmap']
    assert '| 3 | الأولى (0 – 6 أشهر) | تعيين CDO |' in out['roadmap']
    assert bs.on_the_day(out, link, 'ar')['vision'] == PAPER['vision']


def test_the_same_missing_work_is_added_once():
    row = '| {} | 0 | 0 | تفعيل قنوات إرسال مشفَّرة بديلة لكشوف الدرجات | الإدارة التنفيذية | 3 | تأكيد تشغيل القنوات |'
    out, link = bs.covered(PAPER, row.format(1) + '\n' + row.format(2), 'ar')
    assert out['roadmap'].count('قنوات إرسال مشفَّرة') == 1 and link == {1: 2, 2: 2}


ROAD = ('| # | المرحلة | النشاط | المالك | المدة | ما يراجعه المجلس |\n|---|---|---|---|---|---|\n'
        '| 1 | الأولى (0 – 6 أشهر) | تقييد إرسال كشوف الدرجات والبيانات الصحية بالبريد فوراً | الإدارة التنفيذية (بالإنابة حتى تعيين CDO) | الشهر الثالث | تأكيد |\n'
        '| 2 | الأولى (0 – 6 أشهر) | تعيين CDO وDPO رسمياً وإصدار ميثاق مكتب إدارة البيانات المعتمد من المجلس | مجلس الإدارة | الشهر السادس | قرار |\n'
        '| 3 | الأولى (0 – 6 أشهر) | رسم خريطة أولية لمواقع تخزين البيانات الشخصية في الوحدات الأكاديمية والإدارية الرئيسية | الإدارة التنفيذية | الشهر السادس | نتائج |\n'
        '| 4 | الثانية (6 – 18 شهراً) | إطلاق تصنيف البيانات الشخصية والحساسة وتطبيقه في جميع وحدات الجامعة | CDO | الشهر الثاني عشر | نسبة |')
ANSWER = """| 1 | 0 | 1 | تعيين أمناء البيانات في الوحدات الأكاديمية والإدارية الرئيسية | CDO | 6 | قرارات تعيين أمناء البيانات |
| 2 | 0 | 1 | تفعيل قنوات الإرسال المشفَّرة البديلة بشكل دائم | الإدارة التنفيذية (بالإنابة حتى تعيين CDO) | 3 | تأكيد تشغيل القنوات البديلة |"""


def test_the_answer_of_the_model_on_staging():
    out, link = bs.covered(dict(PAPER, roadmap=ROAD), ANSWER, 'ar')
    rows = [r.split('|')[3].strip()[:20] for r in out['roadmap'].split('\n')[2:]]
    assert [r[:12] for r in rows] == ['تقييد إرسال ', 'تفعيل قنوات ', 'تعيين CDO وD', 'رسم خريطة أو', 'تعيين أمناء ', 'إطلاق تصنيف ']
    assert link == {1: 5, 2: 2}


def test_the_label_is_not_part_of_the_name():
    assert bs._recommended(PAPER) == f'الخيار الثاني — {NAME}، 24 شهراً، 3 – 4 ملايين ريال'
    for text in (f'اعتماد **الخيار الثاني — {NAME}** باستثمار', 'اعتماد **الخيار الثاني — المرحلي** باستثمار'):
        out = bs.one_option(dict(PAPER, confidence=text))['confidence']
        assert out == f'اعتماد **الخيار الثاني — {NAME}** باستثمار'


HEAD = '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n|---|---|---|---|---|\n'


@pytest.mark.parametrize('start,end,left', [
    ('الشهر السادس', 'الشهر السابع', 'بعد التفعيل والتحقق'),
    ('الشهر 3-4', 'الشهر 5', 'بعد التفعيل والتحقق'),
    ('الشهر الرابع', 'الشهر السابع', 'بعد ثلاثة أشهر من التفعيل')])
def test_a_wait_fits_the_months(start, end, left):
    gaps = HEAD + (f'| 4 | تفعيل الإجراء في جميع الفروع | م | {start} | ت |\n'
                   f'| 5 | مراجعة النتائج بعد ثلاثة أشهر من التفعيل والتحقق من الانخفاض | م | {end} | ت |')
    assert left in ws.waits_fit({'gaps': gaps, 'roadmap': ''})['gaps']


def test_a_row_does_not_name_the_phase_of_other_work():
    row = '| 4 | تسجيل الشكاوى في سجل موحد، ريثما يُبنى نظام التحليل الجذري في المرحلة الثانية — يُمهّد | م | الأشهر 4-6 | س |'
    out = ws.waits_fit({'gaps': '', 'roadmap': HEAD + row})['roadmap']
    assert 'نظام التحليل الجذري — يُمهّد' in out
    plain = {'gaps': 'نص', 'roadmap': '### المرحلة 1: التأسيس\n' + HEAD + '| 1 | عمل | م | الأشهر 1-3 | س |'}
    assert ws.waits_fit(plain) == plain


def test_two_exercises_a_year():
    gap = {'months': '13-17', 'measure': 'عدد تمارين التعافي المنفذة سنوياً: اثنان على الأقل'}
    gd._room_for_two(gap)
    assert gap['months'] == '13-19'
