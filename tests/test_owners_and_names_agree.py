"""What the strategy and board paper on staging still said in two ways."""
import json

import pytest

from release_engine_v3 import board_summary as bs
from release_engine_v3 import gap_diagnosis as gd
from release_engine_v3 import written_strategy as ws

PLAN = ('- الفجوة 3 (إجراءات): إغلاقها — الأشهر 3-5 — المؤشر والمستهدف: نسبة: 100%\n'
        '- الفجوة 4 (خطة): إعدادها — الأشهر 3-7\n'
        '- الفجوة 7 (تعافٍ): توثيقه — الأشهر 8-12\n')
HEAD = '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'


def test_an_objective_does_not_close_a_gap_that_ends_later():
    row = '| 4 | خطة | زمن: 8 ساعات | توقف الخط — يُغلق الفجوتين 4 و7 | خلال 7 أشهر |'
    out = ws.goals_end({'vision': row}, PLAN)['vision']
    assert 'يُغلق الفجوة 4، ويمهّد لـالفجوة 7' not in out
    assert 'يُغلق الفجوة 4، ويمهّد للفجوة 7 التي تُغلق بحلول الشهر 12' in out
    assert ws.goals_end({'vision': out}, PLAN)['vision'] == out
    for same in (row.replace('خلال 7', 'خلال 12'), row.replace('4 و7', '3 و4'),
                 row.replace('الفجوتين 4 و7', 'الفجوة 4')):
        assert ws.goals_end({'vision': same}, PLAN)['vision'] == same


def test_an_english_objective():
    row = '| 4 | Plan | 8 hours | Closes gaps 4 and 7 | Month 7 |'
    plan = ('- Gap 4 (a): b — months 3-7\n- Gap 7 (c): d — months 8-12\n')
    assert ('Closes gap 4, and prepares for gap 7, which is closed by month 12'
            in ws.goals_end({'vision': row}, plan)['vision'])


def _interim(month='الشهر الثاني'):
    return {
        'gaps': '| 4 | استكمال تعيين مدير الجودة الدائم وتسليمه المهام | الإدارة '
                f'التنفيذية | {month} | عقد |',
        'roadmap': HEAD +
        '| 1 | تعيين مسؤول جودة مؤقت — يعالج الفجوة 2 | الإدارة التنفيذية | الشهران 1-2 | قرار |\n'
        '| 2 | إغلاق الإجراءات، بإشراف مسؤول الجودة المؤقت في انتظار استكمال التعيين '
        'الدائم — يعالج الفجوة 3 | مسؤول الجودة المؤقت | الأشهر 3-5 | سجل |\n'
        '| 3 | تحليل — يعالج الفجوة 5 | مدير الامتثال، مسؤول الجودة المؤقت | الأشهر 3-5 | وثيقة |',
        'pillars': '| 3 | إغلاق | معالجة الفجوة 3: حصر، بقيادة مسؤول الجودة المؤقت | سجل |\n'
                   '| 2 | تعيين | معالجة الفجوة 2: تكليف مسؤول الجودة المؤقت | قرار |'}


def test_the_permanent_manager_does_the_work_after_he_is_in_post():
    out = ws.after_the_interim(_interim())
    rows = out['roadmap'].split('\n')
    assert rows[3] == ('| 2 | إغلاق الإجراءات، بإشراف مدير الجودة — يعالج الفجوة 3 '
                       '| مدير الجودة | الأشهر 3-5 | سجل |')
    assert '| مدير الامتثال، مدير الجودة |' in rows[4]
    assert 'بقيادة مدير الجودة |' in out['pillars']
    assert 'تكليف مسؤول الجودة المؤقت' in out['pillars']


def test_the_interim_one_stays_until_then():
    was = _interim('الشهر السادس')
    assert ws.after_the_interim(was) == was
    was = dict(_interim(), gaps='')
    assert ws.after_the_interim(was) == was


@pytest.mark.parametrize('cell,month', [
    ('الشهر 9', 9), ('الشهر الحادي عشر', 11), ('الشهر الثاني عشر', 12),
    ('الشهران الثالث والرابع', 3), ('الأشهر السابع إلى التاسع', 7),
    ('Months 4-6', 4), ('الأسبوع الأول', 0)])
def test_months_in_words(cell, month):
    assert ws._first_month(cell) == month


def _owners(owner):
    return {
        'vision': '| 1 | خطة | زمن | يُغلق الفجوة 1 | 7 |\n| 2 | سجل | عدد | يُغلق الفجوة 2 | 9 |',
        'gaps': '| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
                '| 1 | غياب خطة | و | حرجة | مفتوحة |\n| 2 | غياب سجل | و | حرجة | مفتوحة |',
        'roadmap': HEAD + '| 1 | خطة — يعالج الفجوة 1 | مدير الامتثال، المالية | الأشهر 3-7 | خطة |\n'
                   '| 2 | سجل — يعالج الفجوة 2 | مدير الجودة | الأشهر 6-9 | سجل |',
        'kpis': '| # | وصف المؤشر | النوع | المستهدف | المالك |\n|---|---|---|---|---|\n'
                f'| 1 | زمن الاسترداد | لاحق | 8 | {owner} |\n'
                '| 2 | عدد المخاطر | لاحق | 10 | مدير الجودة |\n\n'
                f'#### دليل تقييم المؤشر رقم 1\n| 1 | قياس | سجل | {owner} | قيمة |'}


def test_an_indicator_belongs_to_somebody_in_the_plan():
    out = ws.owners_exist(_owners('مسؤول استمرارية الأعمال'))['kpis']
    assert 'مسؤول استمرارية الأعمال' not in out
    assert out.count('| مدير الامتثال |') == 2 and '| 10 | مدير الجودة |' in out
    was = _owners('مدير الجودة')
    assert ws.owners_exist(was) == was
    # the user mentioned the post
    was = _owners('مسؤول استمرارية الأعمال')
    assert ws.owners_exist(was, 'مسؤول استمرارية الأعمال استقال') == was


def test_an_initiative_is_not_added_beside_its_twin():
    old = 'تصميم برنامج تعريفي مبسّط بمتطلبات الجودة واستمرارية الأعمال للعاملين في الإنتاج'
    new = 'تصميم برنامج وعي بمتطلبات الجودة واستمرارية الأعمال للعاملين في الإنتاج وتنفيذه'
    pillars = f'| 1 | {old} | معالجة الفجوة 8: إعداد وحدات | مواد |'
    assert ws._is_there(new, 8, pillars)
    assert not ws._is_there(new, 7, pillars)
    assert not ws._is_there('بناء سجل مخاطر الجودة', 8, pillars)


def _gaps(after):
    rows = [('توقف خط التعبئة', 'إعداد خطة استمرارية تشغيل لخط التعبئة', '3-7', after),
            ('غياب تحليل الأثر على الأعمال', 'إجراء تحليل الأثر على الأعمال', '3-5', 0),
            ('إجراءات تصحيحية مفتوحة', 'إغلاق الإجراءات التصحيحية', '3-5', 0)]
    return json.dumps([{
        'name': n, 'description': 'وصف كافٍ لهذه الفجوة وأثرها', 'priority': 'high',
        'action': a, 'months': m, 'after': f} for n, a, m, f in rows], ensure_ascii=False)


@pytest.mark.parametrize('after', [0, 2])
def test_the_plan_waits_for_the_analysis(after):
    assert [g['months'] for g in gd.parse(_gaps(after))] == ['6-10', '3-5', '3-5']


def test_an_option_has_one_name():
    was = {
        'gaps': '| الخيار الأول: الامتثال الأدنى | ن | 6 | 1 | و |\n'
                '| الخيار الثاني: بناء الحوكمة وتصحيح الوضع *(الموصى به)* | ن | 24 | 2 | و |',
        'vision': 'اعتماد **الخيار الثاني: بناء الحوكمة وتصحيح الوضع** وتظل الإدارة '
                  'التنفيذية مسؤولةً اسمياً عن التعليق',
        'confidence': 'الخيار الثاني «الإصلاح الموجَّه بالمخاطر» هو الموصى به. تتولى المسؤولية الاسمية؛'}
    out = bs.one_option(was)
    assert 'الخيار الثاني «بناء الحوكمة وتصحيح الوضع» هو الموصى به' in out['confidence']
    assert 'المسؤولية؛' in out['confidence']
    assert out['vision'].endswith('مسؤولةً عن التعليق')
    assert bs.one_option(out) == out
    en = bs.one_option({
        'gaps': '| Option 2: Build governance (Recommended) | a | b | c | d |',
        'confidence': 'Option 2 "Targeted repair" is recommended.'})
    assert en['confidence'] == 'Option 2 "Build governance" is recommended.'


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_the_prompts_say_so(lang):
    rows = [{'name': 'n' * 8, 'action': 'a', 'months': '1-2'}] * 2
    rule = gd.schedule_rule(rows, lang)
    assert ('شاغله الدائم' if lang == 'ar' else 'permanent holder') in rule
    assert ('المنصب الشاغر' if lang == 'ar' else 'vacant post') in gd.request({}, 'd', 'f', lang)


def test_recruiting_is_not_yet_an_appointment():
    was = _interim('الشهر السادس')
    was['gaps'] = ('| 3 | فتح إجراء التوظيف الرسمي لمنصب مدير الجودة الدائم | الإدارة | الشهر الأول | إعلان |\n'
                   '| 3 | بدء تعيين مدير الجودة الدائم | الإدارة | الشهر الأول | إعلان |\n' + was['gaps'])
    assert ws.after_the_interim(was) == was


def test_an_english_interim_manager():
    was = {'gaps': '| 4 | Appoint the permanent quality manager and hand over | CEO | Month 2 | Contract |',
           'pillars': '', 'roadmap': '| 2 | Close the actions - closes gap 3 | Interim quality manager | Months 3-5 | Log |'}
    assert '| quality manager | Months 3-5 |' in ws.after_the_interim(was)['roadmap']
