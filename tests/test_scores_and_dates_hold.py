"""What the generated audit file and strategy still got wrong on staging."""
import pytest

from release_engine_v3 import agreement as ag
from release_engine_v3 import board_summary as bs
from release_engine_v3 import document_prompts as dp
from release_engine_v3 import written_strategy as ws

AUDIT = '''## 7. احتساب درجة الامتثال وصياغة الرأي
| الاختبار | الوزن |
|---|---|
| T-01 | 60 |
| T-02 | 40 |

درجة الامتثال = مجموع (وزن الاختبار × معامل الاستيفاء) ÷ 100
المعامل: 1.0 كامل، 0.5 جزئي، 0.0 غير مستوف

| الدرجة | الوصف | الرأي |
|---|---|---|
| 90 — 100 | قوي | رأي غير متحفظ مع ملاحظات |
| 75 — 89 | مقبول | رأي مشروط |
| 60 — 74 | جزئي | رأي سلبي مع خطة تصحيحية |
| أقل من 60 | قصور جوهري | رأي متحفظ مع تصعيد فوري |'''


def test_the_worst_score_has_the_adverse_opinion():
    out = dp.scored(AUDIT)
    assert '| 60 — 74 | جزئي | رأي متحفظ مع خطة تصحيحية |' in out
    assert '| أقل من 60 | قصور جوهري | رأي سلبي مع تصعيد فوري |' in out
    assert '| 90 — 100 | قوي | رأي غير متحفظ مع ملاحظات |' in out
    assert dp.scored(out) == out


def test_the_formula_gives_a_score_the_table_knows():
    assert 'معامل الاستيفاء)\n' in dp.scored(AUDIT)
    assert 'معامل الاستيفاء)\n' in dp.scored(AUDIT.replace(
        '| T-02 | 40 |', '| T-02 | 40 |\n| **المجموع** | **100** |'))
    # a table in per cent, or weights that are not out of 100, stay
    for other in (AUDIT.replace('90 — 100', '90% — 100%'),
                  AUDIT.replace('| T-02 | 40 |', '| T-02 | 30 |'),
                  AUDIT.replace('÷ 100', '÷ 100 × 100'),
                  # a test that scores 100, 50 or 0
                  AUDIT.replace('1.0 كامل، 0.5 جزئي', '100 كامل، 50 جزئي')):
        line = [x for x in other.split('\n') if x.startswith('درجة')][0]
        assert line in dp.scored(other).split('\n')


def test_english_opinions():
    text = ('| Score | Description | Opinion |\n|---|---|---|\n'
            '| 85-100 | Strong | Unqualified opinion |\n'
            '| 60-84 | Partial | Adverse opinion |\n'
            '| Below 60 | Weak | Qualified opinion |')
    out = dp.scored(text)
    assert '| Below 60 | Weak | Adverse opinion |' in out
    assert '| 60-84 | Partial | Qualified opinion |' in out
    assert 'Unqualified opinion' in out


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_prompts_ask_for_what_was_missing(lang):
    audit = dp.audit_prompt('t', 'full', 'ISO 22000 (Food Safety)', 'ISO 22000',
                            'Global Standards', '', lang)
    assert ('من تاريخ الطلب' if lang == 'ar' else 'date of the request') in audit
    assert ('ثم متحفظ، ثم سلبي' if lang == 'ar' else 'then qualified, then adverse') in audit
    paper = bs.align_prompt({k: 'x' for k in bs.KEYS}, lang)
    assert ('الخيار الموصى به' if lang == 'ar' else 'option recommended') in paper


def _strategy(output='فريق مؤهل بحلول الشهر 9', name='تأهيل الفريق', extra=''):
    return {
        'gaps': '| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
                '| 1 | غياب المكتب | و | حرجة | مفتوحة |',
        'pillars': '### الركيزة 1: أ\n| # | المبادرة | الوصف | المخرج المتوقع |\n'
                   f'|---|---|---|---|\n| 1 | {name} | وصف العمل | {output} |\n',
        'roadmap': '### المرحلة 1: أ (الأشهر 1-12)\n'
                   '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
                   '| 1 | إنشاء المكتب: تعيين المدير، تشكيل اللجنة التوجيهية | الإدارة '
                   f'| الأشهر 1-3 | قرار |\n{extra}'}


def test_the_months_in_the_output_are_a_promise_too():
    assert 'تأهيل الفريق (بحلول الشهر 9)' in ws.schedule_prompt(_strategy(), 'ar')
    assert 'تأهيل الفريق (الأشهر 2-4)' in ws.schedule_prompt(
        _strategy('خطة معتمدة خلال الأشهر 2-4'), 'ar')
    # a yearly report has two dates and no single deadline
    assert 'تأهيل الفريق (' not in ws.schedule_prompt(
        _strategy('تقرير بحلول الشهر 12 والشهر 24'), 'ar')


@pytest.mark.parametrize('was, now', [
    ('فريق مؤهل بحلول الشهر 9', 'فريق مؤهل بحلول الشهر 18'),
    ('خطة معتمدة خلال الأشهر 2-4', 'خطة معتمدة خلال الأشهر 13-18'),
    ('تقرير بحلول الشهر 12 والشهر 24', 'تقرير بحلول الشهر 12 والشهر 24'),
    ('خطة معتمدة', 'خطة معتمدة')])
def test_the_output_has_the_months_of_the_row(was, now):
    row = '| 2 | تأهيل الفريق | المدير | الأشهر 13-18 | سجل |\n'
    out = ws.same_months(_strategy(was, extra=row))['pillars']
    assert f'| وصف العمل | {now} |' in out


def test_a_committee_is_formed_once():
    answer = '| 1 | 1 | الإدارة | 4-6 | قرار التشكيل | 0 |'
    s = _strategy(name='تأسيس اللجنة التوجيهية للتحول الرقمي')
    assert ws.schedule(s, answer, 'ar')['roadmap'] == s['roadmap']
    # another committee, or work for this one, is not there yet
    for name in ('تأسيس لجنة الجودة', 'تدريب اللجنة التوجيهية'):
        s = _strategy(name=name)
        assert name in ws.schedule(s, answer, 'ar')['roadmap']


def test_completing_a_row_of_the_same_phase_is_that_row():
    rows = ('| 2 | رسم رحلة المستفيد وتطوير مراحلها — الفجوة 5 | م | الأشهر 8-13 | خريطة |\n'
            '| 3 | {} رسم رحلة المستفيد — الفجوة 5 | م | الأشهر 8-13 | تقرير |\n')
    out = ws.one_row(_strategy(extra=rows.format('استكمال')))['roadmap']
    assert out.count('الفجوة 5') == 1 and '| خريطة، تقرير |' in out
    s = _strategy(extra=rows.format('مراجعة'))
    assert ws.one_row(s) == s


def test_a_step_can_stop_building_on_later_work():
    old = '| 1 | توثيق بنية البيانات في النظامين، بالاستناد إلى النموذج المُنجز في الفجوة رقم 7 | م | الشهر 11 | وثيقة |'
    new = '| 1 | توثيق بنية البيانات في النظامين | م | الشهر 11 | وثيقة |'
    assert ag._same_line(old, new, old)
    # what a row closes is never dropped, and no gap comes in
    closes = '| 1 | ربط النظامين عبر طبقة موحدة — يُغلق الفجوة 3 | م | الأشهر 11-20 | طبقة |'
    assert not ag._same_line(closes, closes.replace(' — يُغلق الفجوة 3', ''), closes)
    assert not ag._same_line(new, old, old)


def test_a_guide_step_does_not_use_what_is_made_later():
    row = '| 2 | نموذج بيانات موحد — يُغلق الفجوة 7 | م | الأشهر {} | نموذج |\n'
    step = ('| 1 | توثيق بنية البيانات في النظامين، بالاستناد إلى النموذج الموحد '
            'المُنجز في الفجوة رقم 7 | م | الشهر 11 | وثيقة |')
    s = dict(_strategy(extra=row.format('21-24')), gaps=step)
    assert ws.nothing_unfinished(s)['gaps'] == (
        '| 1 | توثيق بنية البيانات في النظامين | م | الشهر 11 | وثيقة |')
    s = dict(_strategy(extra=row.format('4-10')), gaps=step)
    assert ws.nothing_unfinished(s) == s


PLAN = ('- الفجوة 5 (محدودية التغطية): جرد وتوسيع — الأشهر 4-8 — المؤشر والمستهدف: '
        'نسبة الخدمات المتاحة عبر البوابة: 70%\n')


def _rows(*rows):
    return {'roadmap': '### المرحلة 1: أ (الأشهر 1-14)\n' + '\n'.join(rows)}


def test_the_target_of_a_gap_is_reached_in_its_months():
    first = '| 1 | جرد الخدمات — معالجة الفجوة 5 | م | الأشهر 4–8 | قائمة |'
    late = '| 2 | توسيع التغطية حتى 70% — معالجة الفجوة 5 | م | الأشهر {} | خدمات |'
    out = ws.on_time(_rows(first, late.format('8–14')), PLAN)['roadmap']
    assert out == _rows(first, late.format('4-8'))['roadmap']
    assert '| الأشهر 6-8 |' in ws.on_time(
        _rows(first, late.format('6-14')), PLAN)['roadmap']
    # later work without the target, or a repeat, keeps its months
    for other in ('| 2 | تشغيل الخدمات — معالجة الفجوة 5 | م | الأشهر 9-14 | خدمات |',
                  '| 2 | مراجعة نسبة 70% — معالجة الفجوة 5 | م | الأشهر 13-18 | تقرير |'):
        assert ws.on_time(_rows(first, other), PLAN) == _rows(first, other)


def test_nobody_appoints_himself():
    one = '| 1 | إعداد الهيكل | الإدارة التنفيذية | الشهر 2 | هيكل |\n'
    two = '| 2 | تعيين مدير التحول الرقمي وتشكيل لجنته | {} | الشهر 3 | قرار |\n'
    three = '| 3 | قياس نسبة المناصب المشغولة | مدير التحول الرقمي | الشهر 3 | تقرير |'
    out = ws.by_others({'gaps': one + two.format('مدير التحول الرقمي المعيَّن') + three})
    assert out['gaps'] == one + two.format('الإدارة التنفيذية') + three
    assert ws.by_others(out) == out


def test_the_score_is_not_read_for_corrections(monkeypatch):
    import app
    seen = {}

    def agreeing(text, prompt, lang, kind, user, stay, extra):
        seen.update(lines=text.split('\n'), stay=stay)
        return text
    monkeypatch.setattr(app, '_agreeing', agreeing)
    monkeypatch.setattr(app, '_strategy_heartbeat_begin_ai_call', lambda **k: None)
    monkeypatch.setattr(app, '_strategy_heartbeat_end_ai_call', lambda **k: None)
    s = {'gaps': 'g', 'confidence': '**درجة الثقة:** 59%\n\n| 1 | عامل |'}
    with app.app.test_request_context('/'):
        assert app._agreeing_sections(s, ('gaps', 'confidence'), '', 'ar') == s
    assert [seen['lines'][n - 1] for n in seen['stay']] == ['**درجة الثقة:** 59%', '']


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_the_board_is_told_what_happens_from_today(lang):
    word = 'إجراء مؤقت فوري' if lang == 'ar' else 'immediate interim measure'
    assert word in bs.align_prompt({k: 'x' for k in bs.KEYS}, lang)
