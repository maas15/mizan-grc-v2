# -*- coding: utf-8 -*-
"""The quota is checked before a generation, repairs use the document's own
gaps, and the pre-diagnostic names no framework the user did not select."""
import os
import re

import pytest

from release_engine_v3 import gap_fallbacks as gf

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GAPS = """| # | الفجوة | الوصف | الأولوية | الحالة |
|---|---|---|---|---|
| 1 | انعدام قناة الحجز الرقمي | الحجز بالهاتف وحده | حرجة | مفتوحة |
| 2 | تسليم النتائج ورقياً | لا قناة رقمية للنتائج | عالية | مفتوحة |
| 3 | قصور قياس رضا المرضى | لا آلية للقياس | متوسطة | مفتوحة |
"""
VISION = """## 1. الرؤية

### الأهداف الاستراتيجية

| # | الهدف الاستراتيجي | المؤشر المستهدف | المبرر | الإطار الزمني |
|---|---|---|---|---|
| 1 | تفعيل الحجز الرقمي | خلال 24 ساعة من الطلب | يغلق فجوة الحجز | 6 أشهر |
| 2 | تسليم رقمي للنتائج | 9 أشهر | يغلق فجوة النتائج | 9 أشهر |
"""


@pytest.fixture(scope='module')
def module():
    os.environ.setdefault('SECRET_KEY', 'test-secret')
    import app
    return app


def test_a_target_may_speak_of_a_period():
    assert gf.only_a_time('9 أشهر') and gf.only_a_time('Within 6 months')
    assert not gf.only_a_time('خلال 24 ساعة من الطلب')
    assert [r[1] for r in gf.sound_objectives(VISION)] == ['تفعيل الحجز الرقمي']


def test_missing_objectives_come_from_the_documents_gaps():
    table = gf.objectives_table(VISION, GAPS, 'ar')
    rows = [l for l in table.split('\n') if re.match(r'\| \d', l)]
    assert len(rows) == 4
    assert 'تفعيل الحجز الرقمي' in rows[0]
    assert 'إغلاق الفجوة: انعدام قناة الحجز الرقمي' in rows[1]
    assert 'خلال 6 أشهر' in rows[1] and 'خلال 18 شهراً' in rows[3]
    assert not re.search('[A-Za-z]', table)
    assert gf.objectives_table('', '', 'ar') == ''


def test_kpis_come_from_the_documents_gaps():
    assert gf.kpi_table(GAPS, 'ar').count('نسبة إنجاز معالجة') == 3
    assert gf.kpi_table('', 'en') == ''


def test_repair_keeps_objectives_when_the_model_does_not_answer(module, monkeypatch):
    monkeypatch.setattr(module, 'generate_ai_content', lambda *a, **k: '')
    out = module._targeted_section_repair(
        {'vision': VISION, 'gaps': GAPS},
        ['strategic_objectives_rows_insufficient'], 'technical', 'ar',
        'Digital Transformation', 'DGA', 'مستشفى', '1M', 'initial')
    assert 'تفعيل الحجز الرقمي' in out['vision']
    assert 'Digital Transformation' not in out['vision']


def test_quota_is_not_checked_between_the_requests_of_one_document(module, monkeypatch):
    left = [True, False, False]
    monkeypatch.setattr(module, 'check_token_quota',
                        lambda _u: (left.pop(0), 1, 1))
    seen = []

    @module._finish_what_was_started
    def task(_task, _user):
        seen.append(module._WITHIN_QUOTA.get())
        call = module._in_this_context(lambda _x: module._WITHIN_QUOTA.get())
        with module.ThreadPoolExecutor(max_workers=2) as pool:
            seen.extend(pool.map(call, (1, 2)))

    task('t', 1)
    assert seen == [True, True, True]
    assert module._WITHIN_QUOTA.get() is False
    seen.clear()
    task('t', 1)        # nothing left: the first request reports it
    assert seen == [False, False, False]


def test_pre_diagnostic_names_no_framework(module):
    names = re.compile(r'NCA|SAMA|PDPL|SDAIA|سدايا|COSO|\bISO|NDMO|DGA')
    for bank in (module._DIAGNOSTIC_QUESTIONS, module._DIAGNOSTIC_QUESTIONS_AR):
        for questions in bank.values():
            assert not [q for q in questions if names.search(q)]


def test_domain_names_follow_the_page(module):
    assert module.domain_label('Digital Transformation', 'ar') == 'التحول الرقمي'
    assert module.domain_label('التحول الرقمي', 'en') == 'Digital Transformation'
    assert module.domain_label('Two domains', 'ar') == 'Two domains'


def test_buttons_of_the_diagnostic_do_not_submit_the_form_twice():
    page = open(os.path.join(ROOT, 'templates/domain.html'), encoding='utf-8').read()
    part = page[page.index('function renderDiagnosticResult'):]
    part = part[:part.index('\n}\n')]
    assert re.findall(r'<button(?! type="button")', part) == []
