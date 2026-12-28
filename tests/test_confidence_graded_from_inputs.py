"""The confidence figure follows what the user entered: each factor has its
own grade, the figure is their weighted sum, and the files read the same."""
import os
import sys
import tempfile
from collections import namedtuple

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key-32-characters-xx')
os.environ.setdefault('DATABASE_PATH', os.path.join(
    tempfile.mkdtemp(), 'test.db'))

import professional_strategy_render as psr  # noqa: E402
from release_engine_v3 import confidence_basis as cb  # noqa: E402
from release_engine_v3 import display_parity as dp  # noqa: E402
from release_engine_v3 import org_facts  # noqa: E402

G = namedtuple('G', 'gap_label priority')
GAPS = [G('أجهزة طبية منتهية الدعم', 'حرجة'),
        G('إرسال بيانات المرضى دون ضوابط', 'عالية'),
        G('غياب حوكمة الأمن السيبراني / CISO', 'عالية')]


def _facts(**kw):
    base = dict(challenges='أجهزة طبية منتهية الدعم على الشبكة',
                technologies=['EDR/XDR', 'النسخ الاحتياطي والاستعادة'],
                size='متوسطة (100-1000)', budget='1-5 مليون ريال',
                frameworks=['NCA ECC (Essential)'], maturity='initial',
                org_name='مستشفى', structure='centralized')
    return org_facts.build(**{**base, **kw})


def _grades(facts=None, gaps=GAPS, plan='| x | NCA ECC |', **kw):
    out = cb.assess(facts or _facts(), gaps=gaps, plan_text=plan, **kw)
    return {g.label: g.grade for g in out}, cb.total(out), out


@pytest.mark.parametrize('budget,tier', [
    ('< 1M SAR', 1), ('1M-5M SAR', 2), ('5M-20M SAR', 3), ('20M+ SAR', 4),
    ('< 1 مليون ريال', 1), ('1-5 مليون ريال', 2), ('5-20 مليون ريال', 3),
    ('20+ مليون ريال', 4), ('750,000', 1), ('3,000,000', 2),
    ('allocated budget', 0), ('', 0)])
def test_budget_choices_of_the_form(budget, tier):
    assert cb.budget_tier(budget) == tier


def test_figure_is_the_sum_of_different_grades():
    grades, total, rows = _grades()
    assert len(set(grades.values())) > 2
    assert total == sum(w * g // 5 for w, g in zip(cb.WEIGHTS, grades.values()))
    assert sum(cb.WEIGHTS) == 100 and all(1 <= g.grade <= 5 for g in rows)


def test_each_input_moves_its_own_factor():
    base, _t, _r = _grades()
    def moved(**kw):
        new = _grades(**kw)[0]
        return {k for k in base if new[k] != base[k]}
    lab = dict(zip(('inputs', 'fw', 'plan', 'res', 'gov', 'data'),
                   cb.LABELS_AR))
    assert moved(facts=_facts(challenges='')) == {lab['inputs']}
    assert moved(facts=_facts(budget='20+ مليون ريال')) == {lab['res']}
    assert moved(facts=_facts(structure='none')) == {lab['res'], lab['gov']} \
        or moved(facts=_facts(structure='none')) == {lab['res']}
    assert moved(facts=_facts(technologies=['EDR', 'DLP', 'التشفير'])) == {
        lab['data']}
    assert lab['gov'] in moved(maturity='managed')
    assert lab['plan'] in moved(maturity='managed')
    many = GAPS + [G(f'فجوة {i}', 'عالية') for i in range(8)]
    assert moved(gaps=many) == {lab['plan']}
    assert moved(facts=_facts(frameworks=['NCA ECC (x)', 'SAMA CSF'])) == {
        lab['fw']}


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_files_and_screen_read_the_same_grades(lang):
    _g, total, rows = _grades(lang=lang)
    label = 'درجة الثقة' if lang == 'ar' else 'Confidence Score'
    text = f'## 7. x\n\n{label}: {total}%\n\n{cb.rationale(rows)}\n'
    assert [(g.label, g.grade) for g in cb.read(text)] == [
        (g.label, g.grade) for g in rows]
    table = psr.normalize_confidence_risk(text, lang, domain='cyber')
    assert table['confidence_score'] == f'{total}%'
    got = table['factor_table']['rows']
    assert [r[2] for r in got] == [str(g.grade) for g in rows]
    assert sum(int(r[3].rstrip('%')) for r in got) == total
    shown = dp.display_as_exported(text, lang=lang, domain='cyber')
    for r in got:
        assert '| ' + ' | '.join(r) + ' |' in shown
    assert dp.display_as_exported(shown, lang=lang, domain='cyber') == shown


def test_compiler_grades_then_keeps_them():
    import app as mizan
    from flask import g
    from release_engine_v3.rel32_compiler import (
        compile_canonical_strategy_document as compile_)
    ctx = dict(domain='cyber', lang='ar', document_type='strategy',
               selected_frameworks=['NCA ECC'])
    raw = {'confidence': 'درجة الثقة: 91%'}
    with mizan.app.app_context():
        g.strategy_org_facts = _facts()
        first = compile_(raw, ctx)
    text = first.legacy_sections['confidence']
    assert '91%' not in text and cb.read(text)
    again = compile_(first.legacy_sections, ctx)      # no facts any more
    assert again.legacy_sections['confidence'] == text
    assert [f.grade for f in again.document.confidence_factors] == [
        str(x.grade) for x in cb.read(text)]
    # without inputs nothing is invented
    assert '91%' in compile_(raw, ctx).legacy_sections['confidence']


def test_section_not_written_by_the_compiler():
    secs = {'confidence': (
        '## 7. Confidence\n\n**Confidence Score:** 41%\n\n'
        '### Score Justification\n\nBecause 41 is fair.\n\n'
        '### Confidence Score Breakdown\n\n| Factor | Weight |\n|---|---|\n'
        '| a | 1 |\n\n### Critical Success Factors\n\n| # | Factor | Why | '
        'Importance |\n|---|---|---|---|\n| 1 | Sponsor | x | High |\n'),
        'gaps': '| # | Gap | Description | Priority | Status |\n'
                '|---|---|---|---|---|\n| 1 | No CISO | d | High | Open |\n',
        'roadmap': '| NCA ECC |'}
    assert cb.grade_section(secs, _facts(), 'en')
    text = secs['confidence']
    grades = cb.read(text)
    assert f'**Confidence Score:** {cb.total(grades)}%' in text
    assert '41' not in text and 'Breakdown' not in text
    assert '| 1 | Sponsor | x | High |' in text
    assert not cb.grade_section(secs, _facts(), 'en')       # stable
    assert not cb.grade_section({'confidence': 'x'}, {}, 'en')


def test_weights_of_an_earlier_figure_are_dropped():
    secs = {'confidence': '## 7. x\n\n| Factor | Weight | Score | '
            'Contribution |\n|---|---|---|---|\n| Inputs | 20% | Good | 16% |'
            '\n\n**Confidence Score:** 41%\n', 'roadmap': 'NCA ECC'}
    assert cb.grade_section(secs, _facts(), 'en')
    assert 'Weight' not in secs['confidence']
    total = cb.total(cb.read(secs['confidence']))
    assert psr.normalize_confidence_risk(secs['confidence'], 'en')[
        'confidence_score'] == f'{total}%'


@pytest.mark.parametrize('framework,plan,named', [
    ('SDAIA AI Ethics Principles', 'وفق SDAIA', True),
    ('NCA DCC (Data)', 'وفق NCA ECC', False),
    ('SAMA CSF', 'وفق SAMA', False), ('SAMA CSF', 'وفق SAMA CSF', True),
    ('ISO 27001:2022 (ISMS)', 'ISO/IEC 27001', True)])
def test_frameworks_the_plan_names(framework, plan, named):
    assert cb._named(framework, plan) is named


def test_risk_plan_has_one_owner_on_screen():
    text = ('| # | المخاطر | الاحتمالية | التأثير | خطة المعالجة | المالك |\n'
            '|---|---|---|---|---|---|\n'
            '| 1 | رصد | متوسط | عالٍ | تعزيز SOC — المالك: CISO | مدير SOC |')
    out = dp.risk_plans_without_owner(text)
    assert out.endswith('| تعزيز SOC | مدير SOC |')


def test_table_saved_without_its_rule():
    head = ('| # | المخاطر | الاحتمالية | التأثير | خطة المعالجة | المالك |')
    row = '| 1 | رصد | متوسط | عالٍ | تعزيز SOC — المالك: CISO | مدير SOC |'
    out = dp.display_as_exported(f'x\n\n{head}\n{row}\n{row}', domain='cyber')
    lines = out.split('\n')
    assert dp._is_rule(lines[3]) and len(lines) == 6
    assert 'المالك: CISO' not in out
    assert dp.with_table_rules(out) == out


def test_form_uses_the_level_names_of_the_document():
    from release_engine_v3.rel32_compiler import _MATURITY_LABEL_AR
    html = open(os.path.join(ROOT, 'templates', 'domain.html'),
                encoding='utf-8').read()
    for code, label in _MATURITY_LABEL_AR.items():
        assert f'<option value="{code}">{label} (' in html
