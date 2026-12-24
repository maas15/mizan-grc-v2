"""Strategies follow the user's own gaps, technologies and frameworks."""
import os
import re

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'x' * 40)

import pytest  # noqa: E402

import professional_strategy_render as psr  # noqa: E402
from release_engine.rel27_export_checks import (  # noqa: E402
    check_roadmap_coverage,
)
from release_engine.rel31_acceptance_checks import (  # noqa: E402
    count_flat_roadmap_initiatives,
)
from release_engine_v3 import generated_gaps as gg, org_facts  # noqa: E402
from release_engine_v3.framework_selection_projection import (  # noqa: E402
    projection_for,
)
from release_engine_v3.rel32_compiler import (  # noqa: E402
    compile_canonical_strategy_document,
)
from release_engine_v3.rel34_visible_output_quality import (  # noqa: E402
    ensure_cyber_roadmap_coverage,
)

GAPS = '''## تحليل الفجوات

| # | الفجوة | الوصف | الأولوية | الحالة |
|---|---|---|---|---|
| 1 | أجهزة طبية متصلة بلا تصحيحات أمنية | أنظمة منتهية الدعم | حرجة | لم يبدأ |
| 2 | ضعف حماية البيانات الصحية للمرضى لدى الموردين | مشاركة ملفات | عالية | لم يبدأ |

#### دليل تنفيذ الفجوة رقم 1: أجهزة طبية متصلة بلا تصحيحات أمنية

| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |
|---|---|---|---|---|
| 1 | حصر الأجهزة | مدير الهندسة الطبية | شهر 1-2 | سجل الأجهزة |
| 2 | عزل الأجهزة | مدير الشبكات | شهر 3-4 | شبكة معزولة |

#### دليل تنفيذ الفجوة رقم 2: ضعف حماية البيانات الصحية للمرضى لدى الموردين

| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |
|---|---|---|---|---|
| 1 | ملاحق تعاقدية | مدير حماية البيانات | شهر 1-3 | ملاحق تعاقدية |
'''
P1 = 'المرحلة 1: تأسيس (1-6 أشهر)'
OWN = 'إغلاق فجوة: ضعف حماية البيانات الصحية للمرضى لدى الموردين'
OWN_ROW = [P1, '1-6 أشهر', OWN, 'مدير حماية البيانات', 'ملاحق تعاقدية',
           'NCA ECC']


def _compile(frameworks, technologies=()):
    import app
    with app.app.test_request_context('/'):
        org_facts.remember(
            challenges='أجهزة طبية قديمة', technologies=list(technologies),
            frameworks=list(frameworks))
        doc = compile_canonical_strategy_document(
            {'gaps': GAPS}, dict(
                domain='cyber', lang='ar', document_type='strategy',
                selected_frameworks=list(frameworks)))
        return doc.legacy_sections


@pytest.fixture(scope='module')
def sections():
    return _compile(['NCA ECC'], ['SIEM'])


def test_each_own_gap_has_a_roadmap_initiative(sections):
    rows = [ln for ln in sections['roadmap'].splitlines()
            if gg.ORG_INITIATIVE_PREFIX.strip() in ln]
    assert len(rows) == 2
    assert 'مدير الهندسة الطبية' in rows[0] and 'شبكة معزولة' in rows[0]


def test_technology_in_place_is_not_called_missing(sections):
    assert 'غياب مركز العمليات الأمنية SOC ومنصة SIEM' not in sections['gaps']
    assert 'المراقبة الأمنية القائمة' in sections['gaps']


@pytest.mark.parametrize('selected,absent', [
    (['NCA ECC'], r'DCC'),
    (['SAMA CSF (Cybersecurity Framework)'], r'\bNCA\b|DCC|ECC'),
])
def test_unselected_defaults_are_not_shown(selected, absent):
    out = projection_for('cyber', selected).sections(_compile(selected))
    text = '\n'.join(str(v) for v in out.values())
    assert not re.findall(absent, text)


def test_renderer_keeps_every_own_initiative_word_for_word():
    many = [[P1, '1-6 أشهر', f'إغلاق فجوة: فجوة خاصة رقم {i} في الفروع',
             'مدير الفروع', 'تقرير', 'NCA ECC'] for i in range(5)]
    rows, meta = psr.build_roadmap_render_spec(
        many + [OWN_ROW], 'ar', domain='cyber')
    names = [r[2] for r in rows]
    assert all(r[2] in names for r in many) and OWN in names
    own = rows[names.index(OWN)]
    assert (own[3], own[5]) == ('مدير حماية البيانات', 'NCA ECC')
    assert psr._compact_roadmap_row(list(OWN_ROW), 'ar')[2] == OWN
    assert psr.collect_roadmap_framework_violations(
        [OWN_ROW], 'ar', [{}], domain='cyber') == []
    assert psr.roadmap_cell_density_valid([OWN_ROW])


def test_twelve_row_cap_counts_catalogue_rows_only():
    cat = [[P1, '1-6 أشهر', f'مبادرة {i}', 'CISO', 'x', 'NCA ECC']
           for i in range(15)]
    out = ensure_cyber_roadmap_coverage(cat + [OWN_ROW], 'ar', domain='cyber')
    assert OWN_ROW in out and len(out) == 13


def test_long_initiative_is_cut_between_words():
    name = 'ضعف حماية البيانات الصحية للمرضى لدى الموردين الخارجيين ومقدمي الاستضافة'
    text = gg.org_initiative(name)
    assert len(text) <= 71
    assert (gg.ORG_INITIATIVE_PREFIX + name).startswith(text + ' ')


def test_rows_are_counted_in_word_and_pdf_text():
    word = 'المرحلة\nالفترة\nالمبادرة\n' + 'المرحلة 1: تأسيس\nس\n' * 13
    pdf = ('اطر1 المرحلة\nالمرحلة\nالفترة\nالمبادرة\n'
           + ':1 المرحلة\nس\n' * 6 + ': تمكين2 المرحلة\nس\n' * 7)
    assert count_flat_roadmap_initiatives(word) == 13
    assert count_flat_roadmap_initiatives(pdf) == 13
    assert check_roadmap_coverage(pdf)['visible_row_count'] == 13


def test_catalogue_wording_counts_as_data_classification():
    import app
    row = ('| المرحلة | الفترة | المبادرة | المسؤول | المخرج | الإطار |\n'
           '|---|---|---|---|---|---|\n'
           '| المرحلة 1 | 1-6 أشهر | تصنيف وجرد البيانات الحساسة | '
           'مدير حماية البيانات | سجل | NCA DCC |\n')
    missing = app._compute_missing_cyber_roadmap_balance_topics(
        row, selected_frameworks=['NCA DCC'], lang='ar')
    assert 'data_classification' not in missing


def test_facts_name_only_the_selected_frameworks():
    import app
    with app.app.test_request_context('/'):
        org_facts.remember(challenges='x', frameworks=['SAMA CSF'])
        block = org_facts.with_facts('P', 'gaps', 'ar')
    assert 'SAMA CSF' in block and 'NCA' not in block


def test_row_limit_still_applies_to_other_rows():
    from release_engine.roadmap_model import _apply_roadmap_repairs
    keys = ('phase', 'period', 'initiative', 'owner', 'output', 'framework')
    filler = [dict(zip(keys, ('M1', 'Q1', f'حشو {i}', 'CISO', 'x', 'ECC')))
              for i in range(9)]
    rows, _ = _apply_roadmap_repairs(
        filler + [dict(zip(keys, OWN_ROW))] * 1)
    assert len(rows) == 15
    assert [r['initiative'] for r in rows].count(OWN) == 1
