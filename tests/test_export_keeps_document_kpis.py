"""The export keeps the KPIs of the document: names, targets, formulas,
sources, and indicators beyond the catalogue."""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')

import professional_strategy_render as psr
from release_engine_v3 import generated_kpis as gk
from release_engine_v3 import rel32_compiler as comp
from release_engine_v3.rel32_registries import resolve_kpi_canonical_registry

HDR = ('| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر '
       '| التكرار | المالك |\n|---|---|---|---|---|---|---|---|\n')
ROWS = (
    '| 1 | نضج حوكمة الأمن السيبراني وسياسات معتمدة | KPI | ≥ 80% | عدد '
    'السياسات المعتمدة / إجمالي السياسات المطلوبة × 100 | إدارة الحوكمة | '
    'ربع سنوي | CISO |\n'
    '| 2 | نسبة تغطية تشفير البيانات الحساسة | KPI | ≥ 97% | أصول مشفرة / '
    'إجمالي الأصول الحساسة × 100 | منصة التشفير | شهري | مدير حماية البيانات |\n'
    '| 3 | نسبة تغطية DLP للبيانات الحساسة | KPI | ≥ 88% | بيانات محمية بـ '
    'DLP / إجمالي الحساسة × 100 | منصة DLP | شهري | مدير حماية البيانات |\n'
    '| 4 | درجة مخاطر الأطراف الثالثة | KPI | ≤ 3 (منخفض) | متوسط درجة مخاطر '
    'الموردين السيبرانية المقيمة | منصة إدارة الموردين | ربع سنوي | CISO |\n')
SECTION = '## مؤشرات الأداء الرئيسية\n\n' + HDR + ROWS


def _merged():
    reg = resolve_kpi_canonical_registry('cyber')
    return gk.merge_generated_kpis(SECTION, reg, list(reg), default_owner='CISO')


def test_own_targets_and_sources_survive_the_merge():
    by = {r['name']: r for r in _merged()}
    assert by['نضج حوكمة الأمن السيبراني وسياسات معتمدة']['target'] == '≥ 80%'
    assert by['نسبة تغطية تشفير البيانات الحساسة']['target'] == '≥ 97%'
    assert by['نسبة تغطية DLP للبيانات الحساسة']['target'] == '≥ 88%'
    assert by['نسبة تغطية DLP للبيانات الحساسة']['source'] == 'منصة DLP'


def test_indicator_outside_the_catalogue_is_kept_as_kri():
    row = [r for r in _merged() if 'الأطراف الثالثة' in r['name']]
    assert len(row) == 1
    assert row[0]['kpi_type'] == 'KRI'
    assert row[0]['target'] == '≤ 3 (منخفض)'


def test_catalogue_fills_families_the_document_lacks():
    names = [r['name'] for r in _merged()]
    reg = resolve_kpi_canonical_registry('cyber')
    assert len(names) >= len(reg)
    assert any('النسخ الاحتياطي' in n for n in names)


def test_unusable_cells_fall_back_to_the_catalogue():
    bad = SECTION.replace('| ≥ 97% |', '| — |')
    reg = resolve_kpi_canonical_registry('cyber')
    by = {r['name']: r for r in gk.merge_generated_kpis(
        bad, reg, list(reg), default_owner='CISO')}
    assert by['نسبة تغطية تشفير البيانات الحساسة']['target'] == '≥ 95%'


def test_no_kpi_table_means_catalogue_as_before():
    reg = resolve_kpi_canonical_registry('cyber')
    assert gk.merge_generated_kpis('نص بلا جدول', reg, list(reg)) is None
    text, rows, _ = comp._build_kpis_section(
        '', lang='ar', backend={}, domain='Cyber Security')
    # the catalogue families, then the third-party risk indicator the saved
    # document always carries
    assert len(rows) == len(reg) + 1
    assert rows[-1].name == 'درجة مخاطر الأطراف الثالثة'
    assert rows[-1].kpi_type == 'KRI'


def test_third_party_indicator_is_written_once():
    text, rows, _ = comp._build_kpis_section(
        SECTION, lang='ar', backend={}, domain='Cyber Security')
    assert sum('الأطراف الثالثة' in r.name for r in rows) == 1
    for dom in ('Artificial Intelligence', 'Data Management'):
        t2, r2, _ = comp._build_kpis_section(
            '', lang='ar', backend={}, domain=dom)
        assert 'درجة مخاطر الأطراف الثالثة' not in t2


def test_compiled_section_carries_the_document_kpis():
    text, rows, _ = comp._build_kpis_section(
        SECTION, lang='ar', backend={}, domain='Cyber Security')
    assert '| ≥ 80% |' in text and '| ≥ 97% |' in text
    assert 'درجة مخاطر الأطراف الثالثة | KRI |' in text
    assert 'دليل تقييم المؤشر' in text


def test_render_normaliser_keeps_a_stated_percentage_target():
    for name, target in (
            ('نسبة تغطية تشفير البيانات الحساسة', '≥ 97%'),
            ('نسبة تغطية DLP للبيانات الحساسة', '≥ 88%'),
            ('معدل نجاح النسخ الاحتياطي والاستعادة', '≥ 98%')):
        assert psr._derive_kpi_target(name, target, 'ar') == target
        out = psr._normalize_kpi_semantic_row(
            name, 'KPI', target, 'أصول محمية / إجمالي الأصول × 100',
            'منصة خاصة', 'ar', domain='Cyber Security')
        assert out[2] == target and out[4] == 'منصة خاصة'
    assert psr._derive_kpi_target(
        'نسبة تغطية تشفير البيانات الحساسة', '', 'ar').startswith('≥95%')


def test_main_table_source_column_is_read():
    tables = psr.split_kpi_tables(SECTION, 'ar', domain='Cyber Security')
    main = [t for t in tables if t['schema'] == 'kpi_main'][0]
    by = {r[1]: r for r in main['rows']}
    assert by['نضج حوكمة الأمن السيبراني وسياسات معتمدة'][5] == 'إدارة الحوكمة'
    assert by['نضج حوكمة الأمن السيبراني وسياسات معتمدة'][3] == '≥ 80%'


def test_legacy_positional_repair_leaves_the_typed_table_alone():
    import app
    sections = {'kpis': SECTION}
    assert app._prcy19_kpi_rtl_fix(sections, 'ar') == 0
    assert sections['kpis'] == SECTION


def test_formula_cell_drops_the_remark_after_the_dash():
    from release_engine_v3.export_presentation import reconcile_kpis
    blk = {'tables': [{'schema': 'kpi_main', 'title': 'أ', 'header': [],
                       'rows': [['1', 'نسبة تغطية DLP', 'KPI', '≥ 90%',
                                 'بيانات محمية بـ DLP / إجمالي الحساسة × 100 '
                                 '— منع تسرب البيانات وفق ضوابط X',
                                 'منصة DLP', 'شهري', 'م']]}]}
    out, _ = reconcile_kpis(blk, [], 'ar')
    assert out['tables'][0]['rows'][0][4] == \
        'بيانات محمية بـ DLP / إجمالي الحساسة × 100'


def test_kpi_without_a_guide_gets_one_from_its_row():
    from release_engine_v3.export_presentation import ensure_guide_for_every_kpi
    blk = {'tables': [{'schema': 'kpi_main', 'rows': [
        ['1', 'أ', 'KPI', '≥ 90%', 'س / ص × 100', 'منصة', 'شهري', 'م1'],
        ['2', 'درجة مخاطر الأطراف الثالثة', 'KRI', '≤ 3 (منخفض)',
         'متوسط درجة مخاطر الموردين', 'منصة إدارة الموردين', 'ربع سنوي',
         'CISO']]}]}
    guides = [{'title': 'دليل تقييم المؤشر رقم 1: أ', 'schema': 'kpi_guide',
               'header': ['الخطوة', 'الإجراء', 'الأداة / النظام', 'المسؤول',
                          'الناتج'],
               'rows': [['1', 'x', 'منصة', 'م1', 'y']]}]
    out = ensure_guide_for_every_kpi(blk, guides, 'ar')
    assert len(out) == 2
    g = out[1]
    assert g['title'] == 'دليل تقييم المؤشر رقم 2: درجة مخاطر الأطراف الثالثة'
    assert g['schema'] == 'kpi_guide' and len(g['rows']) == 3
    assert 'متوسط درجة مخاطر الموردين' in g['rows'][1][1]
    assert g['rows'][2][1].startswith('≤ 3')
    assert ensure_guide_for_every_kpi(blk, out, 'ar') == out
