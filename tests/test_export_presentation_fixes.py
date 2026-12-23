"""Defects seen in the document exported on staging on 2026-12-23
(Arabic cyber strategy, ISO 27001 + NIST CSF) and their fixes."""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('OPENAI_API_KEY', '')

from release_engine_v3 import export_presentation as ep
from release_engine_v3 import framework_control_maps as fcm

ISO_NIST = ['NIST CSF 2.0 (Cybersecurity Framework)', 'ISO 27001:2022 (ISMS)']


# 1 — registry codes are not shown to the reader
def test_framework_codes_become_names_but_lookup_fields_keep_them():
    blocks = {
        'executive_summary': {'summary_grid': {
            'purpose': 'مواءمة مع 2 من الأطر: ISO27001, NIST_CSF.',
            'frameworks': ['ISO27001', 'NIST_CSF']}},
        'scope_frameworks': {
            'frameworks': [{'key': 'ISO27001', 'display': 'ISO/IEC 27001'}],
            'frameworks_keys': ['ISO27001', 'NIST_CSF']},
        'appendices': {'entries': [('• NIST_CSF', 'NIST Cybersecurity Framework')]},
    }
    out = ep.polish_export_blocks(blocks, ISO_NIST, 'ar')
    grid = out['executive_summary']['summary_grid']
    assert grid['frameworks'] == ['ISO 27001', 'NIST CSF']
    assert 'ISO27001' not in grid['purpose'] and 'NIST_CSF' not in grid['purpose']
    assert out['appendices']['entries'][0][0] == '• NIST CSF'
    assert out['scope_frameworks']['frameworks'][0]['key'] == 'ISO27001'
    assert out['scope_frameworks']['frameworks_keys'] == ['ISO27001', 'NIST_CSF']


def test_scope_heading_drops_a_code_but_keeps_an_acronym():
    assert ep.scope_framework_heading('ISO27001', 'ISO/IEC 27001', 'ar') == 'ISO/IEC 27001'
    assert ep.scope_framework_heading('NIST_CSF', 'NIST Cybersecurity Framework', 'en') \
        == 'NIST Cybersecurity Framework'
    assert ep.scope_framework_heading(
        'ECC', 'NCA ECC (Essential Cybersecurity Controls)', 'ar') \
        == 'NCA ECC (Essential Cybersecurity Controls) (ECC)'


# 2 — comparison signs are not left to be mirrored
def test_arabic_comparisons_are_written_in_words():
    assert ep.bind_comparison_signs('≤ 4 ساعات يحقق SLA') == 'لا يتجاوز 4 ساعات يحقق SLA'
    assert ep.bind_comparison_signs('< 4 ساعات') == 'أقل من 4 ساعات'
    assert ep.bind_comparison_signs('≥90%') == 'لا يقل عن 90%'
    assert ep.bind_comparison_signs('أو ≥95% للمستخدمين') == 'أو لا يقل عن 95% للمستخدمين'
    # no number after the sign: left alone
    assert ep.bind_comparison_signs('> ملاحظة') == '> ملاحظة'


def test_model_keeps_the_signs_the_kpi_gates_read():
    blocks = {'kpi_kri_framework': {'tables': [{
        'schema': 'kpi_main', 'rows': [['1', 'x', 'KPI', '< 4 ساعات']]}]}}
    out = ep.polish_export_blocks(blocks, ISO_NIST, 'ar')
    assert out['kpi_kri_framework']['tables'][0]['rows'][0][3] == '< 4 ساعات'


def test_final_render_text_words_the_comparison_for_arabic_only():
    import app as app_module
    assert 'أقل من 4' in app_module._prepare_final_render_text('< 4 ساعات', 'ar')
    assert '<' in app_module._prepare_final_render_text('< 4 hours', 'en')


# 3 — the drafting banner is not printed as raw blockquote lines
def test_blockquote_banner_is_dropped_from_vision_prose():
    blocks = {'vision_objectives': {'paragraphs': [
        '> 🟡 مسودة أولية — قيد المراجعة\n> هذه الوثيقة تم توليدها في وضع الصياغة.',
        'الرؤية الاستراتيجية: تسعى المنظمة إلى…']}}
    out = ep.polish_export_blocks(blocks, [], 'ar')
    assert out['vision_objectives']['paragraphs'] == [
        'الرؤية الاستراتيجية: تسعى المنظمة إلى…']


# 4 — one group per heading in the traceability matrix
def test_same_title_traceability_groups_are_merged():
    t = lambda rows: {'schema': 'trace_fw_gap', 'title': 'NIST CSF 2.0 / ISO 27001:2022 — الفجوات',
                      'header': ['الإطار', 'القدرة', 'الفجوة'], 'rows': rows,
                      'bound_rows': [{'gap': r[2]} for r in rows]}
    other = {'schema': 'trace_fw_init', 'title': 'NIST CSF 2.0 / ISO 27001:2022 — المبادرات',
             'header': ['الإطار', 'المبادرة'], 'rows': [['a', 'b']]}
    merged = ep.merge_same_title_tables(
        [t([['f', 'c', 'g1']]), other, t([['f', 'c', 'g2']]), dict(other, rows=[['c', 'd']])])
    assert [m['title'] for m in merged] == [
        'NIST CSF 2.0 / ISO 27001:2022 — الفجوات',
        'NIST CSF 2.0 / ISO 27001:2022 — المبادرات']
    assert [r[2] for r in merged[0]['rows']] == ['g1', 'g2']
    assert len(merged[0]['bound_rows']) == 2
    assert merged[1]['rows'] == [['a', 'b'], ['c', 'd']]


# 5, 9 — confidence section
def test_risk_treatment_does_not_repeat_the_owner_and_label_joins_its_text():
    blocks = {'confidence_risk_register': {
        'paragraphs': ['درجة الثقة: 75%', 'مبررات التقييم:\nتقييم مبني على اكتمال المدخلات.'],
        'tables': [{'schema': 'risk_register',
                    'header': ['#', 'المخاطر', 'الاحتمالية', 'التأثير', 'خطة المعالجة', 'المالك'],
                    'rows': [['1', 'امتثال', 'متوسط', 'عالٍ',
                              'تنفيذ برنامج امتثال مع مراجعات ربع سنوية — المالك: مدير الامتثال',
                              'مدير الامتثال']]}]}}
    out = ep.polish_export_blocks(blocks, [], 'ar')['confidence_risk_register']
    assert out['paragraphs'][1] == 'مبررات التقييم: تقييم مبني على اكتمال المدخلات.'
    assert out['tables'][0]['rows'][0][4] == 'تنفيذ برنامج امتثال مع مراجعات ربع سنوية'
    assert out['tables'][0]['rows'][0][5] == 'مدير الامتثال'


# 6 — adopted standards are not described as binding regulation
def test_voluntary_selection_is_not_called_binding():
    para = ('**السياق التنظيمي:** يفرض الإطار التنظيمي المُطبَّق على منظمتي — وعلى رأسه '
            'متطلبات NIST CSF 2.0, ISO 27001:2022 المعمول بها في قطاع حكومي — التزامات '
            'محدّدة على حوكمة الأمن السيبراني. وتشمل الأطر التنظيمية المختارة الملزمة '
            'لمنظمتي: NIST CSF 2.0, ISO 27001:2022.')
    assert ep.selection_is_voluntary(ISO_NIST)
    out = ep.voluntary_wording(para, 'ar')
    assert 'يفرض' not in out and 'الملزمة' not in out
    assert 'اختيارًا' in out and 'NIST CSF 2.0, ISO 27001:2022' in out
    # a regulator's framework keeps its wording
    for selected in (['NCA ECC (Essential Cybersecurity Controls)'],
                     ISO_NIST + ['SAMA CSF (Cybersecurity Framework)'], []):
        assert not ep.selection_is_voluntary(selected)
        blocks = {'environment_context': {'paragraphs': [para]}}
        assert ep.polish_export_blocks(
            blocks, selected, 'ar')['environment_context']['paragraphs'] == [para]


# 7 — every gap guide names its gap
def test_unnumbered_gap_guides_get_their_number_and_gap_name():
    guides = [{'title': 'دليل تطبيق الفجوة 1: ضعف ضوابط منع تسرب البيانات', 'rows': []},
              {'title': 'دليل تطبيق الفجوة — حوكمة CISO', 'rows': []}]
    names = ['ضعف ضوابط منع تسرب البيانات', 'غياب وظيفة CISO وهيكل الحوكمة']
    out = ep.number_gap_guides(guides, names)
    assert out[0]['title'] == guides[0]['title']
    assert out[1]['title'] == 'دليل تطبيق الفجوة 2: غياب وظيفة CISO وهيكل الحوكمة'
    # counts differ: nothing is guessed
    assert ep.number_gap_guides(guides, names[:1]) == guides


# 8 — a KPI guide quotes the KPI's own target
def test_kpi_guide_threshold_follows_the_kpi_target():
    guides = [{'title': 'دليل تقييم المؤشر رقم 1: متوسط زمن الاكتشاف',
               'rows': [['1', 'استخراج أوقات الكشف', 'SIEM', 'مدير SOC', 'سجلات'],
                        ['3', '≤ 15 دقيقة يدل على كشف فعّال', '—', 'مدير SOC', 'تقرير']]},
              {'title': 'دليل تقييم المؤشر رقم 3: نضج الحوكمة',
               'rows': [['3', 'تحقيق الهدف يدل على نضج الحوكمة', '—', 'CISO', 'تقرير']]}]
    out = ep.align_kpi_guide_thresholds(guides, {'1': '< 4 ساعات', '3': '100%'})
    assert out[0]['rows'][1][1] == '< 4 ساعات يدل على كشف فعّال'
    assert out[0]['rows'][0] == guides[0]['rows'][0]
    assert out[1] == guides[1]


# pillars: the controls sit under the title, not inside it
def test_pillar_controls_go_on_a_reference_line():
    blocks = {'strategic_pillars': {'pillar_blocks': [{
        'title': 'الحماية والكشف والاستجابة',
        'table': {'header': ['المبادرة', 'الوصف', 'المخرج المتوقع', 'المسؤول'],
                  'rows': [['تشغيل SOC/SIEM', 'تشغيل مركز عمليات الأمن', 'مركز SOC', 'مدير SOC'],
                           ['فريق CSIRT', 'تأسيس فريق الاستجابة للحوادث', 'فريق CSIRT', 'قائد CSIRT']]}}]}}
    out = fcm.cite_controls_in_pillar_titles(blocks, ['iso27001', 'nist_csf'])
    pb = out['strategic_pillars']['pillar_blocks'][0]
    assert pb['title'] == 'الحماية والكشف والاستجابة'
    assert pb['reference'].startswith('ISO 27001: ') and 'NIST CSF: ' in pb['reference']
    assert '…' not in pb['reference']
    again = fcm.cite_controls_in_pillar_titles(out, ['iso27001', 'nist_csf'])
    assert again['strategic_pillars']['pillar_blocks'][0] == pb


def test_coverage_cell_lists_distinct_initiatives_in_full():
    assert fcm._distinct_names(['تطبيق IAM/PAM/MFA', 'IAM/PAM/MFA', 'تشغيل SOC']) \
        == ['تطبيق IAM/PAM/MFA', 'تشغيل SOC']


# ---- second staging check (same document, exported from My documents) ------

def test_voluntary_wording_handles_vowelled_text():
    para = ('وتشمل الأُطر التنظيمية المختارة المُلزِمة لـمنظمتي: '
            'NIST CSF 2.0، ISO 27001:2022.')
    out = ep.voluntary_wording(para, 'ar')
    assert 'المُلزِمة' not in out and 'الملزمة' not in out
    assert out.startswith('وتشمل المعايير المرجعية المختارة لـمنظمتي')


def test_roadmap_rows_follow_phase_order_and_keep_order_inside_a_phase():
    t = {'header': ['المرحلة', 'المبادرة'],
         'rows': [['المرحلة 1: تأسيس', 'a'], ['المرحلة 2: تمكين', 'b'],
                  ['المرحلة 3: تحسين', 'c'], ['المرحلة 2: تمكين', 'd']],
         'bound_rows': [{'i': 'a'}, {'i': 'b'}, {'i': 'c'}, {'i': 'd'}]}
    out = ep.sort_roadmap_rows_by_phase(t)
    assert [r[1] for r in out['rows']] == ['a', 'b', 'd', 'c']
    assert [b['i'] for b in out['bound_rows']] == ['a', 'b', 'd', 'c']
    # a row without a phase number: the table is left as it is
    odd = {'rows': [['المرحلة 2', 'x'], ['تمهيد', 'y'], ['المرحلة 1', 'z']]}
    assert ep.sort_roadmap_rows_by_phase(odd) is odd


def _kpi_fixture():
    shared = '(عدد الأصول أو البيانات الحساسة المحمية بالتشفير و DLP ÷ إجمالي) × 100'
    block = {'tables': [
        {'schema': 'kpi_main', 'rows': [
            ['7', 'معدل فشل اختبارات التصيد الاحتيالي', 'KRI', 'أقل من 5%',
             'المشاركون الناجحون / إجمالي المشاركين × 100', 'LMS / HR'],
            ['10', 'نسبة تغطية تشفير البيانات الحساسة', 'KPI', '≥95%', shared, 'x'],
            ['11', 'نسبة تغطية DLP للبيانات الحساسة', 'KPI', '≥95%', shared, 'x']]},
        {'schema': 'kpi_formula', 'rows': [
            ['7', 'معدل فشل اختبارات التصيد الاحتيالي',
             'المشاركون الناجحون / إجمالي المشاركين × 100', 'LMS / HR'],
            ['10', 'نسبة تغطية تشفير البيانات الحساسة', shared, 'x'],
            ['11', 'نسبة تغطية DLP للبيانات الحساسة', shared, 'x']]}]}
    guides = [
        {'title': 'دليل تقييم المؤشر رقم 7: معدل نجاح تمارين التوعية ومقاومة التصيد',
         'rows': [['2', 'تطبيق صيغة الاحتساب: المشاركون الناجحون / إجمالي المشاركين × 100', 'a', 'b', 'c'],
                  ['3', '≥ 85% يدل على وعي فعّال', '—', 'b', 'c']]},
        {'title': 'دليل تقييم المؤشر رقم 10: نسبة تغطية تشفير البيانات الحساسة',
         'rows': [['2', 'تطبيق صيغة الاحتساب: أصول مشفرة / إجمالي الأصول الحساسة × 100', 'a', 'b', 'c']]},
        {'title': 'دليل تقييم المؤشر رقم 11: نسبة تغطية DLP للبيانات الحساسة',
         'rows': [['2', 'تطبيق صيغة الاحتساب: بيانات محمية بـ DLP / إجمالي الحساسة × 100 — منع تسرب البيانات وفق ضوابط NIST CSF 2.0', 'a', 'b', 'c']]}]
    return block, guides


def test_kpi_table_formula_table_and_guides_agree():
    block, guides = _kpi_fixture()
    out_block, out_guides = ep.reconcile_kpis(block, guides, 'ar')
    main = {r[0]: r for r in out_block['tables'][0]['rows']}
    ftab = {r[0]: r for r in out_block['tables'][1]['rows']}
    # 10 and 11 no longer share one formula
    assert main['10'][4] == 'أصول مشفرة / إجمالي الأصول الحساسة × 100'
    assert main['11'][4] == 'بيانات محمية بـ DLP / إجمالي الحساسة × 100'
    assert ftab['10'][2] == main['10'][4] and ftab['11'][2] == main['11'][4]
    # the failure KRI counts failures, in the table, the formula table, the guide
    assert 'فشلوا' in main['7'][4] and 'الناجحون' not in main['7'][4]
    assert ftab['7'][2] == main['7'][4]
    g7 = out_guides[0]
    assert g7['title'] == 'دليل تقييم المؤشر رقم 7: معدل فشل اختبارات التصيد الاحتيالي'
    assert g7['rows'][0][1] == 'تطبيق صيغة الاحتساب: ' + main['7'][4]
    # targets are untouched (the KPI gates read them)
    assert main['7'][3] == 'أقل من 5%' and main['10'][3] == '≥95%'


def test_whole_pass_makes_the_phishing_guide_quote_the_kpi_target():
    block, guides = _kpi_fixture()
    out = ep.polish_export_blocks(
        {'kpi_kri_framework': block,
         'appendices': {'kpi_guide_tables': guides}}, ISO_NIST, 'ar')
    g7 = out['appendices']['kpi_guide_tables'][0]
    assert g7['rows'][1][1] == 'أقل من 5% يدل على وعي فعّال'


def test_coverage_cell_treats_slash_and_waw_spellings_as_one_initiative():
    assert fcm._distinct_names(
        ['تشغيل SOC و SIEM', 'تشغيل SOC/SIEM', 'الرصد والمراقبة']) \
        == ['تشغيل SOC و SIEM', 'الرصد والمراقبة']


# --- remaining items after the second staging check -------------------------

def test_reletter_subheading_follows_position():
    from release_engine_v3.export_presentation import reletter_subheading
    assert reletter_subheading('ب. جدول مؤشرات الأداء الرئيسية', 0) == \
        'أ. جدول مؤشرات الأداء الرئيسية'
    assert reletter_subheading('أ. أدلة تقييم مؤشرات الأداء', 2) == \
        'ج. أدلة تقييم مؤشرات الأداء'
    assert reletter_subheading('B. KPI table', 0) == 'A. KPI table'
    assert reletter_subheading('جدول بلا حرف', 1) == 'جدول بلا حرف'


def test_every_nist_category_has_a_covering_action():
    from release_engine_v3 import framework_control_maps as m
    cats = {row[1] for row in m._NIST_CSF_CATEGORIES} \
        if hasattr(m, '_NIST_CSF_CATEGORIES') else set()
    acts = m.NIST_CSF_CATEGORY_ACTIONS
    assert len(acts) == 22
    for cid, (ar, en) in acts.items():
        assert ar.strip() and en.strip(), cid
    if cats:
        assert cats <= set(acts)
