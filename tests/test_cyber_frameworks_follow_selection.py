"""A cyber document names only the frameworks the user selected."""
from release_engine_v3 import framework_selection_projection as fsp

ECC = ['NCA ECC (Essential Cybersecurity Controls)']
BOTH = ECC + ['NCA DCC (Data Cybersecurity Controls)']


def test_projection_applies_only_to_cyber_with_ecc_and_without_dcc():
    assert fsp.dcc_out_of_scope('cyber', ECC) is True
    assert fsp.dcc_out_of_scope('cyber', ['ECC']) is True
    assert fsp.dcc_out_of_scope('cyber', BOTH) is False
    assert fsp.dcc_out_of_scope('cyber', ['DCC']) is False
    assert fsp.dcc_out_of_scope('cyber', []) is False          # nothing selected
    assert fsp.dcc_out_of_scope('cyber', ['ISO 27001']) is False
    assert fsp.dcc_out_of_scope('ai', ECC) is False
    assert fsp.dcc_out_of_scope('data', ECC) is False


def test_dcc_mentions_are_attributed_to_ecc():
    cases = {
        'تحقيق الامتثال لضوابط NCA ECC وNCA DCC': 'تحقيق الامتثال لضوابط NCA ECC',
        'الهوية وحماية البيانات — NCA DCC': 'الهوية وحماية البيانات — NCA ECC',
        'NCA ECC / DCC': 'NCA ECC',
        'NCA ECC / NCA DCC': 'NCA ECC',
        'برنامج امتثال NCA ECC/DCC': 'برنامج امتثال NCA ECC',
        'تطبيق ضوابط DCC للتصنيف': 'تطبيق ضوابط ECC للتصنيف',
        'Comply with NCA ECC and NCA DCC controls': 'Comply with NCA ECC controls',
    }
    for src, want in cases.items():
        out = fsp.project_text(src)
        assert out == want, (src, out)
        assert 'DCC' not in out


def test_text_without_dcc_is_returned_unchanged():
    text = 'تشغيل مركز عمليات الأمن وفق NCA ECC'
    assert fsp.project_text(text) is not None
    assert fsp.project_text(text) == text


def test_nested_models_are_projected():
    model = {'tables': [{'header': ['الإطار'], 'rows': [['NCA DCC'], ['NCA ECC']]}],
             'title': ('NCA DCC — الفجوات', 3)}
    out = fsp.project_obj(model)
    assert out['tables'][0]['rows'] == [['NCA ECC'], ['NCA ECC']]
    assert out['title'] == ('NCA ECC — الفجوات', 3)


def test_compiler_follows_the_selection():
    from release_engine_v3.rel32_compiler import compile_canonical_strategy_document
    for selected, expect_dcc in ((ECC, False), (BOTH, True), ([], True)):
        res = compile_canonical_strategy_document(
            {}, {'lang': 'ar', 'domain': 'cyber',
                 'selected_frameworks': selected})
        blob = '\n'.join(str(v) for v in res.legacy_sections.values())
        assert ('DCC' in blob) is expect_dcc, (selected, expect_dcc)
        assert 'NCA ECC' in blob


# --- phase 1: every domain names only the selected frameworks ---------------

def test_no_projection_without_selection_or_when_defaults_are_selected():
    assert fsp.projection_for('cyber', []) is None
    assert fsp.projection_for('cyber', BOTH) is None
    assert fsp.projection_for('data', ['NDMO', 'PDPL']) is None
    assert fsp.projection_for('ai', ['SDAIA AI Ethics Principles']) is None
    assert fsp.projection_for('global', ['ISO 9001']) is None


def test_other_selection_drops_attributions_and_names_the_selection():
    p = fsp.projection_for('cyber', ['SAMA CSF (Cybersecurity Framework)'])
    assert p.label == 'SAMA CSF' and p.same_family is False
    assert p.text('اعتماد السياسات وفق NCA ECC بشكل دوري') == 'اعتماد السياسات بشكل دوري'
    assert p.text('تحقيق الامتثال لضوابط NCA ECC وNCA DCC') == 'تحقيق الامتثال لضوابط SAMA CSF'
    assert p.text('الهوية وحماية البيانات — NCA DCC') == 'الهوية وحماية البيانات — SAMA CSF'
    assert p.text('NCA ECC / DCC') == 'SAMA CSF'


def test_same_family_keeps_the_attribution_under_the_selected_default():
    p = fsp.projection_for('cyber', ECC)
    assert p.label == 'NCA ECC' and p.same_family is True
    assert p.text('جرد وتصنيف البيانات وفق NCA DCC') == 'جرد وتصنيف البيانات وفق NCA ECC'
    assert p.text('اعتماد السياسات وفق NCA ECC') == 'اعتماد السياسات وفق NCA ECC'


def test_each_domain_default_is_replaced_by_the_selection():
    cases = (
        ('data', ['GDPR (General Data Protection Regulation)'],
         'الامتثال لنظام حماية البيانات الشخصية', 'الامتثال لـ GDPR', ('NDMO', 'PDPL')),
        ('ai', ['NIST AI RMF'], 'الامتثال لمتطلبات SDAIA التنظيمية',
         'الامتثال لمتطلبات NIST AI RMF التنظيمية', ('SDAIA',)),
        ('dt', ['COBIT 2019'], 'مواءمة الخدمات مع DGA', 'مواءمة الخدمات مع COBIT 2019', ('DGA',)),
        ('erm', ['COSO ERM'], 'إطار ISO 31000 معتمد', 'إطار COSO ERM معتمد', ('31000',)),
    )
    for domain, selected, src, want, gone in cases:
        p = fsp.projection_for(domain, selected)
        out = p.text(src)
        assert out == want, (domain, out)
        assert not any(g in out for g in gone)


def test_selection_label_uses_at_most_three_short_names():
    p = fsp.projection_for('cyber', [
        'ISO 27001:2022 (ISMS)', 'NIST CSF 2.0 (Cybersecurity Framework)',
        'CIS Controls v8', 'PCI DSS v4.0'])
    assert p.label == 'ISO 27001:2022 / NIST CSF 2.0 / CIS Controls v8'
    assert p.obj({'rows': [['NCA DCC'], ['x']]}) == {'rows': [[p.label], ['x']]}


def test_compiled_sections_are_rewritten_only_for_the_cyber_same_family_case():
    from release_engine_v3.rel32_compiler import compile_canonical_strategy_document

    def blob(domain, selected):
        res = compile_canonical_strategy_document(
            {}, {'lang': 'ar', 'domain': domain, 'selected_frameworks': selected})
        return '\n'.join(str(v) for v in res.legacy_sections.values())

    assert 'DCC' not in blob('cyber', ECC)
    # other selections keep the canonical text (structural gates read it);
    # the export model is what is projected
    assert 'NCA ECC' in blob('cyber', ['SAMA CSF (Cybersecurity Framework)'])
    assert 'ISO 31000' in blob('erm', ['COSO ERM'])
