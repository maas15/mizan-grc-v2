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
