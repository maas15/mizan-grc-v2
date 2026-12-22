import professional_strategy_render as psr


def test_inline_pipe_in_prose_becomes_a_slash():
    assert psr._prose_inline_pipes_to_slash(
        'تستند الضوابط إلى ISO 27001 | NIST CSF ضمن النطاق.') == (
        'تستند الضوابط إلى ISO 27001 / NIST CSF ضمن النطاق.')


def test_table_row_lines_are_dropped_and_plain_text_is_kept():
    text = 'فقرة أولى.\n| 1 | أ | ب |\nفقرة ثانية.'
    assert psr._prose_inline_pipes_to_slash(text) == 'فقرة أولى.\nفقرة ثانية.'
    assert psr._prose_inline_pipes_to_slash('نص عادي') == 'نص عادي'
    assert psr._prose_inline_pipes_to_slash('| a | b |') == ''


def test_docmodel_gate_accepts_paragraphs_after_the_conversion():
    raw = ['تلتزم الجهة بـ NCA ECC | ISO 27001 | NIST CSF.',
           'سياق التهديدات: التصيد | برامج الفدية.']
    dirty = {'blocks': {'environment_context': {'paragraphs': raw}}}
    assert psr.prcy47_docmodel_professional_checks(
        dirty, 'en')['environment_table_clean'] is False
    clean = {'blocks': {'environment_context': {'paragraphs': [
        psr._prose_inline_pipes_to_slash(p) for p in raw]}}}
    checks = psr.prcy47_docmodel_professional_checks(clean, 'en')
    assert checks['environment_table_clean'] is True
    assert checks['markdown_residue_after_docmodel'] == 0
