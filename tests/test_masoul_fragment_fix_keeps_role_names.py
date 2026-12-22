import professional_strategy_render as psr


def test_official_role_names_are_left_as_written():
    for text in ('يقابل دور «مسؤول الالتزام» في مبادئ سدايا',
                 'دور «مسؤول الذكاء الاصطناعي المسؤول» (RAIO)',
                 'يرفع تقاريره إلى مسؤول الإشراف البشري',
                 'المسؤول التنفيذي'):
        assert psr.prcy47_fix_ar_fragments(text) == text


def test_split_header_fragment_is_still_repaired():
    assert psr.prcy47_fix_ar_fragments('| مسؤول ال |') == '| المسؤول |'
    assert psr.prcy47_fix_ar_fragments('مسؤول ال') == 'المسؤول'
    assert psr.prcy47_fix_ar_fragments('|مسؤول ال|') == '|المسؤول|'
