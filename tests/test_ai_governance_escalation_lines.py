"""AI governance roles get a reporting / escalation line."""
from release_engine_v3 import governance_escalation as ge


def test_every_arabic_role_has_a_line_that_names_who_it_reports_to():
    assert len(ge.AI_ESCALATION_AR) == 12
    for role, line in ge.AI_ESCALATION_AR.items():
        assert line.startswith('يرفع تقاريره إلى'), role


def test_arabic_and_english_tables_cover_the_same_number_of_roles():
    assert len(ge.AI_ESCALATION_AR) == len(ge.AI_ESCALATION_EN)


def test_reporting_targets_are_roles_or_bodies_that_exist():
    known = set(ge.AI_ESCALATION_AR) | {
        'لجنة حوكمة الذكاء الاصطناعي', 'الإدارة التنفيذية'}
    for role, line in ge.AI_ESCALATION_AR.items():
        assert any(k in line for k in known if k != role), role


def test_lookup_is_exact_for_arabic_and_case_insensitive_for_english():
    assert ge.escalation_line('مهندس MLOps', 'ar') == (
        'يرفع تقاريره إلى مدير AI Ops')
    assert ge.escalation_line('  Model   Risk Manager ', 'en').startswith(
        'Reports to the Head of AI Governance')
    assert ge.escalation_line('دور غير معروف', 'ar') == ''
    assert ge.escalation_line('مهندس MLOps', 'ar', domain='data') == ''


def test_rows_are_extended_only_for_known_roles():
    rows = [
        ('مدير مخاطر النماذج', 'نسبة اكتمال جرد النماذج', 'مساءل'),
        ('مالك غير معروف', 'بند', 'مساءل'),
    ]
    out = ge.add_escalation_to_rows(rows, 'ar', 'ai', framework_label='NIST AI RMF')
    assert len(out[0]) == 5
    assert out[0][3].startswith('يرفع تقاريره إلى رئيس حوكمة')
    assert out[0][4] == 'NIST AI RMF'
    assert out[1] == rows[1]


def test_five_cell_rows_are_never_touched():
    row = ('CISO', 'scope', 'acc', 'Reports to the board', 'NCA ECC')
    assert ge.add_escalation_to_rows([row], 'en', 'ai') == [row]


def test_every_role_has_an_accountability_statement_in_both_languages():
    assert set(ge.AI_ACCOUNTABILITY_AR) == set(ge.AI_ESCALATION_AR)
    assert set(ge.AI_ACCOUNTABILITY_EN) == set(ge.AI_ESCALATION_EN)
    for role, text in ge.AI_ACCOUNTABILITY_AR.items():
        assert text.startswith('مساءَل عن'), role
    for role, text in ge.AI_ACCOUNTABILITY_EN.items():
        assert text.startswith('Accountable for'), role


def test_statements_are_specific_to_each_role():
    assert len(set(ge.AI_ACCOUNTABILITY_AR.values())) == 12
    assert len(set(ge.AI_ACCOUNTABILITY_EN.values())) == 12


def test_known_role_gets_its_own_statement_in_the_row():
    generic = 'مساءَل عن تنفيذ ومتابعة البند المحدد ضمن الإطار العام للحوكمة.'
    rows = [('مهندس MLOps', 'نسبة نماذج بانحراف مقبول', generic),
            ('مالك غير معروف', 'بند', generic)]
    out = ge.add_escalation_to_rows(rows, 'ar', 'ai', framework_label='NIST AI RMF')
    assert out[0][2] == ge.AI_ACCOUNTABILITY_AR['مهندس MLOps']
    assert out[0][2] != generic
    assert out[1][2] == generic


# --- SDAIA AI Ethics Principles structure ---------------------------------

def _sdaia_rows(lang='ar'):
    from release_engine_v3 import governance_escalation as g
    if lang == 'ar':
        rows = [('رئيس حوكمة الذكاء الاصطناعي', 'أ', 'عام'),
                ('قائد امتثال الذكاء الاصطناعي', 'ب', 'عام'),
                ('مهندس MLOps', 'ج', 'عام'),
                ('دور غير معروف', 'د', 'عام')]
    else:
        rows = [('Head of AI Governance', 'a', 'generic'),
                ('AI Compliance Lead', 'b', 'generic'),
                ('MLOps Engineer', 'c', 'generic'),
                ('Unknown role', 'd', 'generic')]
    return g, g.add_escalation_to_rows(rows, lang, 'ai', 'SDAIA / NIST AI RMF')


def test_sdaia_adds_head_of_entity_first_and_assessor_last():
    for lang in ('ar', 'en'):
        g, out = _sdaia_rows(lang)
        head = g.SDAIA_HEAD_AR if lang == 'ar' else g.SDAIA_HEAD_EN
        assessor = g.SDAIA_ASSESSOR_AR if lang == 'ar' else g.SDAIA_ASSESSOR_EN
        assert out[0][0] == head and len(out[0]) == 5
        assert out[-1][0] == assessor and len(out[-1]) == 5
        assert ('سدايا' in out[0][3]) or ('SDAIA' in out[0][3])


def test_sdaia_compliance_reports_directly_to_head_of_entity_not_committee():
    g, out = _sdaia_rows('ar')
    by_role = {r[0]: r for r in out}
    comp = by_role['قائد امتثال الذكاء الاصطناعي']
    assert g.SDAIA_HEAD_AR in comp[3] and 'لجنة' not in comp[3]
    top = by_role['رئيس حوكمة الذكاء الاصطناعي']
    assert g.SDAIA_HEAD_AR in top[3] and 'لجنة' not in top[3]
    # approval belongs to the head of the entity, not the governance head
    assert 'اعتماد' in by_role[g.SDAIA_HEAD_AR][2]
    assert 'مساءَل عن اعتماد' not in top[2]


def test_sdaia_structure_keeps_operational_and_unknown_rows():
    g, out = _sdaia_rows('ar')
    by_role = {r[0]: r for r in out}
    assert by_role['مهندس MLOps'][3] == g.AI_ESCALATION_AR['مهندس MLOps']
    assert len(by_role['دور غير معروف']) == 3


def test_without_sdaia_nothing_is_added_and_committee_lines_stay():
    from release_engine_v3 import governance_escalation as g
    rows = [('رئيس حوكمة الذكاء الاصطناعي', 'أ', 'عام')]
    out = g.add_escalation_to_rows(rows, 'ar', 'ai', 'NIST AI RMF')
    assert len(out) == 1
    assert out[0][3] == g.AI_ESCALATION_AR['رئيس حوكمة الذكاء الاصطناعي']


def test_sdaia_rows_are_not_duplicated_when_already_present():
    from release_engine_v3 import governance_escalation as g
    rows = [(g.SDAIA_HEAD_AR, 'أ', 'عام'),
            ('رئيس حوكمة الذكاء الاصطناعي', 'ب', 'عام')]
    out = g.add_escalation_to_rows(rows, 'ar', 'ai', 'SDAIA')
    assert [r[0] for r in out].count(g.SDAIA_HEAD_AR) == 1


def test_sdaia_raio_is_the_ai_ethics_officer():
    from release_engine_v3 import governance_escalation as g
    rows = [('مسؤول أخلاقيات الذكاء الاصطناعي', 'أ', 'عام'),
            ('رئيس حوكمة الذكاء الاصطناعي', 'ب', 'عام')]
    by_role = {r[0]: r for r in
               g.add_escalation_to_rows(rows, 'ar', 'ai', 'SDAIA')}
    assert 'RAIO' in by_role['مسؤول أخلاقيات الذكاء الاصطناعي'][3]
    assert 'RAIO' not in by_role['رئيس حوكمة الذكاء الاصطناعي'][3]
    en = g.add_escalation_to_rows(
        [('AI Ethics Officer', 'a', 'g')], 'en', 'ai', 'SDAIA')
    assert 'Responsible AI Officer' in [r for r in en if r[0] == 'AI Ethics Officer'][0][3]
