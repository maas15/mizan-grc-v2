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
    out = ge.add_escalation_to_rows(rows, 'ar', 'ai', framework_label='SDAIA')
    assert len(out[0]) == 5
    assert out[0][3].startswith('يرفع تقاريره إلى رئيس حوكمة')
    assert out[0][4] == 'SDAIA'
    assert out[1] == rows[1]


def test_five_cell_rows_are_never_touched():
    row = ('CISO', 'scope', 'acc', 'Reports to the board', 'NCA ECC')
    assert ge.add_escalation_to_rows([row], 'en', 'ai') == [row]
