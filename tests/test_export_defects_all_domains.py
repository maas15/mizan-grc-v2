"""Export defects found while checking the cyber and ERM Arabic documents."""
import professional_strategy_render as psr
from release_engine_v3 import governance_escalation as ge


# --- pillars: the section heading is not a pillar title ---------------------

def test_section_heading_is_not_rendered_as_a_pillar_title():
    text = ('## 2. الركائز الاستراتيجية\n\nفقرة تمهيدية.\n\n'
            '### حوكمة المخاطر\n\n'
            '| المبادرة | الوصف | المخرج المتوقع | المسؤول |\n|---|---|---|---|\n'
            '| إطار | وصف | مخرج | رئيس إدارة المخاطر |\n')
    blocks = psr._parse_pillar_block_chunks(text, 'ar')
    titles = [b['title'] for b in blocks]
    assert '2. الركائز الاستراتيجية' not in titles
    assert titles[0] == '' and blocks[0]['paragraphs'] == ['فقرة تمهيدية.']
    assert titles[1] == 'حوكمة المخاطر' and blocks[1]['table']['rows']


def test_heading_only_intro_is_dropped():
    text = ('## 2. Strategic Pillars\n\n### Pillar 1: Governance\n\n'
            '| # | Initiative | Description | Expected Deliverable |\n'
            '|---|---|---|---|\n| 1 | A | B | C |\n')
    blocks = psr._parse_pillar_block_chunks(text, 'en')
    assert [b['title'] for b in blocks] == ['Pillar 1: Governance']


# --- current state: summary of the gap table --------------------------------

_GAPS_AR = ('| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
            '| 1 | ضعف التصنيف | و | متوسطة | مفتوحة |\n'
            '| 2 | غياب لجنة الحوكمة | و | عالية | مفتوحة |\n'
            '| 3 | غياب سجل المخاطر | و | حرجة | مفتوحة |\n')


def test_current_state_summary_counts_gaps_and_names_high_priority_first():
    out = psr.current_state_summary_from_gaps(_GAPS_AR, 'ar')
    assert 'عدد الفجوات المحددة في تحليل الفجوات: 3' in out
    assert 'منها 2 بأولوية عالية أو حرجة' in out
    assert 'غياب لجنة الحوكمة' in out and 'غياب سجل المخاطر' in out
    assert 'ضعف التصنيف' not in out


def test_current_state_summary_english_and_no_table():
    gaps = ('| # | Gap | Description | Priority |\n|---|---|---|---|\n'
            '| 1 | No AI office | d | Critical |\n| 2 | No inventory | d | Low |\n')
    out = psr.current_state_summary_from_gaps(gaps, 'en')
    assert 'lists 2 gaps, 1 of them rated high or critical' in out
    assert 'No AI office' in out
    assert psr.current_state_summary_from_gaps('نص بلا جدول', 'ar') == ''


# --- roadmap: linked framework outside cyber ---------------------------------

def _road():
    return {'schema': 'roadmap',
            'header': ['المرحلة', 'الفترة', 'المبادرة', 'المسؤول',
                       'المخرج المتوقع', 'الإطار المرتبط'],
            'rows': [['1', '1-6', 'أ', 'م', 'خ', '—'],
                     ['2', '7-18', 'ب', 'م', 'خ', 'COSO ERM']]}


def test_empty_linked_framework_takes_the_selected_frameworks():
    out = psr.fill_roadmap_linked_framework(_road(), ['ISO31000'], 'erm')
    assert out['rows'][0][5] == 'ISO 31000'
    assert out['rows'][1][5] == 'COSO ERM'


def test_cyber_and_unselected_roadmaps_are_left_alone():
    assert psr.fill_roadmap_linked_framework(_road(), ['NCA ECC'], 'cyber')['rows'][0][5] == '—'
    assert psr.fill_roadmap_linked_framework(_road(), [], 'erm')['rows'][0][5] == '—'


# --- governance: registry lines for data / dt / erm --------------------------

def test_erm_roles_take_accountability_and_escalation_from_the_registry():
    generic = 'مساءَل عن تنفيذ ومتابعة البند المحدد ضمن الإطار العام للحوكمة.'
    rows = [('رئيس إدارة المخاطر', 'بند', generic),
            ('مدير سجل المخاطر', 'بند', generic),
            ('دور غير معروف', 'بند', generic)]
    out = ge.add_registry_lines_to_rows(rows, 'ar', 'erm', ['ISO 31000'])
    assert out[0][2].startswith('مساءَل أمام الإدارة العليا ولجنة المخاطر عن')
    assert out[0][3] == 'تقرير ربع سنوي للجنة المخاطر'
    assert out[0][4] == 'ISO 31000'
    assert out[1][2].startswith('مساءَل أمام رئيس إدارة المخاطر عن')
    assert out[2] == rows[2]


def test_registry_framework_not_selected_falls_back_to_the_selection():
    rows = [('مالك المخاطر', 'بند', 'عام')]          # registry: COSO ERM
    out = ge.add_registry_lines_to_rows(rows, 'ar', 'erm', ['ISO 31000'])
    assert out[0][4] == 'ISO 31000'


def test_data_role_matches_registry_name_with_latin_suffix():
    rows = [('مسؤول حماية البيانات الشخصية', 'بند', 'عام')]
    out = ge.add_registry_lines_to_rows(rows, 'ar', 'data', ['NDMO', 'PDPL'])
    assert len(out[0]) == 5 and out[0][4] == 'PDPL'
    assert 'PDPL' in out[0][2]


def test_registry_lines_do_not_touch_english_ai_or_five_cell_rows():
    rows = [('رئيس إدارة المخاطر', 'بند', 'عام')]
    assert ge.add_registry_lines_to_rows(rows, 'en', 'erm', ['ISO 31000']) == rows
    assert ge.add_registry_lines_to_rows(rows, 'ar', 'ai', ['SDAIA']) == rows
    five = [('رئيس إدارة المخاطر', 'a', 'b', 'c', 'd')]
    assert ge.add_registry_lines_to_rows(five, 'ar', 'erm', []) == five
