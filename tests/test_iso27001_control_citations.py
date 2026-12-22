"""Phase 2 — with ISO/IEC 27001 selected, rows cite Annex A controls."""
import re

from release_engine_v3 import framework_control_maps as fcm


def test_applies_to_cyber_with_iso27001_selected_only():
    assert fcm.iso27001_selected('cyber', ['ISO 27001:2022 (ISMS)']) is True
    assert fcm.iso27001_selected('cyber', ['NCA ECC', 'ISO/IEC 27001']) is True
    assert fcm.iso27001_selected('cyber', ['NCA ECC']) is False
    assert fcm.iso27001_selected('cyber', []) is False
    assert fcm.iso27001_selected('data', ['ISO 27001:2022 (ISMS)']) is False


def test_capabilities_map_to_the_checked_annex_a_controls():
    cases = {
        'تفعيل DLP ومراقبة التسرب': ('A.8.12',),
        'تصنيف وجرد البيانات الحساسة': ('A.5.12', 'A.5.13'),
        'تطبيق التشفير وإدارة المفاتيح': ('A.8.24',),
        'تطبيق IAM/PAM/MFA': ('A.5.15', 'A.5.16', 'A.5.17', 'A.5.18', 'A.8.2', 'A.8.5'),
        'تشغيل SOC وSIEM': ('A.8.15', 'A.8.16'),
        'تأسيس CSIRT وخطط الاستجابة': ('A.5.24', 'A.5.25', 'A.5.26', 'A.5.27'),
        'برنامج إدارة الثغرات': ('A.8.8',),
        'برنامج التوعية الأمنية': ('A.6.3',),
        'تأسيس إدارة الأمن السيبراني وتعيين CISO': ('A.5.1', 'A.5.2'),
        'إجراءات المعالجة | نسبة الامتثال | مخاطر معالجة': ('A.5.10', 'A.5.12'),
        'Deploy SOC and SIEM monitoring': ('A.8.15', 'A.8.16'),
        'Vulnerability management programme': ('A.8.8',),
    }
    for text, want in cases.items():
        assert fcm.iso27001_controls_for(text) == want, text


def test_unknown_capability_and_substrings_do_not_match():
    assert fcm.iso27001_controls_for('شيء آخر') == ()
    # "associated" contains "soc" but is not the SOC
    assert fcm.iso27001_controls_for('associated assets register') == ()


def test_every_cited_control_has_a_checked_title():
    cited = {c for _f, _k, controls in fcm._ISO27001_FAMILIES for c in controls}
    assert cited <= set(fcm.ISO27001_CONTROL_TITLES_EN)
    assert all(re.fullmatch(r'A\.[5-8]\.\d{1,2}', c) for c in cited)


def test_framework_cells_cite_controls_and_unknown_rows_are_kept():
    table = {'header': ['المرحلة', 'المبادرة', 'الإطار المرتبط'],
             'rows': [['1', 'تشغيل SOC وSIEM', 'ISO 27001:2022'],
                      ['2', 'مبادرة غير معروفة', 'ISO 27001:2022']]}
    out = fcm.cite_iso27001_in_table(table)
    assert out['rows'][0][2] == 'ISO 27001: A.8.15, A.8.16'
    assert out['rows'][1][2] == 'ISO 27001:2022'
    # applying it twice changes nothing
    assert fcm.cite_iso27001_in_table(out)['rows'] == out['rows']


def test_blocks_roadmap_and_traceability_split_tables_are_cited():
    blocks = {
        'roadmap': {'tables': [{'header': ['المبادرة', 'الإطار المرتبط'],
                                'rows': [['برنامج إدارة الثغرات', 'X']]}]},
        'traceability_matrix': {'split_tables': [
            {'header': ['الإطار المرجعي', 'مجال القدرة', 'الفجوة'],
             'rows': [['X', 'التشفير', 'ضعف ضوابط التشفير وإدارة المفاتيح']]}]},
    }
    out = fcm.cite_iso27001_in_blocks(blocks)
    assert out['roadmap']['tables'][0]['rows'][0][1] == 'ISO 27001: A.8.8'
    assert out['traceability_matrix']['split_tables'][0]['rows'][0][0] == 'ISO 27001: A.8.24'
