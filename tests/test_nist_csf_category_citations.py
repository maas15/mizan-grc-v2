"""Phase 2 — with NIST CSF 2.0 selected, rows cite CSF Categories."""
from release_engine_v3 import framework_control_maps as fcm

NIST = ['NIST CSF 2.0 (Cybersecurity Framework)']


def test_core_has_six_functions_and_22_categories():
    cats = fcm.NIST_CSF_CATEGORIES
    assert len(cats) == 22
    assert [c[2] for c in cats] == [
        'GV.OC', 'GV.RM', 'GV.RR', 'GV.PO', 'GV.OV', 'GV.SC',
        'ID.AM', 'ID.RA', 'ID.IM',
        'PR.AA', 'PR.AT', 'PR.DS', 'PR.PS', 'PR.IR',
        'DE.CM', 'DE.AE',
        'RS.MA', 'RS.AN', 'RS.CO', 'RS.MI',
        'RC.RP', 'RC.CO']
    assert {c[0] for c in cats} == {'GV', 'ID', 'PR', 'DE', 'RS', 'RC'}
    mapped = {c for cs in fcm._NIST_CSF_BY_FAMILY.values() for c in cs}
    assert mapped <= {c[2] for c in cats}


def test_selection_is_nist_csf_only_not_other_csf_frameworks():
    assert fcm.nist_csf_selected('cyber', NIST) is True
    assert fcm.nist_csf_selected('cyber', ['SAMA CSF (Cybersecurity Framework)']) is False
    assert fcm.nist_csf_selected('data', NIST) is False
    assert fcm.active_control_maps('cyber', NIST + ['ISO 27001:2022 (ISMS)']) == [
        'iso27001', 'nist_csf']
    assert fcm.active_control_maps('cyber', ['NCA ECC']) == []


def test_capabilities_map_to_csf_categories():
    cases = {
        'تطبيق IAM/PAM/MFA': ('PR.AA',),
        'تشغيل SOC وSIEM': ('DE.CM', 'DE.AE'),
        'تأسيس CSIRT وخطط الاستجابة': ('RS.MA', 'RS.AN', 'RS.CO', 'RS.MI'),
        'برنامج التوعية الأمنية': ('PR.AT',),
        'تطبيق التشفير وإدارة المفاتيح': ('PR.DS',),
        'استمرارية الأعمال': ('PR.IR', 'RC.RP', 'RC.CO'),
        'تفعيل لجنة حوكمة الأمن السيبراني': ('GV.RR', 'GV.PO', 'GV.OV'),
        'شيء آخر': (),
    }
    for text, want in cases.items():
        assert fcm.nist_csf_categories_for(text) == want, text


def test_initiative_name_decides_before_its_description():
    table = {'header': ['المبادرة', 'الوصف', 'الإطار المرتبط'],
             'rows': [['تشغيل SOC/SIEM', 'تشغيل مركز العمليات والاستجابة', 'NIST CSF 2.0']]}
    out = fcm.cite_controls_in_table(table, ['nist_csf'])
    assert out['rows'][0][2] == 'NIST CSF: DE.CM, DE.AE'


def test_two_selected_frameworks_are_both_cited_once():
    table = {'header': ['المبادرة', 'الإطار المرتبط'],
             'rows': [['برنامج إدارة الثغرات', 'ISO 27001:2022 / NIST CSF 2.0']]}
    out = fcm.cite_controls_in_table(table, ['iso27001', 'nist_csf'])
    assert out['rows'][0][1] == 'ISO 27001: A.8.8 · NIST CSF: ID.RA, PR.PS'
    assert fcm.cite_controls_in_table(out, ['iso27001', 'nist_csf'])['rows'] == out['rows']


def test_coverage_table_names_initiatives_and_states_what_is_not_covered():
    blocks = {
        'roadmap': {'tables': [{'header': ['المرحلة', 'المبادرة'],
                                'rows': [['1', 'تشغيل SOC وSIEM'],
                                         ['2', 'تطبيق IAM/PAM/MFA']]}]},
        'strategic_pillars': {'pillar_blocks': [
            {'title': 'x', 'table': {'rows': [['فريق CSIRT', 'تأسيس', 'م', 'ق']]}}]},
    }
    t = fcm.nist_csf_coverage_table(blocks, 'ar')
    assert len(t['rows']) == 22 and len(t['header']) == 4
    by = {r[1].split(' — ')[0]: r[2] for r in t['rows']}
    assert by['DE.CM'] == 'تشغيل SOC وSIEM'
    assert by['PR.AA'] == 'تطبيق IAM/PAM/MFA'
    assert by['RS.MA'] == 'فريق CSIRT'
    assert by['GV.SC'] == 'غير مغطاة في هذه الاستراتيجية'
    en = fcm.nist_csf_coverage_table(blocks, 'en')
    assert en['rows'][5][2] == 'Not covered by this strategy'
    assert en['rows'][0][0] == 'Govern (GV)'


def test_apply_control_maps_adds_each_appendix_once_with_consecutive_letters():
    blocks = {'appendices': {'gap_action_tables': [{}], 'kpi_guide_tables': [{}]},
              'roadmap': {'tables': []}}
    out = fcm.apply_control_maps(blocks, ['iso27001', 'nist_csf'], 'ar')
    out = fcm.apply_control_maps(out, ['iso27001', 'nist_csf'], 'ar')
    titles = [t['title'] for t in out['appendices']['framework_tables']]
    assert len(titles) == 2
    assert titles[0].startswith('ملحق هـ — ') and 'ISO/IEC 27001' in titles[0]
    assert titles[1].startswith('ملحق و — ') and 'NIST CSF 2.0' in titles[1]
    assert fcm.apply_control_maps(blocks, [], 'ar') is blocks
