"""Each selected framework brings its own requirements, and only its own.

Seen on staging: a bank strategy with NCA ECC and SAMA CSF was refused with
``selected_framework_coverage_missing:SAMA:third_party_risk`` because nothing
in the document was written for SAMA CSF and the AI did not use those words.
"""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'x' * 40)

import pytest  # noqa: E402

import app as app_module  # noqa: E402
import professional_strategy_render as psr  # noqa: E402
from release_engine_v3 import framework_requirements as fr  # noqa: E402
from release_engine_v3 import framework_selection_projection as fsp  # noqa: E402,E501
from release_engine_v3.rel32_compiler import (  # noqa: E402
    compile_canonical_strategy_document,
)

ECC = 'NCA ECC (Essential Cybersecurity Controls)'
DCC = 'NCA DCC (Data Cybersecurity Controls)'
OTHERS = {
    'SAMA CSF': 'SAMA CSF (Cybersecurity Framework)',
    'SAMA BCM': 'SAMA BCM (Business Continuity Management)',
    'NCA TCC': 'NCA TCC (Telework Cybersecurity Controls)',
    'NCA CCC': 'NCA CCC (Cloud Cybersecurity Controls)',
    'NCA CSCC': 'NCA CSCC (Critical Systems Cybersecurity Controls)',
    'NCA OTCC': 'NCA OTCC (Operational Technology Cybersecurity Controls)',
}


def _generated():
    """What the AI may write: ECC wording, nothing about the other one."""
    return {
        'vision': (
            '## الرؤية والأهداف الاستراتيجية\n\n'
            '| # | الهدف الاستراتيجي | المستهدف القابل للقياس | المبرر | الإطار الزمني |\n'
            '|---|---|---|---|---|\n'
            '| 1 | تأسيس حوكمة الأمن السيبراني | اعتماد هيكل CISO | قيادة | 6 أشهر |\n'
            '| 2 | تحقيق الامتثال الكامل لضوابط NCA ECC | امتثال 90% | متطلب | 18 شهراً |\n'),
        'pillars': 'الحوكمة، IAM، SIEM، إدارة الثغرات، الاستجابة للحوادث، التعافي من الكوارث',
        'environment': '## البيئة التنظيمية والتهديدات\n\nمتطلبات تنظيمية.\n',
        'gaps': 'فجوات', 'roadmap': 'مبادرات', 'kpis': 'مؤشرات',
        'confidence': 'استمرارية الأعمال',
    }


@pytest.mark.parametrize('short', OTHERS)
@pytest.mark.parametrize('with_ecc', [True, False])
def test_generated_text_passes_the_selection_gates(short, with_ecc):
    selected = ([ECC] if with_ecc else []) + [OTHERS[short]]
    sections = _generated()
    fsp.apply_selected_framework_guarantees(
        sections, 'Cyber Security', selected, 'ar')
    assert app_module._compute_missing_selected_framework_coverage(
        sections, selected, domain='Cyber Security', lang='ar') == []
    assert app_module._compute_missing_compliance_objective(
        sections, selected, domain='Cyber Security', lang='ar') == []
    assert short in sections['environment']
    snapshot = dict(sections)
    fsp.apply_selected_framework_guarantees(
        sections, 'Cyber Security', selected, 'ar')
    assert sections == snapshot


@pytest.mark.parametrize('short', OTHERS)
def test_compiled_strategy_has_the_frameworks_own_initiative_only(short):
    selected = [ECC, OTHERS[short]]
    out = compile_canonical_strategy_document({}, dict(
        domain='cyber', lang='ar', document_type='strategy',
        selected_frameworks=selected)).legacy_sections
    text = '\n'.join(str(v) for v in out.values())
    rows = [ln for ln in out['roadmap'].splitlines() if '| متطلب ' in ln]
    assert len(rows) == 1 and f'متطلب {short}:' in rows[0]
    assert rows[0].rstrip(' |').endswith(short)
    for other in set(OTHERS) - {short}:
        assert other not in text


@pytest.mark.parametrize('selected', [[ECC], [ECC, DCC], []])
def test_default_selection_gets_nothing_extra(selected):
    assert fr.selected_requirements('cyber', selected) == []
    assert fr.selected_requirements('data', [OTHERS['NCA CCC']]) == []


@pytest.mark.parametrize('name,keys', [
    ('NCA OTCC', []), ('NCA TCC', ['TCC']), ('SAMA CSF', ['SAMA']),
    ('SAMA BCM', ['SAMA_BCM'])])
def test_names_are_not_confused(name, keys):
    assert app_module._resolve_selected_frameworks(
        [OTHERS[name]], 'Cyber Security') == keys


def test_renderer_keeps_the_initiative_and_its_framework():
    r = fr.roadmap_rows('cyber', [OTHERS['NCA OTCC']])[0]
    row = ['المرحلة 2: تمكين وتشغيل', '7-18 شهر', r['name'], r['owner'],
           r['output'], r['framework']]
    rows, _ = psr.build_roadmap_render_spec([row], 'ar', domain='cyber')
    assert (r['name'], 'NCA OTCC') in [(x[2], x[5]) for x in rows]
    assert psr._compact_roadmap_row(row, 'ar')[5] == 'NCA OTCC'


def test_initiatives_fit_a_roadmap_cell():
    for r in fr.roadmap_rows('cyber', OTHERS.values()):
        assert len(r['name']) <= 70 and len(r['owner']) <= 24


def test_scope_lists_every_selected_framework():
    selected = [ECC, OTHERS['NCA OTCC'], 'PCI DSS v4.0']
    keys = app_module._resolve_selected_frameworks(selected, 'Cyber Security')
    assert app_module._named_scope_frameworks(
        selected, keys, 'Cyber Security') == ['ECC', 'NCA OTCC', 'PCI DSS v4.0']
    assert app_module._named_scope_frameworks([ECC], ['ECC'], 'cyber') == [
        'ECC']
