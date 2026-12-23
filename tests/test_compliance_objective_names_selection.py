"""The compliance objective names the frameworks the user selected.

Seen on staging: cyber strategy with ISO 27001 + NIST CSF selected refused at
save with ``selected_framework_compliance_objective_missing:ISO27001,NIST_CSF``
because the catalogue's compliance objective names NCA ECC / NCA DCC.
"""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('OPENAI_API_KEY', '')

import pytest

from release_engine_v3 import framework_selection_projection as fsp
from release_engine_v3.rel32_compiler import compile_canonical_strategy_document

NON_DEFAULT = [
    ['NIST CSF 2.0 (Cybersecurity Framework)', 'ISO 27001:2022 (ISMS)'],
    ['ISO 27001:2022 (ISMS)'],
    ['NIST CSF 2.0 (Cybersecurity Framework)'],
    ['SAMA CSF (Cybersecurity Framework)'],
    ['NCA CSCC (Critical Systems Cybersecurity Controls)'],
    ['NCA CCC (Cloud Cybersecurity Controls)'],
]
ECC = ['NCA ECC (Essential Cybersecurity Controls)']
BOTH = ECC + ['NCA DCC (Data Cybersecurity Controls)']


def _compiled(selected, domain='cyber'):
    return compile_canonical_strategy_document(
        {}, {'lang': 'ar', 'domain': domain, 'selected_frameworks': selected})


@pytest.mark.parametrize('selected', NON_DEFAULT)
def test_save_gate_finds_the_compliance_objective(selected):
    import app as app_module
    res = _compiled(selected)
    assert res.passed
    missing = app_module._compute_missing_compliance_objective(
        res.legacy_sections, selected, domain='Cyber Security', lang='ar')
    assert missing == []


def test_only_the_compliance_row_changes():
    base = _compiled([]).legacy_sections['vision'].split('\n')
    new = _compiled(NON_DEFAULT[0]).legacy_sections['vision'].split('\n')
    assert len(base) == len(new)
    diff = [(a, b) for a, b in zip(base, new) if a != b]
    assert len(diff) == 1
    old_row, new_row = diff[0]
    assert 'NCA ECC' in old_row
    assert 'NCA' not in new_row.split('|')[2]
    assert 'NIST CSF 2.0 / ISO 27001:2022' in new_row
    assert new_row.count('|') == old_row.count('|')


@pytest.mark.parametrize('selected', [[], ECC, BOTH])
def test_default_and_same_family_selections_keep_their_row(selected):
    vision = _compiled(selected).legacy_sections['vision']
    assert 'الأطر المختارة والامتثال لها' not in vision
    assert 'NCA ECC' in vision


def test_data_domain_names_its_selection_too():
    import app as app_module
    for domain, display, selected in (
            ('data', 'Data Management', ['GDPR']),
            ('data', 'Data Management', ['NDMO'])):
        res = _compiled(selected, domain)
        vision = res.legacy_sections['vision']
        proj = fsp.projection_for(domain, selected)
        if proj is None:
            continue
        assert f'الأطر المختارة والامتثال لها: {proj.label}' in vision, domain
        assert res.passed, domain
        assert app_module._compute_missing_compliance_objective(
            res.legacy_sections, selected, domain=display, lang='ar') == []


def test_more_than_three_selected_frameworks_are_all_covered():
    import app as app_module
    selected = ['ISO 27001:2022 (ISMS)', 'NIST CSF 2.0 (Cybersecurity Framework)',
                'SAMA CSF (Cybersecurity Framework)',
                'NCA CSCC (Critical Systems Cybersecurity Controls)',
                'NCA CCC (Cloud Cybersecurity Controls)']
    res = _compiled(selected)
    assert app_module._compute_missing_compliance_objective(
        res.legacy_sections, selected, domain='Cyber Security', lang='ar') == []
