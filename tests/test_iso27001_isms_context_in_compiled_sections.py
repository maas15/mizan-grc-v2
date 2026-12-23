"""ISO/IEC 27001 selected: the compiled strategy states the ISMS it runs in.

Seen on staging: a cyber strategy with ISO 27001 + NIST CSF selected was
refused at save with ``selected_framework_coverage_missing:ISO27001:isms``
and ``:risk_assessment`` because the generic catalogue never mentions either.
"""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('OPENAI_API_KEY', '')

import pytest

from release_engine_v3 import framework_control_maps as fcm
from release_engine_v3.rel32_compiler import compile_canonical_strategy_document

ISO = ['ISO 27001:2022 (ISMS)']
ISO_NIST = ['NIST CSF 2.0 (Cybersecurity Framework)', 'ISO 27001:2022 (ISMS)']
ECC = ['NCA ECC (Essential Cybersecurity Controls)']


def _sections(selected, lang='ar', domain='cyber'):
    res = compile_canonical_strategy_document(
        {}, {'lang': lang, 'domain': domain, 'selected_frameworks': selected})
    return res.legacy_sections


@pytest.mark.parametrize('selected', [ISO, ISO_NIST])
@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_save_gate_finds_isms_and_risk_assessment(selected, lang):
    import app as app_module
    sections = _sections(selected, lang)
    missing = app_module._compute_missing_selected_framework_coverage(
        sections, selected, domain='Cyber Security', lang=lang)
    assert [m for m in missing if m[0] == 'ISO27001'] == []


def test_paragraph_is_in_environment_once_and_without_pipes():
    sections = _sections(ISO_NIST)
    env = sections['environment']
    assert env.count('سياق نظام إدارة أمن المعلومات') == 1
    para = [p for p in env.split('\n\n') if 'سياق نظام إدارة' in p][0]
    assert '|' not in para
    again, changed = fcm.add_iso27001_isms_context(
        sections, 'cyber', ISO_NIST, 'ar')
    assert changed is False and again['environment'] == env


def test_not_added_when_iso27001_is_not_selected():
    for selected in (ECC, [], ['SAMA CSF (Cybersecurity Framework)'],
                     ['NIST CSF 2.0 (Cybersecurity Framework)']):
        blob = '\n'.join(str(v) for v in _sections(selected).values())
        assert 'ISMS' not in blob, selected
    # other domains never get it
    data = _sections(ISO, domain='data')
    assert 'سياق نظام إدارة أمن المعلومات' not in '\n'.join(
        str(v) for v in data.values())


# --- NIST CSF: the six Functions are stated ---------------------------------

NIST = ['NIST CSF 2.0 (Cybersecurity Framework)']


@pytest.mark.parametrize('selected', [NIST, ISO_NIST])
def test_save_gate_finds_every_nist_csf_function(selected):
    import app as app_module
    sections = _sections(selected)
    missing = app_module._compute_missing_selected_framework_coverage(
        sections, selected, domain='Cyber Security', lang='ar')
    assert missing == []
    env = sections['environment']
    assert env.count('سياق إطار NIST للأمن السيبراني') == 1
    para = [p for p in env.split('\n\n') if 'سياق إطار NIST' in p][0]
    assert '|' not in para


def test_nist_paragraph_not_added_for_sama_csf_or_other_selections():
    for selected in (ECC, [], ['SAMA CSF (Cybersecurity Framework)'], ISO):
        blob = '\n'.join(str(v) for v in _sections(selected).values())
        assert 'سياق إطار NIST' not in blob, selected
