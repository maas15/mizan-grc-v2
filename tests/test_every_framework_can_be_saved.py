"""Every framework the page offers can pass the save gate in its own domain.

Seen on staging: an AI strategy was refused after a full run because no
section used the words the gate looks for ("مراقبة النماذج").
"""
import os
import tempfile

import pytest

for _k, _v in {'ADMIN_PASSWORD': 'x', 'SECRET_KEY': 'k' * 40, 'OPENAI_API_KEY': '',
               'DATABASE_PATH': os.path.join(tempfile.mkdtemp(), 't.db')}.items():
    os.environ.setdefault(_k, _v)

import app as A  # noqa: E402
from release_engine_v3.framework_selection_projection import (  # noqa: E402
    apply_selected_framework_guarantees,
)

DOMAINS = {'cyber': 'Cyber Security', 'data': 'Data Management',
           'ai': 'Artificial Intelligence', 'dt': 'Digital Transformation',
           'global': 'Global Standards', 'erm': 'Enterprise Risk Management'}
OFFERED = [(d, f) for d in DOMAINS for f in A.DOMAIN_FRAMEWORKS_FLAT.get(d, [])]


def _bare(lang):
    """AI text that never uses a framework's own words."""
    if lang == 'ar':
        return {'vision': '## 1. الرؤية\n\n| # | الهدف | المستهدف | المبرر | الإطار الزمني |\n'
                          '|---|---|---|---|---|\n| 1 | تأسيس وحدة | اعتماد الهيكل | قيادة | 6 أشهر |\n'
                          '| 2 | رفع الكفاءة | 80% | حاجة | 12 شهراً |\n',
                'environment': '## 3. البيئة\n\nنص عام.\n', 'pillars': 'نص', 'gaps': 'نص',
                'roadmap': 'نص', 'kpis': 'نص', 'confidence': 'نص'}
    return {'vision': '## 1. Vision\n\n| # | Objective | Target | Rationale | Timeframe |\n'
                      '|---|---|---|---|---|\n| 1 | Set up a unit | Approved | Lead | 6 months |\n'
                      '| 2 | Raise efficiency | 80% | Need | 12 months |\n',
            'environment': '## 3. Environment\n\nPlain text.\n', 'pillars': 'x', 'gaps': 'x',
            'roadmap': 'x', 'kpis': 'x', 'confidence': 'x'}


@pytest.mark.parametrize('lang', ['ar', 'en'])
@pytest.mark.parametrize('code,framework', OFFERED)
def test_selection_statements_satisfy_the_gate(code, framework, lang):
    if code == 'cyber' and ('ECC' in framework or 'DCC' in framework):
        pytest.skip('the cyber catalogue itself is written for ECC and DCC')
    s = _bare(lang)
    apply_selected_framework_guarantees(s, DOMAINS[code], [framework], lang)
    assert A._compute_missing_selected_framework_coverage(
        s, [framework], domain=DOMAINS[code], lang=lang) == []
    assert A._compute_missing_compliance_objective(
        s, [framework], domain=DOMAINS[code], lang=lang) == []


def test_other_data_frameworks_are_not_audited_as_ndmo():
    for label in ('Data Governance Act (DGA)', 'COBIT 2019 (Data Governance)',
                  'DAMA DMBOK (Data Management)', 'SDAIA Data Classification Policy'):
        assert 'NDMO' not in A._resolve_selected_frameworks([label], 'Data Management')
    assert A._resolve_selected_frameworks(
        ['NDMO Data Governance Framework'], 'Data Management') == ['NDMO']


def test_only_the_selected_scope_is_written():
    s = _bare('ar')
    apply_selected_framework_guarantees(
        s, 'الذكاء الاصطناعي', ['SDAIA AI Ethics Principles'], 'ar')
    assert '**نطاق SDAIA:**' in s['environment']
    assert 'NIST' not in s['environment'] and 'ISO' not in s['environment']
    before = dict(s)
    apply_selected_framework_guarantees(
        s, 'الذكاء الاصطناعي', ['SDAIA AI Ethics Principles'], 'ar')
    assert s == before


@pytest.mark.parametrize('text', ['متابعة أداء النموذج بعد التشغيل', 'رصد انحراف النماذج',
                                  'model drift is reviewed monthly'])
def test_usual_wordings_of_model_monitoring_count(text):
    s = dict(_bare('ar'), gaps='حوكمة الذكاء الاصطناعي، التحيز، الشفافية، إشراف بشري، ' + text)
    assert A._compute_missing_selected_framework_coverage(
        s, ['SDAIA AI Ethics Principles'], domain='Artificial Intelligence', lang='ar') == []
