"""Section repair prompts carry what the user entered about the organisation.

A staging strategy for a bank listed SIEM and MFA as missing although the user
had marked both as in place, and named none of the four stated challenges: the
gap section had been written again by a call that did not receive them.
"""
import os
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('SECRET_KEY', 'x' * 40)
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault(
    'DATABASE_PATH', os.path.join(tempfile.mkdtemp(), 'test.db'))

import app as A  # noqa: E402
from release_engine_v3 import org_facts  # noqa: E402

CHALLENGES = ('احتيال على بوابة المدفوعات، وأجهزة الصراف الآلي على شبكة '
              'الفروع نفسها')
SECTIONS = ('vision', 'pillars', 'environment', 'gaps', 'roadmap', 'kpis',
            'confidence')


def _capture(monkeypatch):
    prompts = []

    def fake(prompt, *a, **k):
        prompts.append(prompt)
        return ''
    monkeypatch.setattr(A, 'generate_ai_content', fake)
    return prompts


def _repair(section, lang='ar'):
    try:
        A.ai_repair_strategy_section(
            section_key=section, sections={}, lang=lang,
            domain_context=A.get_strategy_domain_context(
                'Cyber Security', lang, selected_frameworks=['NCA ECC']),
            org_name='بنك', sector='بنوك/مالي')
    except A.RepairError:
        pass


@pytest.mark.parametrize('section', SECTIONS)
def test_every_repaired_section_receives_the_facts(monkeypatch, section):
    prompts = _capture(monkeypatch)
    with A.app.test_request_context():
        org_facts.remember(
            challenges=CHALLENGES, technologies=['SIEM', 'MFA'])
        _repair(section)
    assert prompts
    assert all(CHALLENGES in p and 'SIEM, MFA' in p for p in prompts)


def test_gap_repair_asks_for_a_row_per_challenge():
    facts = org_facts.build(challenges=CHALLENGES)
    assert 'صف فجوة مستقلاً' in org_facts.prompt_block(facts, 'gaps', 'ar')
    assert 'صف فجوة مستقلاً' not in org_facts.prompt_block(
        facts, 'kpis', 'ar')
    assert 'one gap row per stated challenge' in org_facts.prompt_block(
        facts, 'gaps', 'en')


def test_no_block_without_facts(monkeypatch):
    for value in ('', 'Not specified', 'غير محدد', None):
        assert org_facts.prompt_block(
            org_facts.build(challenges=value), 'gaps', 'ar') == ''
    assert org_facts.prompt_block(None, 'gaps', 'ar') == ''
    prompts = _capture(monkeypatch)
    _repair('gaps')
    assert prompts and 'حقائق المنظمة كما أدخلها' not in prompts[0]


def test_facts_do_not_reach_the_next_request(monkeypatch):
    prompts = _capture(monkeypatch)
    with A.app.test_request_context():
        org_facts.remember(challenges=CHALLENGES)
    with A.app.test_request_context():
        _repair('gaps')
    assert prompts and CHALLENGES not in prompts[0]


def test_technologies_are_listed_once():
    facts = org_facts.build(technologies=['SIEM', 'MFA'],
                            additional_tech='SIEM، WAF')
    assert facts['technologies'] == ['SIEM', 'MFA', 'WAF']


def test_every_rewrite_in_a_generation_request_has_the_facts(monkeypatch):
    """Real route, first draft broken: whatever call writes a section again
    receives the form's challenges and technologies."""
    prompts = []

    def fake(prompt, *a, **k):
        prompts.append(prompt)
        if len(prompts) == 1:
            return ('## 1. الرؤية والأهداف الاستراتيجية\n\nنص قصير.\n\n'
                    '## 4. تحليل الفجوات\n\n| # | الفجوة | الوصف |\n'
                    '|---|---|---|\n| 1 | فجوة | — |\n')
        return ''
    monkeypatch.setattr(A, 'generate_ai_content', fake)
    with A.app.app_context():
        db = A.get_db()
        db.execute("INSERT OR IGNORE INTO users(username,email,password_hash)"
                   " VALUES('orgfacts','orgfacts@x.test','x')")
        db.commit()
        uid = db.execute("SELECT id FROM users WHERE username='orgfacts'"
                         ).fetchone()[0]
    client = A.app.test_client()
    with client.session_transaction() as s:
        s.update(user_id=uid, username='orgfacts', role='user')
    client.post('/api/generate-strategy', json={
        'domain': 'Cyber Security', 'language': 'ar', 'org_name': 'بنك',
        'sector': 'بنوك/مالي', 'size': 'كبيرة',
        'budget': '5-20 مليون ريال',
        'frameworks': ['NCA ECC (Essential Cybersecurity Controls)'],
        'maturity_level': 'initial', 'challenges': CHALLENGES,
        'technologies': ['SIEM', 'MFA'], 'additional_tech': 'WAF',
        'org_structure': 'centralized', 'doc_subtype': 'technical',
        'generation_mode': 'drafting'})
    assert len(prompts) > 1
    for prompt in prompts[1:]:
        assert CHALLENGES in prompt, prompt[:200]
        assert 'SIEM' in prompt and 'MFA' in prompt
