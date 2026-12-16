"""A relevant question and an owner-scoped input draft precede generation."""
from __future__ import annotations

import json
import sqlite3

import pytest

from release_engine_v3.strategy_clarification import (
    STRATEGY_CLARIFICATION_FORM, advisory_strategy_request, input_draft,
    submitted_case_priority,
)


@pytest.fixture
def advisory_app(monkeypatch, tmp_path):
    import socket
    def no_network(*args, **kwargs):
        pytest.fail('Clarification tests cannot call a provider')
    monkeypatch.setattr(socket.socket, 'connect', no_network)
    monkeypatch.setattr(socket, 'create_connection', no_network)
    monkeypatch.setenv('ADMIN_PASSWORD', 'offline-only-test')
    monkeypatch.setenv('SECRET_KEY', 'offline-only-test')
    monkeypatch.setenv('DATABASE_URL', 'sqlite:///' + str(tmp_path / 'app.db'))
    monkeypatch.setenv('PYTHON_DOTENV_DISABLED', '1')
    import app
    db = sqlite3.connect(':memory:')
    db.row_factory = sqlite3.Row
    db.executescript('''
        CREATE TABLE form_drafts(
            user_id integer, domain text, form_type text, draft_data text, updated_at text,
            UNIQUE(user_id, domain, form_type));
        CREATE TABLE diagnostic_sessions(
            id integer primary key, user_id integer, domain text, diagnostic_data text);
    ''')
    monkeypatch.setattr(app, 'get_db', lambda: db)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *_: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *_: (True, 0, 10))
    monkeypatch.setattr(app, '_check_strategy_token_quota', lambda *_: None)
    monkeypatch.setattr(app, 'find_active_strategy_task', lambda *_: None)
    monkeypatch.setattr(app, 'generate_ai_content', no_network)
    try:
        yield app, db
    finally:
        db.close()


def payload(lang='ar', **changes):
    return dict({'domain': 'Cyber Security', 'language': lang, 'generation_mode': 'consulting',
                 'doc_subtype': 'technical', 'org_name': 'Synthetic team',
                 'frameworks': ['NCA ECC', 'NCA CCC'], 'technologies': ['SIEM'],
                 'sector': 'Government', 'budget': '1-5m', 'challenges': ''}, **changes)


def invoke(app, path, route, *, user=67, data=None):
    from flask import session
    with app.app.test_request_context(path, method='GET' if data is None else 'POST', json=data):
        session['user_id'] = user
        return app.app.make_response(route())


@pytest.mark.parametrize('lang', ['ar', 'en'])
@pytest.mark.parametrize('sync', [False, True])
def test_missing_priority_is_one_question_with_saved_inputs_and_no_task(advisory_app, monkeypatch, lang, sync):
    app, db = advisory_app
    db.execute("INSERT INTO form_drafts VALUES (67,'Cyber Security','strategy','{}','old')")
    db.commit()
    monkeypatch.setattr(app, 'create_background_task', lambda *args: pytest.fail('unexpected task'))
    route = app.api_generate_strategy if sync else app.api_generate_strategy_async
    path = '/api/generate-strategy' if sync else '/api/generate-strategy-async'
    response = invoke(app, path, route, data=payload(lang, irrelevant_private='do not persist'))
    state = response.json
    assert response.status_code == 422
    assert state['status'] == 'needs_clarification' and state['field'] == 'challenges'
    assert not {'error', 'task_id', 'strategy_id', 'content'} & state.keys()
    assert state['question'].count('؟' if lang == 'ar' else '?') == 1
    assert state['draft_saved'] is True
    url = '/api/drafts?domain=Cyber+Security&form_type=' + STRATEGY_CLARIFICATION_FORM
    values = invoke(app, url, app.api_get_draft).json['draft']
    assert values['org_name'] == 'Synthetic team' and values['generation_mode'] == 'consulting'
    assert values['frameworks'] == ['NCA ECC', 'NCA CCC'] and values['technologies'] == ['SIEM']
    assert 'irrelevant_private' not in values and not {'content', 'strategy_id', 'domain'} & values.keys()
    assert invoke(app, url, app.api_get_draft, user=68).json['draft'] is None
    manual = db.execute("SELECT draft_data FROM form_drafts WHERE form_type='strategy'").fetchone()
    assert json.loads(manual['draft_data']) == {}


def test_resubmit_uses_priority_and_queues_only_after_user_answer(advisory_app, monkeypatch):
    import threading
    app, _ = advisory_app
    queued, dispatched = [], []
    class Thread:
        def __init__(self, *, args, target, daemon):
            self.args = args
        def start(self):
            dispatched.append(self.args)
    monkeypatch.setattr(app, 'create_background_task', lambda *args: queued.append(args))
    monkeypatch.setattr(threading, 'Thread', Thread)
    url = '/api/generate-strategy-async'
    p = payload('en')
    assert invoke(app, url, app.api_generate_strategy_async, data=p).json['status'] == 'needs_clarification'
    assert not queued and not dispatched
    answer = 'Decide how to restore the booking service within its approved window.'
    response = invoke(app, url, app.api_generate_strategy_async, data={**p, 'purpose': answer})
    assert response.status_code == 200 and response.json['task_id']
    assert len(queued) == len(dispatched) == 1
    assert dispatched[0][2]['challenges'] == answer
    assert dispatched[0][2]['frameworks'] == p['frameworks']


@pytest.mark.parametrize(('owner', 'domain', 'answer', 'accepted'), [
    (67, 'Cyber Security', 'Prioritize recovering the booking service.', True),
    (68, 'Cyber Security', 'Do not read this other account’s answer.', False),
    (67, 'Data Management', 'Select retention controls for sensor records.', False),
    (67, 'Cyber Security', 'partial', False),
])
def test_diagnostic_is_not_assumed_grounded_by_id(advisory_app, owner, domain, answer, accepted):
    app, db = advisory_app
    db.execute('INSERT INTO diagnostic_sessions VALUES (41,?,?,?)',
               (owner, domain, json.dumps({'0': answer})))
    db.commit()
    with app.app.test_request_context():
        r = app._strategy_clarification_response(payload(diagnostic_id=41), 67, 'Cyber Security')
    assert (r is None) is accepted


def test_unavailable_draft_storage_does_not_claim_persistence(advisory_app):
    app, db = advisory_app
    db.execute('DROP TABLE form_drafts')
    response = invoke(app, '/api/generate-strategy-async', app.api_generate_strategy_async, data=payload())
    assert response.status_code == 422 and response.json['status'] == 'needs_clarification'
    assert response.json['draft_saved'] is False


def test_only_advisory_strategy_needs_this_priority():
    assert not advisory_strategy_request(payload(generation_mode='drafting'))
    assert not advisory_strategy_request(payload(document_type='risk'))
    assert not advisory_strategy_request({})
    assert not submitted_case_priority(payload(challenges='غير محدد'))
    assert submitted_case_priority(payload(requirements=['Map encryption coverage of finance systems']))
    assert input_draft(payload(csrf_token='must not persist', diagnostic_id=41))['frameworks']
    assert 'csrf_token' not in input_draft(payload(csrf_token='must not persist'))


@pytest.mark.parametrize(('lang', 'target_line', 'fixed', 'number'), [
    ('ar', 'المستهدف: ٩٠٪', 'المستهدف: تشفير ٩٠٪ من الأنظمة الحساسة وتوثيقه في سجل التحقق.', '٩٠٪'),
    ('en', 'Target: 90%', 'Target: 90% of in-scope systems have encryption verified in the asset register.', '90%'),
])
def test_only_unbound_user_target_questions_then_continues_once(
        advisory_app, monkeypatch, lang, target_line, fixed, number):
    import threading
    app, db = advisory_app
    queued = []
    class Thread:
        def __init__(self, *, args, target, daemon):
            self.args = args
        def start(self):
            queued.append(self.args)
    monkeypatch.setattr(threading, 'Thread', Thread)
    monkeypatch.setattr(app, 'create_background_task', lambda *args: None)
    priority = ('أريد قراراً يحدد أولويات حماية الأنظمة الحساسة.' if lang == 'ar'
                else 'Prioritize protecting systems that hold sensitive records.')
    brief = priority + '\n' + target_line
    p = payload(lang, challenges=brief, diagnostic_id=41)
    db.execute("INSERT INTO diagnostic_sessions VALUES (41,67,'Cyber Security',?)",
               (json.dumps({'0': priority}),))
    db.commit()
    path = '/api/generate-strategy-async'
    stopped = invoke(app, path, app.api_generate_strategy_async, data=p)
    assert stopped.status_code == 422 and not queued
    assert stopped.json['reason'] == 'unscoped_user_target'
    assert number in stopped.json['question'] and stopped.json['field'] == 'challenges'
    assert 'task_id' not in stopped.json and stopped.json['draft_saved']
    saved = db.execute("SELECT draft_data FROM form_drafts WHERE user_id=67").fetchone()[0]
    assert json.loads(saved)['challenges'] == brief
    assert json.loads(saved)['_clarification'] == {
        'question': stopped.json['question'], 'reason': 'unscoped_user_target', 'language': lang}
    resumed = invoke(app, path, app.api_generate_strategy_async,
                     data={**p, 'challenges': priority + '\n' + fixed})
    assert resumed.status_code == 200 and len(queued) == 1
    assert queued[0][2]['challenges'] == priority + '\n' + fixed
    assert queued[0][2]['frameworks'] == p['frameworks']


@pytest.mark.parametrize('brief', [
    'Confirmed baseline: 90% of active accounts had MFA verified.',
    'استناداً لسجل الجرد، بلغت نسبة الأنظمة المشفرة ٩٠٪.',
    'المستهدف: تشفير ٩٠٪ من الأنظمة الحساسة.',
    'Priority: recovery; evidence coverage: 90%',
    'Prioritize securing financial records and document unknown evidence.',
])
def test_non_target_percentages_and_scoped_targets_do_not_trigger_question(brief):
    from release_engine_v3.strategy_clarification import unscoped_submitted_target
    assert unscoped_submitted_target(payload(challenges=brief)) == ''


@pytest.mark.parametrize('submitted_domain', ['Cyber Security', 'الأمن السيبراني'])
def test_arabic_page_restores_canonical_clarification_without_touching_manual_drafts(
        advisory_app, submitted_domain):
    from urllib.parse import urlencode
    app, db = advisory_app
    db.execute("INSERT INTO form_drafts VALUES (67,'الأمن السيبراني','strategy',?,'old')",
               (json.dumps({'owner_manual_input': 'not the clarification'}),))
    db.commit()
    brief = 'تحديد أولويات حماية الأنظمة الحساسة.\nالمستهدف: 90%'
    p = payload(domain=submitted_domain, challenges=brief)
    sent = invoke(app, '/api/generate-strategy-async', app.api_generate_strategy_async, data=p)
    assert sent.status_code == 422 and sent.json['draft_saved'] is True
    def reread(domain, form_type=STRATEGY_CLARIFICATION_FORM, user=67):
        url = '/api/drafts?' + urlencode({'domain': domain, 'form_type': form_type})
        return invoke(app, url, app.api_get_draft, user=user)
    ar = reread('الأمن السيبراني')
    assert ar.status_code == 200 and ar.json == reread('Cyber Security').json
    assert ar.json['draft']['challenges'] == brief
    assert ar.json['draft']['_clarification']['question'] == sent.json['question']
    assert reread('الأمن السيبراني', user=68).json['draft'] is None
    assert reread('Data Management').json['draft'] is None
    assert reread('fake-domain').status_code == 400
    assert reread('الأمن السيبراني', 'strategy').json['draft']['owner_manual_input']


@pytest.mark.parametrize(('owner', 'domain', 'removed', 'expected'), [
    (67, 'الأمن السيبراني', False, 41),
    (68, 'Cyber Security', False, None),
    (67, 'Data Management', False, None),
    (67, 'Cyber Security', True, None),
])
def test_reopen_target_question_keeps_only_owned_domain_diagnostic_reference(
        advisory_app, monkeypatch, owner, domain, removed, expected):
    from urllib.parse import urlencode
    import threading
    from release_engine_v3.pr146_gap_sources import advisory_sources, gap_source_prompt
    app, db = advisory_app
    fact = 'DR-17 documents an independent restore test for the public permit service.'
    db.execute('INSERT INTO diagnostic_sessions VALUES (41,?,?,?)',
               (owner, domain, json.dumps({'0': fact})))
    db.commit()
    path = '/api/generate-strategy-async'
    draft_payload = payload(challenges='أريد حماية الأنظمة الحساسة.\nالمستهدف: 90%', diagnostic_id=41)
    paused = invoke(app, path, app.api_generate_strategy_async, data=draft_payload)
    assert paused.json['reason'] == 'unscoped_user_target'
    if removed:
        db.execute('DELETE FROM diagnostic_sessions WHERE id=41')
        db.commit()
    url = '/api/drafts?' + urlencode({'domain': 'الأمن السيبراني',
                                    'form_type': STRATEGY_CLARIFICATION_FORM})
    saved = invoke(app, url, app.api_get_draft).json['draft']
    assert saved.get('diagnostic_id') == expected
    assert fact not in json.dumps(saved)  # only a reference, never copied answers
    queued = []
    class Thread:
        def __init__(self, *, args, target, daemon):
            self.args = args
        def start(self):
            queued.append(self.args)
    monkeypatch.setattr(threading, 'Thread', Thread)
    monkeypatch.setattr(app, 'create_background_task', lambda *args: None)
    next_payload = {**draft_payload, 'diagnostic_id': saved.get('diagnostic_id'),
                    'challenges': 'حماية الأنظمة الحساسة؛ المستهدف: تشفير 90% من الأنظمة الحساسة.'}
    resumed = invoke(app, path, app.api_generate_strategy_async, data=next_payload)
    assert resumed.status_code == 200 and len(queued) == 1
    _, worker_owner, worker_data = queued[0]
    assert worker_owner == 67 and worker_data['frameworks'] == draft_payload['frameworks']
    assert worker_data['diagnostic_id'] == expected
    worker_ref = app._owned_strategy_diagnostic_id(worker_data['diagnostic_id'], worker_owner, 'Cyber Security')
    evidence = db.execute('SELECT * FROM diagnostic_sessions WHERE id=? AND user_id=?',
                          (worker_ref, worker_owner)).fetchone()
    advisory = advisory_sources(dict(evidence), ['What did the independent test find?']) if evidence else {}
    assert (fact in gap_source_prompt(worker_data, advisory=advisory)) is (expected == 41)
