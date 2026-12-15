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
