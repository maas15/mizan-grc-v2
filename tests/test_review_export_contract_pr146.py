"""Fail-closed review parsing and authoritative UI state using real route bodies.

Load only the relevant app functions to avoid unrelated import-time providers.
HTTP context, JSON serialization and persistence use Flask and SQLite; the AI
response is the sole review dependency replaced in these regressions.
"""
import ast
import copy
import json
from pathlib import Path
import sqlite3
import sys
from types import SimpleNamespace

from flask import Flask, jsonify, request, session
import pytest

ROOT = Path(__file__).resolve().parents[1]
FUNCTIONS = {
    '_artifact_ui_state', '_check_state_transition', '_parse_quality_review_response',
    '_review_input_for_artifact', '_review_input_prompt', '_partial_quality_review_response',
    'api_review_document', 'api_review_document_v2', '_enforce_export_gate', 'api_export_gate_check',
    '_quick_structural_check', 'api_artifact_status_enforced',
    'generate_ai_content', '_generate_openai', '_estimate_prompt_tokens',
    'clean_ai_response', '_ensure_table_blank_lines', 'repair_table_rows',
    'split_phase_label_from_rows', 'fix_pillar_initiative_tables',
    'fix_strategic_objectives_table', 'fix_kpi_main_table', 'fix_confidence_tables',
    'fix_workstream_raci_tables', 'fix_gap_impl_tables', 'fix_kpi_assessment_tables',
    '_fix_kpi_chunk_tables', '_normalize_export_table_rows',
}


@pytest.fixture(scope='module')
def route_code():
    tree = ast.parse((ROOT / 'app.py').read_text())
    nodes = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in FUNCTIONS:
            item = copy.deepcopy(node)
            item.decorator_list = []
            nodes.append(item)
    assert {node.name for node in nodes} == FUNCTIONS
    return compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])),
                   str(ROOT / 'app.py'), 'exec')


@pytest.fixture
def api(route_code):
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    conn.executescript('''
        CREATE TABLE strategies (
            id INTEGER PRIMARY KEY, user_id INTEGER, artifact_status TEXT,
            publishability_score REAL, reviewer_notes TEXT, content TEXT, domain TEXT,
            language TEXT, org_name TEXT, sector TEXT);
        INSERT INTO strategies VALUES (21, 1, 'draft', 44, NULL, '', 'Cyber Security', 'en', 'Test Org', 'Government');
        CREATE TABLE document_reviews (
            user_id INTEGER, doc_type TEXT, doc_id INTEGER, domain TEXT,
            publishability_score REAL, quality_issues TEXT, recommendation TEXT, passed INTEGER);
        CREATE TABLE traceability_records (
            user_id INTEGER, artifact_type TEXT, artifact_id INTEGER);
        INSERT INTO traceability_records VALUES (1, 'strategy', 21);
        CREATE TABLE evidence_gaps (
            user_id INTEGER, artifact_type TEXT, artifact_id INTEGER,
            gap_title TEXT, severity TEXT, resolution_status TEXT);
    ''')
    conn.execute("UPDATE strategies SET content=? WHERE id=21", ('Saved strategy. ' * 24,))
    app = Flask(__name__)
    app.secret_key = 'test-only-review-state'
    ns = {
        'json': json, 'jsonify': jsonify, 'request': request, 'session': session,
        'get_db': lambda: conn,
        '_DOC_TABLE_MAP': {'strategy': 'strategies'},
        '_VALID_STATES': {'draft', 'reviewed', 'publishable', 'final', 'rejected',
                          'requires_consultant', 'requires_evidence'},
        '_get_org_memory_context': lambda *a: '', 'log_action': lambda *a: None,
        '_canonical_content_from_db': lambda *a: '',
    }
    exec(route_code, ns)

    def call(name, payload=None, method='POST', query=''):
        with app.test_request_context('/test' + query, method=method, json=payload):
            session['user_id'] = 1
            response = app.make_response(ns[name]())
            return response.status_code, response.get_json()

    yield ns, conn, call
    conn.close()


def verdict(score=60, **updates):
    value = {'overall_score': score, 'dimension_scores': {'completeness': score},
             'issues': [{'severity': 'high', 'section': 'CCC',
                         'issue': 'Responsibility matrix missing.',
                         'suggestion': 'Add the approved evidence.'}],
             'recommendation': 'management_review', 'publishability': 'conditional',
             'summary': 'Evidence must be completed before publication.'}
    value.update(updates)
    return value


def review_payload():
    return {'doc_type': 'strategy', 'doc_id': 21, 'content': 'Synthetic strategy. ' * 30,
            'domain': 'Cyber Security', 'language': 'en'}


def state(conn):
    row = conn.execute('SELECT artifact_status, publishability_score FROM strategies WHERE id=21').fetchone()
    return tuple(row)


@pytest.mark.parametrize('raw', [
    '{"overall_score": 87, "issues": [',
    '```json\n{"overall_score": 87,',
    json.dumps([verdict(88)]),
    json.dumps(verdict('87')),
    json.dumps(verdict(True)),
    json.dumps(verdict(float('nan'))),
    json.dumps(verdict(101)),
    json.dumps(verdict(88, issues=None)),
    json.dumps(verdict(88, issues=[{'suggestion': 'No issue description'}])),
    json.dumps(verdict(88, summary='')),
    json.dumps(verdict(88, recommendation='automatic_approval')),
])
@pytest.mark.parametrize('route', ['api_review_document_v2', 'api_review_document'])
def test_invalid_review_does_not_create_score_or_advance_state(api, raw, route):
    ns, conn, call = api
    ns['generate_ai_content'] = lambda *a, **kw: raw
    status, body = call(route, review_payload())
    assert status == 502
    assert body['success'] is False and body['review_valid'] is False
    assert body['error_code'] == 'invalid_review_response'
    assert body['next_action'] == 'review' and body['can_mark_final'] is False
    assert 'overall_score' not in body and 'summary' not in body
    assert state(conn) == ('draft', 44)
    assert conn.execute('SELECT COUNT(*) FROM document_reviews').fetchone()[0] == 0


def _provider_fixture(ns, monkeypatch, raw):
    """Fake the SDK transport, retaining the actual wrapper and AI dispatcher."""
    calls, usage, quotas = [], [], []

    class FakeOpenAI:
        def __init__(self, **options):
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

        @staticmethod
        def create(**options):
            calls.append(options)
            return SimpleNamespace(choices=[SimpleNamespace(
                message=SimpleNamespace(content=raw), finish_reason='stop')])

    monkeypatch.setitem(sys.modules, 'openai', SimpleNamespace(OpenAI=FakeOpenAI))
    ns.update({
        'config': SimpleNamespace(OPENAI_API_KEY='unit-test-key', AI_MODEL='gpt-4-turbo',
                                  AI_CALL_TIMEOUT_SECONDS=120),
        'get_ai_provider': lambda task: 'openai',
        'check_token_quota': lambda user: (quotas.append(user) or (True, 0, 100000)),
        'increment_token_usage': lambda user, count: usage.append((user, count)),
        '_strategy_heartbeat_begin_ai_call': lambda **kw: None,
        '_strategy_heartbeat_end_ai_call': lambda **kw: None,
        '_resolve_provider_timeout_excs': lambda provider: (TimeoutError,),
        'ProviderTimeoutError': type('ProviderTimeoutError', (Exception,), {}),
        '_GROQ_MAX_PROMPT_TOKENS': 6000,
        '_GPT4O_MODEL_PREFIXES': ('gpt-4o', 'gpt-4.5', 'gpt-4.1'),
    })
    return calls, usage, quotas


@pytest.mark.parametrize('route', ['api_review_document_v2', 'api_review_document'])
@pytest.mark.parametrize('content', ['table_excerpt', 'footer_phrase'])
def test_provider_json_survives_dispatch_and_review_route(api, monkeypatch, route, content):
    ns, conn, call = api
    expected = verdict(81)
    if content == 'table_excerpt':
        expected['issues'][0]['issue'] = 'The table | # | Indicator | Target | has no owner column.'
    else:
        expected['summary'] = 'The above sections provide direction, but implementation evidence is missing.'
    raw = json.dumps(expected)
    # Establish the exact former corruption at the real Markdown-cleaner boundary.
    with pytest.raises(ValueError):
        json.loads(ns['clean_ai_response'](raw))
    calls, usage, quotas = _provider_fixture(ns, monkeypatch, raw)
    code, body = call(route, review_payload())
    assert code == 200 and body['success'] is True
    assert body['overall_score'] == 81
    assert body['summary'] == expected['summary']
    assert body['issues'] == expected['issues']
    assert state(conn) == ('publishable', 81)
    assert len(calls) == 1 and quotas == [1] and len(usage) == 1
    assert usage[0][0] == 1 and usage[0][1] > 0
    # Preserve the existing provider budget; remove contradictory format rules.
    assert calls[0]['max_tokens'] == 4096
    system_prompt = calls[0]['messages'][0]['content']
    assert 'QUALITY REVIEW OUTPUT CONTRACT' in system_prompt
    assert 'exactly one complete, valid JSON object' in system_prompt
    assert 'MARKDOWN TABLE FORMATTING' not in system_prompt
    assert 'START ALL RESPONSES IMMEDIATELY with the first section heading' not in system_prompt


def test_other_review_tasks_keep_markdown_cleanup(api, monkeypatch):
    ns, conn, call = api
    raw = '## Policy review\n\nFindings need evidence.\n\nThe above sections provide an overview.'
    calls, usage, quotas = _provider_fixture(ns, monkeypatch, raw)
    app = Flask('markdown-review-regression')
    app.secret_key = 'test-only'
    with app.test_request_context('/'):
        session['user_id'] = 1
        actual = ns['generate_ai_content']('Review this policy.', task_type='review')
    assert actual == ns['clean_ai_response'](raw)
    assert actual != raw and actual.startswith('## Policy review')
    assert len(calls) == 1 and quotas == [1] and len(usage) == 1
    assert 'MARKDOWN TABLE FORMATTING' in calls[0]['messages'][0]['content']
    assert 'QUALITY REVIEW OUTPUT CONTRACT' not in calls[0]['messages'][0]['content']


def test_strategy_provider_system_preserves_explicit_guide_heading_depth(api, monkeypatch):
    from release_engine_v3.pr146_kpi_guides import GUIDE_HEADING

    ns, _, _ = api
    raw = ('#### دليل تقييم المؤشر رقم 14: إتمام التوعية\n\n'
           '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |\n'
           '|---|---|---|---|---|\n'
           '| 1 | جمع سجل الحضور | سجل التدريب | مسؤول التدريب | قائمة الحضور |')
    calls, _, _ = _provider_fixture(ns, monkeypatch, raw)
    ns['_check_strategy_token_quota'] = lambda language: None
    app = Flask('strategy-guide-heading')
    with app.test_request_context('/'):
        actual = ns['generate_ai_content'](
            'اكتب دليل المؤشر بعنوان #### دليل تقييم المؤشر رقم 14: إتمام التوعية',
            language='ar', content_type='strategy')
    assert len(calls) == 1
    system = calls[0]['messages'][0]['content']
    assert '####' in system and 'as ### or bold' not in system
    assert GUIDE_HEADING.search(actual).group('num_ar') == '14'
    assert calls[0]['messages'][1]['content'].startswith('اكتب دليل المؤشر')


def test_json_review_does_not_bypass_token_quota(api, monkeypatch):
    ns, conn, call = api
    calls, usage, quotas = _provider_fixture(ns, monkeypatch, json.dumps(verdict(90)))
    ns['check_token_quota'] = lambda user: (False, 100, 100)
    code, body = call('api_review_document_v2', review_payload())
    assert code == 502 and body['review_valid'] is False
    assert calls == [] and usage == []
    assert state(conn) == ('draft', 44)
    assert conn.execute('SELECT COUNT(*) FROM document_reviews').fetchone()[0] == 0


@pytest.mark.parametrize(('score', 'recommendation', 'expected_state'), [
    (43, 'draft_only', 'reviewed'),
    (60, 'needs_consultant', 'requires_consultant'),
    (80, 'management_review', 'publishable'),
])
def test_legacy_valid_review_keeps_existing_state_rules(api, score, recommendation, expected_state):
    ns, conn, call = api
    ns['generate_ai_content'] = lambda *a, **kw: json.dumps(verdict(score, recommendation=recommendation))
    code, body = call('api_review_document', review_payload())
    assert code == 200 and body['overall_score'] == score
    assert state(conn) == (expected_state, score)


@pytest.mark.parametrize(('score', 'expected', 'eligible'), [(60, 'reviewed', False), (80, 'publishable', True)])
def test_valid_review_returns_persisted_state_and_real_action(api, score, expected, eligible):
    ns, conn, call = api
    ns['generate_ai_content'] = lambda *a, **kw: '```json\n' + json.dumps(verdict(score)) + '\n```'
    status, body = call('api_review_document_v2', review_payload())
    assert status == 200 and body['success'] is True and body['review_valid'] is True
    assert body['artifact_status'] == expected
    assert body['can_mark_final'] is eligible
    assert body['next_action'] == ('mark_final' if eligible else 'revise_and_review')
    assert state(conn) == (expected, score)
    assert conn.execute('SELECT COUNT(*) FROM document_reviews').fetchone()[0] == 1


def test_model_cannot_supply_success_status_or_permission_flags(api):
    ns, conn, call = api
    raw = verdict(60, success=True, artifact_status='final', can_mark_final=True, next_action='mark_final')
    ns['generate_ai_content'] = lambda *a, **kw: json.dumps(raw)
    _, body = call('api_review_document_v2', review_payload())
    assert body['artifact_status'] == 'reviewed'
    assert body['can_mark_final'] is False
    assert body['next_action'] == 'revise_and_review'
    assert state(conn) == ('reviewed', 60)


def test_review_does_not_claim_state_for_another_users_artifact(api):
    ns, conn, call = api
    conn.execute('UPDATE strategies SET user_id=2')
    def should_not_review(*args, **kwargs):
        raise AssertionError('An inaccessible artifact must not initiate a review')
    ns['generate_ai_content'] = should_not_review
    code, body = call('api_review_document_v2', review_payload())
    assert code == 404 and body['success'] is False
    assert 'artifact_status' not in body
    assert state(conn) == ('draft', 44)


@pytest.mark.parametrize(('status', 'score', 'allowed', 'action', 'can_final'), [
    ('draft', 44, False, 'review', False),
    ('reviewed', 60, False, 'revise_and_review', False),
    ('requires_consultant', 60, False, 'consultant_review', False),
    ('requires_evidence', 80, False, 'add_evidence', False),
    ('publishable', 65, True, 'none', False),
    ('publishable', 80, True, 'mark_final', True),
    ('final', 80, True, 'none', False),
])
def test_export_gate_actions_follow_actual_state(api, status, score, allowed, action, can_final):
    ns, conn, call = api
    conn.execute('UPDATE strategies SET artifact_status=?, publishability_score=?', (status, score))
    code, body = call('api_export_gate_check', {'artifact_type': 'strategy', 'artifact_id': 21,
                                              'content': '', 'generation_mode': 'consulting'})
    assert code == 200
    assert body['allowed'] is allowed
    assert body['artifact_status'] == status
    assert body['next_action'] == action
    assert body['can_mark_final'] is can_final
    if not allowed:
        assert 'Mark Final' not in body['reason']


def test_traceability_failure_keeps_gate_closed_and_does_not_suggest_final(api):
    ns, conn, call = api
    conn.execute("UPDATE strategies SET artifact_status='publishable', publishability_score=80")
    conn.execute('DELETE FROM traceability_records')
    _, body = call('api_export_gate_check', {'artifact_type': 'strategy', 'artifact_id': 21,
                                            'generation_mode': 'consulting'})
    assert body['allowed'] is False and body['can_mark_final'] is False
    assert body['next_action'] == 'regenerate_with_traceability'


def test_structural_failure_retains_findings_and_does_not_offer_final(api):
    ns, conn, call = api
    conn.execute("UPDATE strategies SET artifact_status='publishable', publishability_score=80")
    issues = ['Missing objective targets', 'Missing cloud evidence', 'Missing roadmap owners']
    ns['_quick_structural_check'] = lambda content: issues
    _, body = call('api_export_gate_check', {'artifact_type': 'strategy', 'artifact_id': 21,
                                            'content': 'Incomplete content', 'generation_mode': 'consulting'})
    assert body['allowed'] is False and body['can_mark_final'] is False
    assert body['issues'] == issues
    assert body['next_action'] == 'revise_and_review'


def test_read_status_restores_eligibility_without_review_or_mutation(api):
    ns, conn, call = api
    conn.execute("UPDATE strategies SET artifact_status='publishable', publishability_score=80")
    code, body = call('api_artifact_status_enforced', method='GET', query='?artifact_type=strategy&artifact_id=21')
    assert code == 200 and body['artifact_status'] == 'publishable'
    assert body['can_mark_final'] is True
    assert state(conn) == ('publishable', 80)
    assert conn.execute('SELECT COUNT(*) FROM document_reviews').fetchone()[0] == 0
    conn.execute('UPDATE strategies SET user_id=2')
    code, body = call('api_artifact_status_enforced', method='GET', query='?artifact_type=strategy&artifact_id=21')
    assert code == 404 and body['success'] is False


@pytest.mark.parametrize(('current', 'score', 'expected_code'), [
    ('reviewed', 60, 422), ('publishable', 69, 422), ('publishable', 80, 200),
])
def test_final_state_transition_remains_enforced(api, current, score, expected_code):
    ns, conn, call = api
    conn.execute('UPDATE strategies SET artifact_status=?, publishability_score=?', (current, score))
    code, body = call('api_artifact_status_enforced', {'artifact_type': 'strategy', 'artifact_id': 21,
                                                      'status': 'final'}, method='PATCH')
    assert code == expected_code
    assert body['artifact_status'] == ('final' if code == 200 else current)
    assert state(conn) == ('final' if code == 200 else current, score)


@pytest.mark.parametrize('route', ['api_review_document_v2', 'api_review_document'])
def test_quality_review_uses_full_owned_document_and_case_instead_of_client_text(api, route):
    ns, conn, call = api
    saved = '# Purpose\n' + ('case-specific policy reason. ' * 160) + '\n## Roadmap\nOWNER-REVIEW-LATE'
    conn.execute("ALTER TABLE traceability_records ADD COLUMN id INTEGER")
    conn.execute("ALTER TABLE traceability_records ADD COLUMN user_inputs_used TEXT")
    conn.execute("ALTER TABLE traceability_records ADD COLUMN source_frameworks TEXT")
    conn.execute("UPDATE traceability_records SET id=1,user_inputs_used=?,source_frameworks=?",
                 (json.dumps({'decision':'Authenticated owner must sequence work'}), '["NCA ECC"]'))
    conn.execute('UPDATE strategies SET content=? WHERE id=21', (saved,))
    calls = []
    ns['generate_ai_content'] = lambda prompt, **kwargs: (calls.append(prompt) or json.dumps(verdict(81)))
    payload = dict(review_payload(), content='CLIENT-UNSAVED-BODY ' * 30, decision='CLIENT-CLAIM')
    status, body = call(route, payload)
    assert status == 200 and body['review_coverage'] == 'complete_text'
    assert state(conn) == ('publishable', 81)
    assert len(calls) == 1 and 'OWNER-REVIEW-LATE' in calls[0] and len(saved) > 3000
    assert 'Authenticated owner must sequence work' in calls[0]
    assert 'CLIENT-UNSAVED-BODY' not in calls[0] and 'CLIENT-CLAIM' not in calls[0]


@pytest.mark.parametrize('route', ['api_review_document_v2', 'api_review_document'])
def test_quality_review_sample_never_promotes_or_persists_model_score(api, route):
    ns, conn, call = api
    big = '# Purpose\n' + ('beginning content. ' * 3500) + '\n## Roadmap\nLATE-SAMPLED-ISSUE'
    conn.execute('UPDATE strategies SET content=? WHERE id=21', (big,))
    calls = []
    ns['generate_ai_content'] = lambda prompt, **kwargs: (calls.append(prompt) or json.dumps(verdict(99)))
    code, body = call(route, review_payload())
    assert code == 200 and body['review_coverage'] == 'section_samples'
    assert body['can_mark_final'] is False and 'overall_score' not in body
    assert state(conn) == ('draft', 44)
    assert conn.execute('SELECT COUNT(*) FROM document_reviews').fetchone()[0] == 0
    assert len(calls) == 1 and 'section_samples' in calls[0] and 'LATE-SAMPLED-ISSUE' in calls[0]
