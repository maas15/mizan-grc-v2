"""PR146 live regressions at raw Markdown -> History HTML and review UI boundaries.

Install the test-only parser with ``npm ci --prefix tests/ui``. The Node harness
executes shipped main.js (including its real Marked patch) and viewDocument.
"""
from html.parser import HTMLParser
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from professional_strategy_render import parse_markdown_tables
from release_engine.kpi_model import _sync_kpi_formula_appendix
from release_engine_v3.rel32_preview_table_dom import join_detached_table_body

HARNESS = Path(__file__).parent / 'ui' / 'preview_review_scenarios.cjs'
UI_CASES = (
    'draft_denial', 'reviewed_not_publishable', 'final_action_and_failure',
    'authoritative_state', 'invalid_review', 'sample_review', 'safe_findings', 'restored_state',
    'gate_network_error', 'structural_findings', 'allowed_export', 'generic_review',
    'remediation_case_controls',
)


def _browser_case(scenario, payload=None):
    node = shutil.which('node')
    assert node, 'Node.js is required for browser behavior regressions'
    proc = subprocess.run(
        [node, str(HARNESS), scenario], capture_output=True, text=True, timeout=20,
        input=json.dumps(payload, ensure_ascii=False) if payload is not None else None,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(proc.stdout) if payload is not None else None


@pytest.mark.parametrize('scenario', UI_CASES)
def test_review_export_browser_behavior(scenario):
    _browser_case(scenario)


class TableDOM(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.tables, self.paragraphs = [], []
        self.table = self.row = self.cell = self.paragraph = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag == 'table':
            self.table = {'headers': [], 'rows': []}
        elif tag == 'tr' and self.table is not None:
            self.row = []
        elif tag in ('th', 'td') and self.row is not None:
            self.cell = []
        elif tag == 'p':
            self.paragraph = []

    def handle_endtag(self, tag):
        if tag in ('th', 'td') and self.cell is not None:
            self.row.append(''.join(self.cell).strip())
            if tag == 'th':
                self.table['headers'] = self.row
            self.cell = None
        elif tag == 'tr' and self.row is not None:
            if self.row is not self.table['headers']:
                self.table['rows'].append(self.row)
            self.row = None
        elif tag == 'table' and self.table is not None:
            self.tables.append(self.table)
            self.table = None
        elif tag == 'p' and self.paragraph is not None:
            self.paragraphs.append(''.join(self.paragraph))
            self.paragraph = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)
        if self.paragraph is not None:
            self.paragraph.append(data)


def _formula_fixture(language='ar', detached=True):
    headers = (['#', 'المؤشر', 'صيغة الاحتساب', 'مصدر البيانات'] if language == 'ar'
               else ['#', 'Indicator', 'Calculation Formula', 'Data Source'])
    rows = [
        ['1', 'MTTD', 'مجموع أزمنة الكشف ÷ عدد الحوادث', 'SIEM / SOC'],
        ['2', 'CCC — Shared responsibility', 'Evidence items accepted / total × 100', 'Approved responsibility matrix'],
    ]
    md = '### صيغة الاحتساب\n\n| ' + ' | '.join(headers) + ' |\n|---|---|---|---|\n'
    if detached:
        md += '\n'
    md += '\n'.join('| ' + ' | '.join(row) + ' |' for row in rows)
    return md + '\n', headers, rows


@pytest.mark.parametrize('language', ['ar', 'en'])
def test_history_renders_legacy_formula_rows_without_mutating_cells(language):
    markdown, headers, rows = _formula_fixture(language)
    rendered = _browser_case('preview_history', {'markdown': markdown, 'language': language})
    dom = TableDOM(rendered['html'])
    formula = next(t for t in dom.tables if t['headers'] == headers)
    assert formula['rows'] == rows
    assert not any(p.lstrip().startswith('|') for p in dom.paragraphs)
    assert rendered['normalized'] == rendered['secondPass']
    assert rendered['joined'] == join_detached_table_body(markdown)
    assert '|---|---|---|---|\n\n| 1' in markdown, 'Saved input is unchanged'


def test_new_formula_markdown_is_one_table_before_any_preview_repair():
    source = (
        '## مؤشرات الأداء\n\n'
        '| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | التكرار | المالك |\n'
        '|---|---|---|---|---|---|---|---|\n'
        '| 1 | MTTD | KPI | < 4 ساعات | مجموع زمن الكشف / عدد الحوادث | SIEM / SOC | شهري | CISO |\n'
        '| 2 | CCC | KPI | ≥ 95% | أدلة مقبولة / إجمالي الأدلة × 100 | سجل السحابة | ربع سنوي | مالك السحابة |\n'
    )
    synced = _sync_kpi_formula_appendix(source, lang='ar')
    formula = synced.split('### صيغة الاحتساب', 1)[1]
    assert '|---|---|---|---|\n| 1' in formula
    assert '|---|---|---|---|\n\n|' not in formula
    assert len(parse_markdown_tables(formula)[0]) == 3
    rendered = _browser_case('preview_history', {'markdown': synced, 'language': 'ar'})
    dom = TableDOM(rendered['html'])
    assert len(dom.tables) == 2
    assert [len(t['rows']) for t in dom.tables] == [2, 2]
    assert [r[2:] for r in dom.tables[1]['rows']] == [
        ['مجموع زمن الكشف / عدد الحوادث', 'SIEM / SOC'],
        ['أدلة مقبولة / إجمالي الأدلة × 100', 'سجل السحابة'],
    ]


def test_saved_export_parser_preserves_formula_header_and_all_rows():
    markdown, headers, rows = _formula_fixture()
    tables = parse_markdown_tables(markdown)
    assert tables == [[headers, *rows]]


@pytest.mark.parametrize('markdown', [
    '```markdown\n| # | Formula |\n|---|---|\n\n| 1 | x / y |\n```\n',
    '| # | Formula |\n|---|---|\n\nA separate explanatory paragraph.\n\n| 1 | x / y |\n',
    '| # | Formula |\n|---|---|\n\n| Other | Table |\n|---|---|\n| 1 | x / y |\n',
    '| # | Formula |\n|---|---|\n\n| 1 | x / y | Different width |\n',
])
def test_table_normalization_does_not_join_ambiguous_content(markdown):
    assert join_detached_table_body(markdown) == markdown
    rendered = _browser_case('preview_history', {'markdown': markdown, 'language': 'en'})
    assert rendered['joined'] == markdown


# The history-export regression crosses the actual browser payload, saved read,
# and Flask routes. Holding Thread.start prevents rendering after the real
# domain/ownership/quality/traceability gates and pending-task write have run.
def _history_export_payloads(document, csrf, capture_name=None):
    import os
    import re
    node = os.environ.get('NODE_BINARY') or shutil.which('node')
    assert node, 'Node.js is required to execute the actual history export payload'
    harness = Path(__file__).parent / 'ui' / 'history_export_payload.cjs'
    result = subprocess.run(
        [node, str(harness)], text=True, capture_output=True, check=False, timeout=15,
        input=json.dumps({'document': document, 'csrf': csrf, 'id': 146}),
    )
    assert result.returncode == 0, result.stderr
    result = json.loads(result.stdout)
    out = os.environ.get('HISTORY_EXPORT_CAPTURE_DIR')
    if out and capture_name:
        filename = re.sub(r'[^A-Za-z0-9_.-]+', '_', capture_name) + '.json'
        Path(out).mkdir(parents=True, exist_ok=True)
        (Path(out) / filename).write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    return result


def _history_export_client(application, user_id=7):
    client = application.app.test_client()
    with client.session_transaction() as session:
        session.update(user_id=user_id, username='history-test', role='user',
                       csrf_token='synthetic-history-export-csrf')
    return client


@pytest.fixture
def history_export_case(monkeypatch, tmp_path, request):
    from contextlib import closing
    import threading
    monkeypatch.setenv('PYTHON_DOTENV_DISABLED', '1')
    monkeypatch.setenv('ADMIN_PASSWORD', 'test-admin-password')
    monkeypatch.setenv('SECRET_KEY', 'test-only-history-export')
    monkeypatch.setenv('DATABASE_PATH', str(tmp_path / 'app.db'))
    for key in ('OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GOOGLE_API_KEY',
                'GEMINI_API_KEY', 'GROQ_API_KEY', 'DEEPSEEK_API_KEY'):
        monkeypatch.setenv(key, '')
    import app as application
    from tests.fixtures.pr146_provider_strategy import (
        SELECTED_FRAMEWORKS, provider_sections,
    )
    monkeypatch.setattr(application.config, 'DB_PATH', str(tmp_path / 'app.db'))
    application.init_db()

    def no_provider(*args, **kwargs):
        raise AssertionError('History export tests must never call a generation provider')

    monkeypatch.setattr(application, 'generate_ai_content', no_provider)
    scheduled = []
    monkeypatch.setattr(threading.Thread, 'start', lambda thread: scheduled.append(thread))
    sections = provider_sections('ar')
    # This fixture uses the cyber committee for its DCC responsibility row;
    # the saved export still runs the unmodified cross-domain content guard.
    sections = {key: value.replace('لجنة حوكمة البيانات', 'لجنة حوكمة الأمن السيبراني')
                for key, value in sections.items()}
    content = '\n\n'.join(sections.values())
    with closing(application.get_db_direct()) as conn, conn:
        # Generation migrates this field before save; init_db alone is older.
        columns = {row['name'] for row in conn.execute('PRAGMA table_info(strategies)')}
        if 'document_type' not in columns:
            conn.execute("ALTER TABLE strategies ADD COLUMN document_type TEXT DEFAULT 'strategy'")
        for uid in (7, 8):
            conn.execute('INSERT INTO users(id, username, password_hash) VALUES (?, ?, ?)',
                         (uid, 'history-test-' + str(uid), 'not-a-login-fixture'))
        conn.execute('''INSERT INTO strategies
            (id, user_id, domain, language, org_name, sector, document_title,
             content, sections_json, content_json, generation_mode,
             artifact_status, publishability_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (146, 7, 'Cyber Security', 'ar', 'جهة اختبار السجل', 'Government',
             'استراتيجية الأمن السيبراني المحفوظة', content,
             json.dumps(sections, ensure_ascii=False),
             json.dumps({'selected_frameworks': list(SELECTED_FRAMEWORKS)}),
             'consulting', 'publishable', 85))
        conn.execute('''INSERT INTO traceability_records
            (user_id, artifact_type, artifact_id, section_key, source_frameworks)
            VALUES (7, 'strategy', 146, 'gaps', ?)''',
            (json.dumps(list(SELECTED_FRAMEWORKS)),))
    client = _history_export_client(application)
    response = client.get('/api/document/strategy/146')
    assert response.status_code == 200, response.get_json()
    document = response.get_json()
    assert document['success'] and document['domain'] == 'Cyber Security'
    assert document['artifact_status'] == 'publishable'
    assert document['publishability_score'] == 85
    assert response.headers.get('X-CSRFToken') == 'synthetic-history-export-csrf'
    captured = _history_export_payloads(
        document, response.headers['X-CSRFToken'], request.node.name)
    yield application, client, document, captured, scheduled
    application._export_store.clear()


def _history_export_post(client, call, *, headers=None, payload=None):
    assert call['method'] == 'POST' and call['credentials'] == 'same-origin'
    return client.post(call['url'], json=call['payload'] if payload is None else payload,
                       headers=call['headers'] if headers is None else headers)


@pytest.mark.parametrize('format_index', [0, 1], ids=['docx', 'pdf'])
def test_history_export_owned_publishable_reaches_real_queue(history_export_case, format_index):
    from contextlib import closing
    import inspect
    application, client, document, captured, scheduled = history_export_case
    call = captured['calls'][format_index]
    response = _history_export_post(client, call)
    assert response.status_code == 200, response.get_json()
    task_id = response.get_json()['task_id']
    assert call['payload']['domain'] == document['domain']
    assert call['payload']['language'] == document['language']
    assert call['payload']['content'] == document['content']
    assert call['payload']['generation_mode'] == 'consulting'
    assert len(scheduled) == 1
    closure = inspect.getclosurevars(scheduled[0]._target).nonlocals
    assert closure['_domain'] == 'Cyber Security'
    with closing(application.get_db_direct()) as conn:
        task = conn.execute('SELECT * FROM export_tasks WHERE task_id=?', (task_id,)).fetchone()
        state = conn.execute('SELECT artifact_status, publishability_score FROM strategies WHERE id=146').fetchone()
    assert task['user_id'] == 7 and task['record_id'] == 146
    assert task['fmt'] == ('docx', 'pdf')[format_index] and task['status'] == 'pending'
    assert tuple(state) == ('publishable', 85)


@pytest.mark.parametrize('format_index', [0, 1], ids=['docx', 'pdf'])
@pytest.mark.parametrize('blocker', ['draft', 'reviewed', 'traceability', 'ownership', 'csrf', 'domain'])
def test_history_export_payload_keeps_real_refusals(history_export_case, format_index, blocker):
    from contextlib import closing
    application, client, _, captured, scheduled = history_export_case
    call = captured['calls'][format_index]
    payload = dict(call['payload'])
    headers = dict(call['headers'])
    if blocker in ('draft', 'reviewed'):
        with closing(application.get_db_direct()) as conn, conn:
            conn.execute('UPDATE strategies SET artifact_status=?, publishability_score=90 WHERE id=146',
                         (blocker,))
    elif blocker == 'traceability':
        with closing(application.get_db_direct()) as conn, conn:
            conn.execute('DELETE FROM traceability_records WHERE artifact_id=146')
    elif blocker == 'ownership':
        client = _history_export_client(application, 8)
        assert client.get('/api/document/strategy/146').status_code == 404
    elif blocker == 'csrf':
        headers['X-CSRFToken'] = 'not-the-session-token'
    elif blocker == 'domain':
        payload.pop('domain', None)
    response = _history_export_post(client, call, headers=headers, payload=payload)
    assert response.status_code == (400 if blocker == 'domain' else 403), response.get_json()
    error = response.get_json()['error'].lower()
    expected = {'draft': 'not been reviewed', 'reviewed': 'reviewed',
                'traceability': 'no traceability', 'csrf': 'csrf',
                'domain': 'missing or unsupported strategy domain'}
    if blocker == 'ownership':
        assert ('owned' in error or response.get_json().get('reason') == 'owned_strategy_absent'), response.get_json()
    else:
        assert expected[blocker] in error, response.get_json()
    assert not scheduled
    with closing(application.get_db_direct()) as conn:
        assert conn.execute('SELECT COUNT(*) FROM export_tasks').fetchone()[0] == 0


@pytest.mark.parametrize('status,enabled', [('draft', False), ('reviewed', False),
                                             ('publishable', True), ('final', True)])
def test_history_distinguishes_advisory_draft_from_exportable_document(status, enabled):
    rendered = _history_export_payloads({
        'success': True, 'content': 'Offline strategy', 'language': 'ar',
        'domain': 'Cyber Security', 'generation_mode': 'consulting',
        'artifact_status': status,
    }, 'offline-test-token')['popupHtml']
    assert ('id="export-review-notice"' in rendered) is not enabled
    assert rendered.count('disabled aria-describedby="export-review-notice"') == (0 if enabled else 2)


def test_history_export_domain_is_json_encoded_in_popup_script():
    domain = 'Unrecognized "domain" </script><script>throw new Error("injected")</script>'
    captured = _history_export_payloads(
        {'success': True, 'content': 'Offline body', 'language': 'ar', 'domain': domain},
        'synthetic-history-export-csrf')
    assert '</script>' not in captured['popupScript']
    assert all(call['payload']['domain'] == domain for call in captured['calls'])

