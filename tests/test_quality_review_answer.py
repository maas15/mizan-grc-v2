"""The review of a finished document is read even when its JSON is not perfect."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from release_engine_v3 import quality_review as q  # noqa: E402

ANSWER = ('{"overall_score":78,"dimension_scores":{"completeness":80},"issues":['
          '{"severity":"high","section":"4","issue":"الحالة "مفتوحة" غير مؤرخة",'
          '"suggestion":"اذكر "الموعد" لكل فجوة"},'
          '{"severity":"low","section":"5","issue":"س","suggestion":"ص"}],'
          '"recommendation":"management_review","summary":"جيدة "إجمالاً"."}')


def test_quotes_inside_a_sentence():
    got = q.parse(ANSWER)
    assert got['overall_score'] == 78 and len(got['issues']) == 2
    assert got['issues'][0]['issue'] == 'الحالة "مفتوحة" غير مؤرخة'
    assert got['recommendation'] == 'management_review'


def test_an_answer_cut_at_its_size_limit_keeps_its_whole_issues():
    got = q.parse(ANSWER[:ANSWER.index('"س"')])
    assert got['overall_score'] == 78 and len(got['issues']) == 1
    assert got['recommendation'] == 'management_review'


def test_no_verdict_is_made_up():
    for raw in ('', 'تعذر', '{"a":1}', '{"overall_score":', '[]', '{}'):
        assert q.parse(raw) is None, raw


def test_the_document_clean_up_leaves_data_alone(monkeypatch):
    """«في الختام نتمنى …» in an issue removed the rest of the line, quotes
    and brackets included, and the review of a whole strategy was lost."""
    import json

    import app
    said = {'overall_score': 78, 'issues': [
        {'section': '5', 'issue': 'الأشهر (2-6 من المرحلة) تخالف القسم 2'},
        {'section': '1', 'issue': 'في الختام نتمنى عبارة زائدة | # | س |'}]}
    seen = {}

    def provider(system, prompt, language='en'):
        seen['system'] = system
        return seen['answer']
    monkeypatch.setattr(app, 'get_ai_provider', lambda *a: 'anthropic')
    monkeypatch.setattr(app, '_generate_anthropic', provider)
    for text in (json.dumps(said, ensure_ascii=False),
                 json.dumps(said, ensure_ascii=False, indent=2),
                 '```json\n' + json.dumps(said, ensure_ascii=False) + '\n```'):
        seen['answer'] = text
        got = q.parse(app.generate_ai_content('x', 'ar', content_type='review'))
        assert got['issues'] == said['issues']
    assert 'MARKDOWN TABLE' not in seen['system']
    seen['answer'] = '[SECTION]\n\n## 1. الرؤية\n\nنص.\n\nنتطلع للعمل معكم'
    got = app.generate_ai_content('x', 'ar', content_type='strategy')
    assert 'نتطلع' not in got and '## 1. الرؤية' in got
    assert 'MARKDOWN TABLE' in seen['system']


def test_a_new_strategy_is_a_draft_until_it_is_reviewed():
    """Every one was listed as «مُراجَعة 80», a score nobody had given."""
    import app
    from release_engine_v3 import written_strategy as ws
    with app.app.test_request_context('/'):
        app.session['user_id'] = 1
        got = app._store_written_strategy(
            {k: f'## {n}. قسم\n\nنص' for n, k in enumerate(ws.ORDER, 1)},
            {'domain': 'Global Standards', 'frameworks': []},
            'Global Standards', 'ar', 'استراتيجية').get_json()
        row = app.get_db().execute(
            'SELECT artifact_status, publishability_score FROM strategies '
            'WHERE id=?', (got['strategy_id'],)).fetchone()
        assert (row['artifact_status'], row['publishability_score']) == ('draft', None)
        gate = app._enforce_export_gate(
            'strategy', got['strategy_id'], '', 'assurance', 1)
        assert not gate['allowed'] and gate['status'] == 'draft'
        assert app._enforce_export_gate(
            'strategy', got['strategy_id'], '', 'drafting', 1)['allowed']
