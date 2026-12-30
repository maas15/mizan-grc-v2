"""The integrated plan, diagnostic, handoff pack, dialogue, awareness, Excel."""
import io
import json
import os
import re
import sys
import tempfile

import pytest

_TMP = tempfile.mkdtemp(prefix='supporting_docs_')
for _k, _v in {
        'DATABASE_URL': 'sqlite:///' + os.path.join(_TMP, 't.db'),
        'DATABASE_PATH': os.path.join(_TMP, 't.db'),
        'SECRET_KEY': 'k', 'ADMIN_PASSWORD': 'x', 'OPENAI_API_KEY': '',
        'REL2_SKIP_EXPORT_EVIDENCE': '1'}.items():
    os.environ.setdefault(_k, _v)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as A  # noqa: E402
from release_engine_v3 import supporting_prompts as sp  # noqa: E402


@pytest.fixture()
def client():
    A.app.config['TESTING'] = True
    with A.app.app_context():
        db = A.get_db()
        db.execute("INSERT OR IGNORE INTO users(username, email, password_hash)"
                   " VALUES('support_user', 's@example.com', 'x')")
        db.commit()
        uid = db.execute("SELECT id FROM users WHERE username='support_user'"
                         ).fetchone()['id']
        for t in ('strategies', 'diagnostic_sessions', 'risks'):
            db.execute(f'DELETE FROM {t} WHERE user_id = ?', (uid,))
        db.commit()
    A.check_generation_rate_limit = lambda *a, **k: (True, 0)
    c = A.app.test_client()
    with c.session_transaction() as s:
        s.update(user_id=uid, username='support_user', role='user', lang='ar',
                 csrf_token='T')
    c.uid = uid
    c.send = lambda url, body: c.post(
        url, json=body, headers={'X-CSRFToken': 'T'})
    return c


def _strategy(uid, domain, frameworks, text, org='مستشفى الواحة'):
    with A.app.app_context():
        db = A.get_db()
        db.execute(
            'INSERT INTO strategies(user_id, domain, org_name, sector, content,'
            ' language, selected_frameworks) VALUES(?,?,?,?,?,?,?)',
            (uid, domain, org, 'الصحة', text, 'ar', json.dumps(frameworks)))
        db.commit()


@pytest.fixture()
def ai(monkeypatch):
    box = {'prompts': [], 'answers': []}

    def fake(prompt, language='en', task_type='generate', content_type=None):
        box['prompts'].append(prompt)
        a = box['answers']
        return a.pop(0) if len(a) > 1 else a[0]
    monkeypatch.setattr(A, 'generate_ai_content', fake)
    A._AI_ANSWER.cut = False
    return box


PLAN = '\n[SECTION]\n'.join(
    f'## {i}. قسم {i}\n\n| # | النشاط | المالك |\n|---|---|---|\n| 1 | ربط {i} | المدير |'
    for i in range(1, 6))


def test_plan_covers_only_what_the_user_generated(client, ai):
    ai['answers'] = [PLAN]
    body = 'فجوة: لا يوجد سجل أصول محدث. ' * 20
    _strategy(client.uid, 'الأمن السيبراني', ['NCA ECC'], body)
    assert client.send('/api/generate-master-strategy', {'language': 'ar'}
                       ).status_code == 400
    _strategy(client.uid, 'Data Management', ['PDPL'], body)
    r = client.send('/api/generate-master-strategy', {'language': 'ar'})
    d = r.get_json()
    assert r.status_code == 200 and d['complete']
    assert d['domains_included'] == ['الأمن السيبراني', 'إدارة البيانات']
    assert (d['org_name'], d['sector']) == ('مستشفى الواحة', 'الصحة')
    prompt = ai['prompts'][-1]
    assert 'NCA ECC' in prompt and 'PDPL' in prompt and 'سجل أصول' in prompt
    for other in ('COSO', 'SDAIA', 'DGA', 'NDMO', 'ISO', 'Vision 2030',
                  'Deloitte', 'الذكاء الاصطناعي', 'التحول الرقمي'):
        assert other not in prompt, other
    assert all(d['sections'][k] for k in sp.MASTER_SECTIONS)


def test_plan_sections_without_separators():
    s = sp.split_master(PLAN.replace('[SECTION]\n', ''))
    assert [s[k][:5] for k in sp.MASTER_SECTIONS] == [f'## {i}.' for i in range(1, 6)]


@pytest.mark.parametrize('fmt', ['docx', 'pdf'])
def test_plan_file(client, fmt):
    text = '# الخطة المتكاملة للحوكمة والمرونة\n\n' + PLAN.replace('[SECTION]\n', '')
    r = client.send(f'/api/generate-{fmt}', {
        'content': text, 'filename': 'x', 'language': 'ar',
        'doc_type': 'الخطة المتكاملة للحوكمة والمرونة',
        'artifact_type': 'derived_report', 'org_name': 'مستشفى الواحة',
        'sector': 'الصحة', 'generation_mode': 'drafting'})
    assert r.status_code == 200, r.data[:300]
    if fmt == 'docx':
        from docx import Document
        doc = Document(io.BytesIO(r.data))
        assert sum(len(t.rows) == 2 for t in doc.tables) == 5
        cover = ' '.join(p.text for p in doc.paragraphs[:4]) + ' '.join(
            c.text for row in doc.tables[0].rows for c in row.cells)
        assert 'مستشفى الواحة' in cover and 'الأمن السيبراني' not in cover


def test_diagnostic_is_scored_from_the_answers(client, ai):
    ai['answers'] = [json.dumps({
        'summary': 'ملخص الوضع الراهن اعتماداً على إجابات المستخدم وحدها.',
        'key_gaps': ['لا يوجد سجل مخاطر'], 'key_unknowns': [],
        'diagnostic_grade': 'A', 'confidence_score': 99}, ensure_ascii=False)]
    domain = 'إدارة المخاطر المؤسسية'
    q = client.get('/api/diagnostic/questions?language=ar&domain=' + domain
                   ).get_json()['questions']
    assert len(q) == 8 and all(re.search('[\u0600-\u06ff]', x) for x in q)
    d = client.send('/api/diagnostic/run', {
        'domain': domain, 'language': 'ar', 'frameworks': ['ISO 31000'],
        'answers': {str(i): 'no' for i in range(6)}}).get_json()
    assert d['success'] and d['diagnostic_grade'] == 'D'
    assert d['confidence_score'] == 75
    assert 'لم يُجب' in ai['prompts'][0] and 'Big4' not in ai['prompts'][0]
    # The saved diagnostic reaches the handoff pack.
    ai['answers'] = ['# حزمة تسليم\n\n## 1. ملخص الوضع الراهن\n\nنص.']
    r = client.send('/api/handoff-pack', {
        'domain': domain, 'language': 'ar', 'diagnostic_id': d['diagnostic_id']})
    assert r.status_code == 200, r.data
    assert 'لا يوجد سجل مخاطر' in ai['prompts'][-1]


def test_handoff_knows_what_the_organisation_entered(client, ai, monkeypatch):
    """The pack called the user's own challenges «inferred, low reliability»
    and saw only the first part of the strategy."""
    monkeypatch.setattr(A, '_latest_strategy_row', lambda *a: {
        'id': 7, 'content': '## 1. الرؤية\n\n' + 'نص ' * 9000
        + '\n\n## 5. خارطة الطريق\n\nإطلاق البوابة في الشهر الرابع'})
    monkeypatch.setattr(A, '_build_handoff_context', lambda *a: dict(
        diagnostic='', org_memory='', traceability='', review_findings='',
        evidence_gaps='', inputs={'budget': '1-5 مليون ريال'}))
    ai['answers'] = ['# حزمة تسليم\n\n## 1. ملخص الوضع الراهن\n\nنص.']
    r = client.send('/api/handoff-pack', {
        'domain': 'Data Management', 'language': 'ar', 'inputs': {
            'structure': 'distributed', 'budget': 'أخرى',
            'challenges': 'أرقام المبيعات تختلف'}})
    assert r.status_code == 200, r.data
    prompt = ai['prompts'][-1]
    assert 'أرقام المبيعات تختلف' in prompt and 'فرق موزعة' in prompt
    assert 'نطاق الميزانية: 1-5 مليون ريال' in prompt
    assert 'إطلاق البوابة في الشهر الرابع' in prompt


def test_overview_keeps_every_section():
    from release_engine_v3.written_strategy import overview
    guide = '### دليل تنفيذ الفجوة رقم 1: س\n\n' + 'خطوة\n' * 900
    text = ('## 4. الفجوات\n\n| # | الفجوة |\n|---|---|\n| 1 | س |\n\n' + guide
            + '\n## 7. المخاطر\n\n| 1 | تأخر التعيين |')
    got = overview(text, 1000)
    assert 'خطوة' not in got and 'تأخر التعيين' in got and '| 1 | س |' in got
    assert overview('قصير') == 'قصير'
    long = '\n'.join(f'## {n}. قسم\n' + 'سطر\n' * 500 for n in range(1, 8))
    got = overview(long, 2000)
    assert len(got) <= 2100 and all(f'## {n}. ' in got for n in range(1, 8))


def test_questions_exist_in_both_languages():
    for name, en in A._DIAGNOSTIC_QUESTIONS.items():
        assert len(A._DIAGNOSTIC_QUESTIONS_AR[name]) == len(en), name


def test_unanswered_form_gets_no_grade():
    assert sp.score_answers({}, 8) == (0, '—')
    assert sp.score_answers({'0': 'yes'}, 8)[1] == '—'
    assert sp.score_answers({str(i): 'yes' for i in range(8)}, 8) == (100, 'A')


def test_handoff_needs_something_to_hand_off(client, ai):
    ai['answers'] = ['x']
    r = client.send('/api/handoff-pack', {'domain': 'Data Management',
                                          'language': 'ar'})
    assert r.status_code == 400 and not ai['prompts']


def test_cut_answer_is_asked_for_again(client, ai):
    good = json.dumps({'dialogue': [
        {'speaker': 'AB'[i % 2], 'text': f'جملة رقم {i}'} for i in range(12)]},
        ensure_ascii=False)
    ai['answers'] = [good[:200], good]
    d = client.send('/api/podcast/generate', {
        'domain': 'الأمن السيبراني', 'topic': 'risk', 'language': 'ar'}).get_json()
    assert d['success'] and len(d['dialogue']) == 12
    ai['answers'] = ['{"dialogue": [']
    r = client.send('/api/podcast/generate', {
        'domain': 'الأمن السيبراني', 'topic': 'risk', 'language': 'ar'})
    assert r.status_code == 502 and 'أعد المحاولة' in r.get_json()['error']


def test_quiz_keeps_only_answerable_questions():
    q = {'q': 's', 'options': ['a', 'b', 'c', 'd'], 'answer': 1}
    quiz = [dict(q, q=f's{i}') for i in range(5)]
    bad = [dict(q, q='x', answer=4), dict(q, q='y', options=['a', 'a']),
           dict(q, q='s0'), dict(q, q='z', answer=None)]
    assert len(sp.clean_quiz({'quiz': quiz + bad})['quiz']) == 5
    assert sp.clean_quiz({'quiz': bad}) is None


def test_excel_is_arabic_and_keeps_user_text(client):
    from openpyxl import load_workbook
    threat = 'ت' * 150
    with A.app.app_context():
        db = A.get_db()
        db.execute('INSERT INTO risks(user_id, domain, asset_name, threat,'
                   ' risk_level, language) VALUES(?,?,?,?,?,?)',
                   (client.uid, 'Data Management', 'Audit', threat, 'HIGH', 'ar'))
        db.commit()
    for kind in ('analytics', 'documents', 'risks'):
        r = client.send('/api/generate-excel', {'type': kind})
        assert r.status_code == 200, r.data[:200]
        ws = load_workbook(io.BytesIO(r.data)).active
        assert ws.sheet_view.rightToLeft
        assert re.search('[\u0600-\u06ff]', str(ws['A1'].value) + str(ws['B1'].value))
    assert [c.value for c in ws[2]][1:5] == ['إدارة البيانات', 'Audit', threat, 'عالٍ']


def test_inventory_lists_every_type_and_counts_a_domain_once(client):
    from openpyxl import load_workbook
    with A.app.app_context():
        db = A.get_db()
        for name, domain, flag in (('سياسة', 'Cyber Security', 0),
                                   ('إجراء النسخ', 'الأمن السيبراني', 1)):
            db.execute('INSERT INTO policies(user_id, domain, policy_name, '
                       'content, language, is_procedure) VALUES(?,?,?,?,?,?)',
                       (client.uid, domain, name, 'x', 'ar', flag))
        db.execute('INSERT INTO risks(user_id, domain, asset_name, threat,'
                   ' risk_level, language) VALUES(?,?,?,?,?,?)',
                   (client.uid, 'Cyber Security', 'بوابة', 'x', 'HIGH', 'ar'))
        db.commit()
        assert A.calculate_compliance_score(client.uid)['domains_covered'] == 1
    ws = load_workbook(io.BytesIO(client.send(
        '/api/generate-excel', {'type': 'documents'}).data)).active
    assert [r[1].value for r in ws.iter_rows(min_row=2)] == [
        'سياسة', 'إجراء', 'تحليل مخاطر']
    ws = load_workbook(io.BytesIO(client.send(
        '/api/generate-excel', {'type': 'analytics'}).data)).active
    assert 'وليست' in ws['A10'].value and ws['A12'].value == 'درجات النضج'


def test_technical_training_names_the_specialists_of_its_topic():
    for domain, words in (('Global Standards', 'المختصون الفنيون'),
                          ('Cyber Security', 'والأمن السيبراني'),
                          ('الأمن السيبراني', 'والأمن السيبراني')):
        prompt = A._build_training_prompt({
            'domain': domain, 'language': 'ar', 'audience': 'technical',
            'topic': 'إغلاق الإجراءات التصحيحية'})
        assert words in prompt, domain
    assert 'IT / Security' not in A._build_training_prompt({
        'domain': 'Global Standards', 'audience': 'technical', 'topic': 'CAPA'})
