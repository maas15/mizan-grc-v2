"""Every document of "My documents" opens, exports and can be deleted.

Seen on staging: the page asked for the consulting rule for every document, so
none could be exported; procedures did not open; the delete button had no
route behind it; a policy whose number matched a strategy's was refused."""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('OPENAI_API_KEY', '')

import time
import uuid

import pytest

import app as A

BODY = ('# سياسة الوصول\n\n## الغرض\n\n' + 'نص يصف الغرض من الوثيقة. ' * 30
        + '\n\n## النطاق\n\n' + 'نص يصف النطاق. ' * 30
        + '\n\n## المسؤوليات\n\n| الدور | المسؤولية |\n|---|---|\n'
        '| مدير الأمن | الاعتماد |\n| فريق التقنية | التنفيذ |\n')


@pytest.fixture()
def docs(monkeypatch):
    monkeypatch.setattr(A, 'check_generation_rate_limit',
                        lambda *a, **k: (True, 0))
    name = 'docs_' + uuid.uuid4().hex[:8]
    with A.app.app_context():
        c = A.get_db()
        uid = c.execute(
            'INSERT INTO users (username, email, password_hash) VALUES (?,?,?)',
            (name, name + '@x.sa', 'x')).lastrowid
        ids = {}
        for kind, flag in (('policy', 0), ('procedure', 1)):
            ids[kind] = c.execute(
                'INSERT INTO policies (user_id, domain, policy_name, framework,'
                ' content, language, is_procedure) VALUES (?,?,?,?,?,?,?)',
                (uid, 'Digital Transformation', 'وثيقة', 'DGA', BODY, 'ar',
                 flag)).lastrowid
        ids['audit'] = c.execute(
            'INSERT INTO audits (user_id, domain, framework, scope, content, '
            'language) VALUES (?,?,?,?,?,?)',
            (uid, 'Digital Transformation', 'DGA', 'full', BODY, 'ar')).lastrowid
        ids['risk'] = c.execute(
            'INSERT INTO risks (user_id, domain, asset_name, threat, risk_level,'
            ' analysis, language) VALUES (?,?,?,?,?,?,?)',
            (uid, 'Digital Transformation', 'بوابة', 'توقف', 'MEDIUM', BODY,
             'ar')).lastrowid
        c.commit()
    client = A.app.test_client()
    with client.session_transaction() as s:
        s.update(user_id=uid, username=name, role='user', lang='ar',
                 csrf_token='T')
    yield client, ids
    with A.app.app_context():
        c = A.get_db()
        c.execute('PRAGMA foreign_keys = OFF')
        for t in ('policies', 'audits', 'risks', 'strategies'):
            c.execute(f'DELETE FROM {t} WHERE user_id = ?', (uid,))
        c.commit()


@pytest.mark.parametrize('kind', ['policy', 'procedure', 'audit', 'risk'])
@pytest.mark.parametrize('fmt', ['pdf', 'docx'])
def test_saved_document_exports(docs, kind, fmt):
    client, ids = docs
    # an Arabic digital transformation strategy with the same number
    with A.app.app_context():
        c = A.get_db()
        c.execute('INSERT OR IGNORE INTO strategies (id, user_id, domain, '
                  "content, language) SELECT ?, user_id, 'Digital Transformation',"
                  f" 'x', 'ar' FROM {A._EXPORT_OWNER_TABLES[kind]} WHERE id = ?",
                  (ids[kind], ids[kind]))
        c.commit()
    d = client.get(f'/api/document/{kind}/{ids[kind]}').get_json()
    assert d['success'] and d['generation_mode'] == 'drafting'
    r = client.post(f'/api/generate-{fmt}-async', headers={'X-CSRFToken': 'T'},
                    json={'content': d['content'], 'filename': 'x',
                          'language': d['language'], 'artifact_type': kind,
                          'artifact_id': ids[kind],
                          'generation_mode': d['generation_mode']})
    assert r.status_code == 200, r.data
    task = r.get_json()['task_id']
    for _ in range(80):
        s = client.get('/api/export-status/' + task).get_json()
        if s.get('status') in ('done', 'error'):
            break
        time.sleep(.5)
    assert s.get('status') == 'done', s


def test_page_is_arabic_and_delete_works(docs):
    client, ids = docs
    html = client.get('/history?lang=ar').data.decode()
    for word in ('مسودة', 'الإجراءات', 'متوسط', 'تدقيق شامل', 'التحول الرقمي'):
        assert word in html
    assert '>MEDIUM<' not in html and 'Draft' not in html
    assert 'generation_mode:"consulting"' not in html
    for kind in ids:
        r = client.delete(f'/api/document/{kind}/{ids[kind]}',
                          headers={'X-CSRFToken': 'T'})
        assert r.get_json() == {'success': True}
        assert client.get(f'/api/document/{kind}/{ids[kind]}').status_code == 404


def test_delete_leaves_other_users_documents(docs):
    client, ids = docs
    with A.app.app_context():
        c = A.get_db()
        other = c.execute(
            "INSERT INTO policies (user_id, domain, policy_name, content) "
            "SELECT MIN(id), 'x', 'y', 'z' FROM users").lastrowid
        c.commit()
    client.delete(f'/api/document/policy/{other}', headers={'X-CSRFToken': 'T'})
    with A.app.app_context():
        c = A.get_db()
        assert c.execute('SELECT 1 FROM policies WHERE id = ?', (other,)).fetchone()
        c.execute('DELETE FROM policies WHERE id = ?', (other,))
        c.commit()


def test_structure_score_reads_the_owner_column_and_nested_headings():
    text = ('## 1. الرؤية\n\n### الركائز\n\n' + 'نص كافٍ للقسم. ' * 200
            + '\n\n## الفجوات\n\n' + 'نص كافٍ للقسم. ' * 10
            + '\n\n## خارطة الطريق\n\n'
            '| المرحلة | المبادرة | المالك |\n|---|---|---|\n'
            '| المرحلة 1 | تكامل الأنظمة | مهندس التكامل |\n'
            '| المرحلة 2 | ترحيل الأعباء | مهندس سحابة |\n'
            '| المرحلة 3 | قياس الرضا | مسؤول التجربة |\n')
    out = A._validate_document_any_type(text, 'strategy', 'ar')
    assert out['score'] == 100, out


def test_exactly_full_page_leaves_no_blank_page():
    import pymupdf
    from release_engine_v3.exporters.saved_strategy_pdf import render_saved_pdf
    cover = dict(org_name='جهة', document_title='استراتيجية', domain_display='مجال',
                 document_type_label='استراتيجية', sector='قطاع',
                 artifact_status='مسودة')
    font = A._ensure_arabic_pdf_font(required=True)[0]
    row = '\n| ' + ' | '.join(['خلية نص'] * 4) + ' |'
    head = '| ' + ' | '.join(['عمود'] * 4) + ' |\n|' + '---|' * 4
    for n in range(8, 40):
        md = '\n\n'.join(f'#### جدول {k}\n\n{head}{row * n}' for k in range(3))
        pages = pymupdf.open(stream=render_saved_pdf('## قسم\n\n' + md, cover, font))
        assert all(len(p.get_text()) > 12 for p in pages), n


def test_appetite_level_and_accepted_score_agree_and_owner_is_passed():
    from release_engine_v3 import document_prompts as dp
    risk = {'name': 'تأخر التوريد', 'category': 'تشغيلي', 'likelihood': 4,
            'impact': 5, 'treatment': 'تخفيف', 'owner': 'مدير الصيدلية',
            'treatment_plan': 'مورد بديل'}
    ar = dp.appetite_prompt([risk], 'ar')
    assert 'المالك: مدير الصيدلية' in ar and 'الخطة: مورد بديل' in ar
    assert 'منخفضة = 5' in ar
    assert 'low = 5' in dp.appetite_prompt([risk], 'en')
