"""Policies, procedures, audits, risks and training: complete, faithful files."""
import io
import os
import re
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('SECRET_KEY', 'test-secret-key-for-plain-documents-0001')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password-1')

import app as A  # noqa: E402
from release_engine_v3 import document_prompts as dp  # noqa: E402
from release_engine_v3 import plain_document as pd  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AR_DOMAIN = 'الأمن السيبراني'

DOC = '''# سياسة إدارة الوصول المميز

## 1. الأدوار

| النشاط | مجلس الإدارة | CISO | CIO | مدير IAM |
|--------|:---:|:---:|:---:|:---:|
| اعتماد السياسة | A | R | C | I |
| منح الوصول المميز | I | A | C | R |

**مفتاح RACI:** R = مسؤول التنفيذ | A = المساءل النهائي | C = مستشار

## 2. تقييم المخاطر

| الاحتمالية | التأثير | الدرجة | الخطورة |
|---|---|---|---|
| 4 | 5 | 20 | حرج |

| # | الخطر | الاحتمالية | التأثير | الدرجة | التصنيف |
|---|---|---|---|---|---|
| 1 | تصعيد الصلاحيات | 4 | 5 | 20 | حرج |

## 3. الخطوات

1. **الاحتواء الفوري:** تعليق الصلاحيات خلال ساعة
2. **التوثيق:** تسجيل الحادثة

| الخطوة | الإجراء | المسؤول | المدة |
|---|---|---|---|
| 1 | تقديم طلب استثناء مكتوب يتضمن المبرر | الطرف الطالب | قبل التطبيق |
| 2 | تقييم المخاطر المرتبطة بالاستثناء | مدير IAM | 3 أيام عمل |
| 1.3 | التوثيق | مدير IAM | يوم |

## 4. ملخص المخاطر

نص الخلاصة.
'''


def _tables(md):
    out, cur = [], []
    for line in md.split('\n') + ['']:
        if line.strip().startswith('|'):
            if not pd.is_separator(line):
                cur.append([c.replace('*', '') for c in pd.split_row(line)])
        elif cur:
            out.append(cur)
            cur = []
    return out


def test_tidy_keeps_every_table():
    assert _tables(pd.tidy(DOC)) == _tables(DOC)


def test_tidy_twice_changes_nothing():
    once = pd.tidy(DOC)
    assert pd.tidy(once) == once


def test_prose_divider_is_not_a_table():
    text = pd.tidy(DOC)
    assert 'R = مسؤول التنفيذ • A = المساءل النهائي • C = مستشار' in text


def test_really_broken_rows_are_fixed():
    md = '| # | أ | ب |\n|---|---|---|\n| س | ص |\n|  |  |  |\n| 2 | ع |\n'
    assert _tables(pd.tidy(md)) == [[['#', 'أ', 'ب'], ['1', 'س', 'ص'], ['2', 'ع', '']]]


@pytest.fixture(scope='module')
def client():
    with A.app.app_context():
        db = A.get_db()
        db.execute("INSERT OR IGNORE INTO users(username, email, password_hash) "
                   "VALUES('plain_doc_user', 'pd@example.com', 'x')")
        db.commit()
        uid = db.execute("SELECT id FROM users WHERE username = 'plain_doc_user'"
                         ).fetchone()[0]
    c = A.app.test_client()
    with c.session_transaction() as s:
        s.update(user_id=uid, username='plain_doc_user', role='user', lang='ar',
                 csrf_token='T')
    c.uid = uid
    return c


def _save(uid, kind, text):
    with A.app.app_context():
        db = A.get_db()
        if kind == 'risk':
            cur = db.execute(
                'INSERT INTO risks(user_id, domain, asset_name, threat, risk_level,'
                ' analysis, language) VALUES(?,?,?,?,?,?,?)',
                (uid, AR_DOMAIN, 'أصل', 'تهديد', 'HIGH', text, 'ar'))
        else:
            cur = db.execute(
                'INSERT INTO policies(user_id, domain, policy_name, framework,'
                ' content, language) VALUES(?,?,?,?,?,?)',
                (uid, AR_DOMAIN, 'س', 'NCA ECC', text, 'ar'))
        db.commit()
        return cur.lastrowid


def _export(client, fmt, kind, doc_type):
    aid = _save(client.uid, kind, pd.tidy(DOC))
    r = client.post(f'/api/generate-{fmt}', headers={'X-CSRFToken': 'T'}, json={
        'content': pd.tidy(DOC), 'filename': 'x', 'language': 'ar',
        'doc_type': doc_type, 'domain': AR_DOMAIN, 'org_name': '', 'sector': '',
        'artifact_id': aid, 'artifact_type': kind, 'generation_mode': 'drafting'})
    assert r.status_code == 200, r.data[:300]
    return r.data


@pytest.mark.parametrize('kind,label', [('policy', 'وثيقة سياسة'),
                                        ('risk', 'تحليل المخاطر')])
def test_word_file_is_the_document(client, kind, label):
    from docx import Document
    doc = Document(io.BytesIO(_export(client, 'docx', kind, label)))
    clean = lambda t: re.sub(r'\s+', ' ', re.sub('[\u200e\u200f\u202a-\u202e\u2066-\u2069]', '', t)).strip()
    got = [[[clean(c.text) for c in r.cells] for r in t.rows] for t in doc.tables]
    for want in _tables(DOC):
        assert want in got
    text = [clean(p.text) for p in doc.paragraphs]
    assert not [t for t in text if '**' in t]
    assert '1. الاحتواء الفوري: تعليق الصلاحيات خلال ساعة' in text
    heads = [clean(p.text) for p in doc.paragraphs
             if p.style.name.startswith('Heading') and re.match(r'\d', p.text)]
    assert heads == ['1. الأدوار', '2. تقييم المخاطر', '3. الخطوات', '4. ملخص المخاطر']
    # Cover: the document's own title, Arabic organisation and date.
    assert 'سياسة إدارة الوصول المميز' in text[:4]
    assert 'The Organization' not in ' '.join(text)
    meta = {r.cells[0].text: r.cells[1].text for r in doc.tables[0].rows}
    assert not re.search('[A-Za-z]', meta['تاريخ الإعداد'])
    assert 'القطاع' not in meta


def test_pdf_builds_and_has_no_markup(client):
    import pymupdf
    with pymupdf.open(stream=_export(client, 'pdf', 'policy', 'وثيقة سياسة'),
                      filetype='pdf') as f:
        text = '\n'.join(p.get_text() for p in f)
    assert '**' not in text and '|' not in text
    assert 'The Organization' not in text


@pytest.mark.skipif(not shutil.which('node'), reason='node is not installed')
def test_screen_shows_the_same_tables():
    js = open(os.path.join(ROOT, 'static/js/grc-markdown.js'), encoding='utf-8').read()
    code = js + ('\nconst h=grcPlainMarkdownToHTML(require("fs").readFileSync(0,"utf8"));'
                 'console.log(h)')
    html = subprocess.run(['node', '-e', code], input=pd.tidy(DOC), text=True,
                          capture_output=True, check=True).stdout
    got = [[[re.sub('<[^>]+>', '', c) for c in re.findall(r'<t[hd][^>]*>(.*?)</t[hd]>', r)]
            for r in re.findall(r'<tr>(.*?)</tr>', t)]
           for t in re.findall(r'<table>(.*?)</table>', html, re.S)]
    assert got == _tables(DOC)
    assert '<li value="1"><strong>الاحتواء الفوري:</strong>' in html


# ── generation ────────────────────────────────────────────────────────────
def _scripted(monkeypatch, answers):
    asked = []

    def fake(prompt, language='en', task_type='generate', content_type=None):
        asked.append(prompt)
        text, cut = answers[min(len(asked), len(answers)) - 1]
        A._AI_ANSWER.cut = cut
        return text
    monkeypatch.setattr(A, 'generate_ai_content', fake)
    return asked


def test_cut_answer_is_completed(monkeypatch):
    part1 = '# س\n\n## 1. أ\n\n| أ | ب |\n|---|---|\n| 1 | 2 |\n| 3 | الت'
    part2 = '| أ | ب |\n|---|---|\n| 3 | 4 |\n\n## 2. ب\n\nنهاية.'
    asked = _scripted(monkeypatch, [(part1, True), (part2, False)])
    text, complete = A._generate_document('P', 'ar', 'policy')
    assert complete and len(asked) == 2
    assert _tables(text) == [[['أ', 'ب'], ['1', '2'], ['3', '4']]]
    assert text.rstrip().endswith('نهاية.')


def test_unfinished_answer_is_trimmed_and_reported(monkeypatch):
    _scripted(monkeypatch, [('# س\n\nنص.\n\n## 9.2 مسار\n\n| ا | التكر', True)])
    text, complete = A._generate_document('P', 'ar', 'policy')
    assert not complete
    assert 'التكر' not in text and not text.rstrip().endswith('مسار')
    val = A._incomplete_note({'valid': True, 'score': 90, 'issues': []}, 'ar')
    assert not val['valid'] and 'غير مكتملة' in val['issues'][0]


def test_provider_reports_a_cut_answer():
    A._note_answer_end('max_tokens')
    assert A._AI_ANSWER.cut
    A._note_answer_end('end_turn')
    assert not A._AI_ANSWER.cut


def test_ecc_numbers_that_do_not_exist_are_removed():
    md = ('| # | مرجع NCA ECC | المدة |\n|---|---|---|\n| 1 | 3-3-1 | 3-5 أيام |\n'
          '| 2 | 2-10-9 | شهر |\n| 3 | 2-2-3 | يوم |\n\nخلال 3-5 أيام وفق 3-3-2.')
    out = dp.fix_control_numbers(md, 'NCA ECC (Essential Cybersecurity Controls)')
    assert '3-3-1' not in out and '3-3-2' not in out and '2-10-9' not in out
    assert '| 2-10 |' in out and '2-2-3' in out and out.count('3-5 أيام') == 2
    assert dp.fix_control_numbers(md, 'ISO 27001') == md


def test_title_is_not_doubled():
    assert dp.titled('سياسة إدارة الوصول', 'ar') == 'سياسة إدارة الوصول'
    assert dp.titled('إدارة الوصول', 'ar') == 'سياسة إدارة الوصول'
    assert dp.titled('Access Control Policy', 'en') == 'Access Control Policy'


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_prompts_name_only_the_chosen_framework(lang):
    others = ('NCA ECC', 'ISO 27001', 'ISO 31000', 'COSO', 'NIST', 'SAMA', 'COBIT')
    fw = 'PCI DSS v4.0'
    risks = [{'name': 'x', 'category': 'c', 'likelihood': 4, 'impact': 5}]
    made = [dp.policy_prompt('Access', fw, fw, 'Cyber', lang),
            dp.procedure_prompt('Access', '', fw, fw, 'Cyber', lang),
            dp.audit_prompt('t', 'full', fw, fw, 'Cyber', '', lang),
            dp.review_prompt('p', 'compliance', fw, fw, lang),
            dp.revise_prompt('p', 'r', fw, fw, lang),
            dp.remediation_prompt(['g'], '', '', 'Cyber', lang),
            dp.appetite_prompt(risks, lang)]
    for text in made:
        assert not [o for o in others if o in text]


def test_audit_scope_and_document_reach_the_prompt():
    texts = {s: dp.audit_prompt('t', s, 'X', 'X', 'D', '', 'ar')
             for s in ('full', 'controls', 'compliance')}
    assert len(set(texts.values())) == 3
    long_doc = 'أ' * 20000 + 'النهاية'
    assert 'النهاية' in dp.audit_prompt('t', 'full', 'X', 'X', 'D', long_doc, 'ar')
    # Without evidence no findings or compliance percentage may be claimed.
    assert 'لا تكتب نتائج مثبتة أو نسبة امتثال' in texts['full'].replace('ولا تكتب', 'لا تكتب')


class _Upload:
    def __init__(self, name, data):
        self.filename, self._d = name, data

    def read(self):
        return self._d


def test_word_upload_is_read_with_its_tables():
    from docx import Document
    d = Document()
    d.add_paragraph('سياسة النسخ')
    t = d.add_table(rows=1, cols=2)
    t.rows[0].cells[0].text, t.rows[0].cells[1].text = 'التكرار', 'يومي'
    buf = io.BytesIO()
    d.save(buf)
    text, bad = A._read_evidence_files([_Upload('p.docx', buf.getvalue()),
                                        _Upload('scan.png', b'\x89PNG')])
    assert 'سياسة النسخ' in text and 'التكرار | يومي' in text
    assert bad == ['scan.png']


def test_uploaded_document_wins_over_the_open_policy():
    with A.app.test_request_context('/'):
        p = A._build_audit_prompt({'language': 'ar', 'framework': 'X',
                                   '_file_text': 'UPLOADED', 'policy_content': 'OPEN'}, 0)
    assert 'UPLOADED' in p and 'OPEN' not in p


def test_unfinished_revision_keeps_the_policy(client, monkeypatch):
    pid = _save(client.uid, 'policy', 'الأصل')
    monkeypatch.setattr(A, '_generate_document', lambda *a, **k: ('ناقص', False))
    A.create_background_task('rev-1', client.uid, AR_DOMAIN)
    with A.app.app_context():
        A._run_policy_revision_task('rev-1', client.uid, 'p', 'ar', '', pid)
        assert A.get_background_task('rev-1')['status'] == 'error'
        row = A.get_db_direct().execute(
            'SELECT content FROM policies WHERE id = ?', (pid,)).fetchone()
    assert row['content'] == 'الأصل'


# ── page ──────────────────────────────────────────────────────────────────
def test_page_panels_and_labels():
    html = open(os.path.join(ROOT, 'templates/domain.html'), encoding='utf-8').read()
    main = html[html.index('<main'):html.index('</main>')]
    for tab in ('assets-tab', 'findings-tab', 'training-tab'):
        assert re.search(rf'<div class="tab-content hidden" id="{tab}">', main)
    for ident in ('podcast-player', 'training-modal'):
        assert html.count(f'id="{ident}"') <= 1
    assert "framework:'ISO 27001'" not in html
    assert 'تقييم الامتثال' not in html[html.index('function cleanAuditOutput'):][:900]


def test_ecc_number_with_its_framework_name():
    from release_engine_v3 import document_prompts as dp
    out = dp.fix_control_numbers('وفق ECC-2-2-2 و ECC 3-3-5', 'NCA ECC')
    assert '2-2-2' in out and '3-3-5' not in out


ALL_DOMAINS = [
    ('ar', d) for d in ('الأمن السيبراني', 'إدارة البيانات', 'الذكاء الاصطناعي',
                        'التحول الرقمي', 'المعايير العالمية',
                        'إدارة المخاطر المؤسسية')
] + [
    ('en', d) for d in ('Cyber Security', 'Data Management',
                        'Artificial Intelligence', 'Digital Transformation',
                        'Global Standards', 'Enterprise Risk Management')
]


@pytest.mark.parametrize('lang,domain', ALL_DOMAINS)
@pytest.mark.parametrize('kind', ['policy', 'audit', 'risk', 'procedure'])
def test_every_document_exports_in_every_domain(client, lang, domain, kind):
    import pymupdf
    from docx import Document
    text = pd.tidy(DOC)
    aid = None
    with A.app.app_context():
        db = A.get_db()
        if kind == 'risk':
            aid = db.execute(
                'INSERT INTO risks(user_id, domain, asset_name, threat,'
                ' risk_level, analysis, language) VALUES(?,?,?,?,?,?,?)',
                (client.uid, domain, 'أصل', 'هجمات', 'HIGH', text,
                 lang)).lastrowid
        elif kind == 'policy':
            aid = db.execute(
                'INSERT INTO policies(user_id, domain, policy_name, framework,'
                ' content, language) VALUES(?,?,?,?,?,?)',
                (client.uid, domain, 'س', 'ISO 31000', text, lang)).lastrowid
        elif kind == 'audit':
            aid = db.execute(
                'INSERT INTO audits(user_id, domain, framework, content,'
                ' language) VALUES(?,?,?,?,?)',
                (client.uid, domain, 'ISO 31000', text, lang)).lastrowid
        db.commit()
    body = {'content': text, 'filename': 'x', 'language': lang,
            'doc_type': 'Document', 'domain': domain, 'artifact_id': aid,
            'artifact_type': kind, 'generation_mode': 'drafting'}
    files = {}
    for fmt in ('docx', 'pdf'):
        r = client.post(f'/api/generate-{fmt}', headers={'X-CSRFToken': 'T'},
                        json=body)
        assert r.status_code == 200, (fmt, r.data[:300])
        files[fmt] = r.data
    doc = Document(io.BytesIO(files['docx']))
    clean = lambda t: re.sub(r'\s+', ' ', re.sub(
        '[\u200e\u200f\u202a-\u202e\u2066-\u2069]', '', t)).strip()
    got = [[[clean(c.text) for c in row.cells] for row in t.rows]
           for t in doc.tables]
    for want in _tables(DOC):
        assert want in got
    with pymupdf.open(stream=files['pdf'], filetype='pdf') as f:
        # No strategy sections were added: cover, and the few written pages.
        assert 2 <= len(f) <= 5
        assert '**' not in ''.join(p.get_text() for p in f)


def test_a_word_repair_does_not_touch_other_words():
    from professional_strategy_render import prcy47_fix_ar_fragments as fix
    for text in ('فتح إجراء الإنهاء في السجل', 'ناتج العملية', 'خلال مسؤول الوحدة',
                 'مسؤول الالتزام', 'من خلال ناتج القياس'):
        assert fix(text) == text
    assert fix('جراء الإ') == 'الإجراء' and fix('| طوة الخ |') == '| الخطوة |'
    assert fix('مسؤول ال |') == 'المسؤول |'
