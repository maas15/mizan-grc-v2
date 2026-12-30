"""One indicator, target and date for the same work in every section, and an
activity log that a reader can use."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('ADMIN_PASSWORD', 'x')
os.environ.setdefault('SECRET_KEY', 'y' * 40)

import app as A  # noqa: E402
from release_engine_v3 import gap_diagnosis as gd  # noqa: E402
from release_engine_v3 import written_strategy as ws  # noqa: E402


def _gap(name, **more):
    return dict({'name': name, 'description': 'وصف كافٍ للفجوة في هذه الوحدة',
                 'priority': 'high', 'action': 'تنفيذ العمل', 'months': '2-5'},
                **more)


def test_the_indicator_and_target_of_a_gap_reach_every_section():
    gaps = gd.parse(json.dumps([
        _gap('إجراءات تصحيحية مفتوحة', measure='نسبة الإجراءات المغلقة: 90%'),
        _gap('توقف خط التعبئة', measure='خطة معتمدة'),        # no target
        _gap('نظام وثائق غير مكتمل')]))
    assert gaps[0]['measure'] == 'نسبة الإجراءات المغلقة: 90%'
    assert 'measure' not in gaps[1] and 'measure' not in gaps[2]
    rule = gd.schedule_rule(gaps, 'ar', 'غياب إدارة الامتثال')
    assert 'الأشهر 2-5 — المؤشر والمستهدف: نسبة الإجراءات المغلقة: 90%' in rule
    assert 'مستهدفاً آخر' in rule and 'مبادرة واحدة على الأقل' in rule
    # nothing is said about indicators when none is known
    assert 'مستهدفاً آخر' not in gd.schedule_rule(gaps[1:], 'ar')
    en = gd.schedule_rule(gaps, 'en')
    assert 'indicator and target: ' in en and 'no other target' in en


def _sections(trace=True):
    pillar = ('### الركيزة {n}: محور\n\nنص الركيزة.\n\n'
              '| # | المبادرة | الوصف | المخرج المتوقع |\n|---|---|---|---|\n'
              '| 1 | {name} | تُغلق الفجوة {gap} | سجل |\n\n'
              '*يُقاس التقدم في هذه الركيزة بمؤشر KPI رقم {n} — انظر القسم السادس.*\n')
    out = {
        'vision': '| # | الهدف | المؤشر | المبرر | الإطار |\n|---|---|---|---|---|\n'
                  '| 1 | أ | ب | يُغلق الفجوة 1 | 3 أشهر |\n'
                  '| 2 | أ | ب | يُغلق الفجوة 2 | 3 أشهر |\n'
                  '| 3 | أ | ب | يُغلق الفجوة 3 | 3 أشهر |\n',
        'pillars': '## 2. الركائز\n\n' + '\n'.join((
            pillar.format(n=1, name='تعيين المالك', gap=1),
            pillar.format(n=2, name='مراجعة الوثائق', gap=3),
            pillar.format(n=3, name='حملة عامة', gap=9))),
        'gaps': '| # | الفجوة |\n|---|---|\n| 1 | س |\n| 2 | ص |\n| 3 | ع |\n',
        'kpis': '| # | وصف المؤشر | النوع |\n|---|---|---|\n'
                '| 1 | اكتمال الهيكل | قائد |\n| 2 | نسبة الإغلاق | لاحق |\n'
                '| 3 | تغطية الوثائق | لاحق |\n'}
    if trace:
        out[ws.TRACE] = ('| الإطار | الموضوع | الفجوة | المبادرة | المؤشر | الخطر |\n'
                         '|---|---|---|---|---|---|\n'
                         '| ISO | م | س | تعيين المالك | اكتمال الهيكل | — |\n'
                         '| ISO | م | ع | أخرى؛ مراجعة الوثائق | تغطية الوثائق | — |\n')
    return out


def test_a_pillar_names_the_indicator_that_measures_it():
    for trace in (True, False):
        text = ws.link_pillars(_sections(trace))['pillars']
        one, two, three = text.split('### ')[1:]
        assert 'بالمؤشر رقم 1 (اكتمال الهيكل)' in one
        assert 'بالمؤشر رقم 3 (تغطية الوثائق)' in two   # not KPI 2
        assert 'يُقاس' not in three                     # nothing measures it
        assert text.count('| سجل |') == 3
    alone = {'pillars': 'x'}
    assert ws.link_pillars(alone) == alone


def test_the_activity_log_is_written_for_its_reader():
    row = {'action': 'export_pdf', 'created_at': 't',
           'metadata': json.dumps({'filename': 'استراتيجية', 'id': 4})}
    assert A._activity_line(row, 'ar') == {
        'action': 'export_pdf', 'label': 'تصدير PDF', 'created_at': 't',
        'detail': 'استراتيجية'}
    row = {'action': 'generate_strategy', 'created_at': 't',
           'metadata': '{"domain": "Cyber Security", "language": "ar"}'}
    assert A._activity_line(row, 'ar')['label'] == 'توليد استراتيجية'
    assert A._activity_line(row, 'ar')['detail'] == 'الأمن السيبراني'
    row = {'action': 'new_thing', 'created_at': 't', 'metadata': 'not json'}
    assert A._activity_line(row, 'en')['label'] == 'New Thing'


def test_each_file_taken_is_one_line_in_the_log(monkeypatch):
    seen = []
    monkeypatch.setattr(A, 'log_action', lambda *a: seen.append(a))
    from urllib.parse import quote
    for header, code, user in (
            ("attachment; filename=x.docx; filename*=UTF-8''"
             + quote('سياسة_الوصول.docx'), 200, 7),
            ('attachment; filename="report.pdf"', 200, 7),
            ('inline', 200, 7), ('attachment; filename=a.pdf', 404, 7),
            ('attachment; filename=a.pdf', 200, None)):
        with A.app.test_request_context('/'):
            if user:
                A.session['user_id'] = user
            A._log_export(A.app.response_class(
                b'x', status=code, headers={'Content-Disposition': header}))
    assert seen == [(7, 'export_docx', {'filename': 'سياسة الوصول'}),
                    (7, 'export_pdf', {'filename': 'report'})]


def test_counts_are_of_the_table_not_of_the_list_shown():
    with A.app.app_context():
        conn = A.get_db()
        uid = conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES "
            "('count_test', 'count@test.local', 'x')").lastrowid
        for n in range(230):
            conn.execute(
                'INSERT INTO project_tasks (user_id, title, domain, category, '
                'priority, status, description) VALUES (?,?,?,?,?,?,?)',
                (uid, f'مهمة {n} <b>', 'Cyber Security', 'gap_mitigation',
                 'high', 'done' if n < 5 else 'todo', ''))
        for _ in range(120):
            A.log_action(uid, 'export_pdf', {'filename': 'وثيقة'})
        conn.commit()
    try:
        client = A.app.test_client()
        with client.session_transaction() as s:
            s['user_id'], s['username'] = uid, 'count_test'
        page = client.get('/profile?lang=ar').get_data(as_text=True)
        assert '(230)' in page and '(225)' in page and '(5)' in page
        assert 'أحدث 200 مهمة من 230' in page
        assert 'تصدير PDF' in page and 'معالجة فجوة' in page
        page = client.get('/history?lang=ar').get_data(as_text=True)
        assert page.count('<div class="val">120</div>') == 2
        assert 'تصدير PDF' in page and '\\u06' not in page
        assert client.get('/dashboard?lang=ar').status_code == 200
    finally:
        with A.app.app_context():
            conn = A.get_db()
            for table in ('project_tasks', 'audit_logs'):
                conn.execute(f'DELETE FROM {table} WHERE user_id = ?', (uid,))
            conn.execute('DELETE FROM users WHERE id = ?', (uid,))
            conn.commit()


def test_records_are_found_from_the_page_in_either_language():
    with A.app.app_context():
        conn = A.get_db()
        uid = conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES "
            "('lang_test', 'lang@test.local', 'x')").lastrowid
        for n, domain in enumerate(('المعايير العالمية', 'Global Standards',
                                    'Cyber Security')):
            conn.execute('INSERT INTO training_materials (user_id, domain, title)'
                         ' VALUES (?, ?, ?)', (uid, domain, f'm{n}'))
            conn.execute('INSERT INTO org_memory (user_id, domain, org_name, '
                         'updated_at) VALUES (?, ?, ?, ?)',
                         (uid, domain, f'org{n}', f'2026-01-0{n + 1}'))
        conn.commit()
    try:
        client = A.app.test_client()
        with client.session_transaction() as s:
            s['user_id'], s['username'] = uid, 'lang_test'
        for name in ('المعايير العالمية', 'Global Standards'):
            got = client.get('/api/training-materials',
                             query_string={'domain': name}).get_json()
            assert {m['title'] for m in got['materials']} == {'m0', 'm1'}
            got = client.get('/api/org-memory',
                             query_string={'domain': name}).get_data(as_text=True)
            assert 'org1' in got and 'org2' not in got      # the newest one
    finally:
        with A.app.app_context():
            conn = A.get_db()
            for table in ('training_materials', 'org_memory'):
                conn.execute(f'DELETE FROM {table} WHERE user_id = ?', (uid,))
            conn.execute('DELETE FROM users WHERE id = ?', (uid,))
            conn.commit()
    # text that is no domain is not taken for one
    assert A._domain_key('General') == 'General' and A._domain_key(None) == ''


def test_the_board_paper_stands_on_its_own():
    from release_engine_v3 import board_summary as bs
    for lang, words in (('ar', ('بكلماتها لا برقمها', 'خلية A واحدة',
                                'المستهدف نفسه للمؤشر نفسه')),
                        ('en', ('never by its number', 'exactly one A',
                                'the same target for the same month'))):
        text = bs.prompt(lang, domain='x', profile='p', gaps='', frameworks=[])
        assert all(w in text for w in words)
    # the privacy role does not lead the data programme
    assert 'CDO' in gd.lead_rule('data', 'ar') and 'CDO' in gd.lead_rule('data', 'en')
    assert gd.lead_rule('cyber', 'ar') == ''


def test_work_waits_for_what_it_is_built_on():
    gaps = gd.parse(json.dumps([
        _gap('خطة استمرارية لخط التعبئة', months='4-8', after=2),
        _gap('تحليل الأثر على الأعمال', months='3-6', after=0),
        _gap('اختبار خطة الاستمرارية', months='7-9', after='1'),
        _gap('برنامج تدريب العاملين', months='2-5'),
        _gap('جدول التدقيق الداخلي', months='8-12', after=9)]))
    assert [g['months'] for g in gaps] == ['7-11', '3-6', '12-14', '2-5', '8-12']
    # two gaps that name each other: an end is reached, inside the 24 months
    loop = gd.parse(json.dumps([
        _gap('الفجوة الأولى هنا', months='1-3', after=2),
        _gap('الفجوة الثانية هنا', months='2-4', after=1),
        _gap('الفجوة الثالثة هنا', months='5-6', after=3)]))
    for gap in loop:
        first, last = map(int, gap['months'].split('-'))
        assert 1 <= first <= last <= 24
