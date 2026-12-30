"""The page and the files show the tables and dates of the document itself."""
import json
import shutil
import subprocess

import pytest

from release_engine_v3 import gap_diagnosis as gd
from release_engine_v3 import written_strategy as ws
from release_engine_v3.document_prompts import strategy_control_rule

_NODE = r"""
const fs=require('fs'),vm=require('vm');
const c={console,document:{createElement:()=>({}),documentElement:{getAttribute:()=>'ar'}}};c.window=c;
vm.createContext(c);
vm.runInContext(fs.readFileSync('static/js/rel32-preview-table-schema.js','utf8'),c);
const S=c.Rel32PreviewTableSchema, d=S.detectRel32PreviewSchema;
console.log(JSON.stringify([
 d(['#','النشاط','المسؤول','الجدول الزمني','المخرجات']),
 d(['الخطوة','الإجراء','النظام/الأداة','المسؤول','المخرج']),
 d(['المرحلة','الفترة','المبادرة','المسؤول','المخرج','الإطار']),
 S.validateKpiMainByDomIndex(
  ['#','وصف المؤشر','النوع','القيمة المستهدفة','صيغة الاحتساب','مصدر','التكرار','المالك'],
  ['1','نسبة الاكتمال','قائد','100% خلال 6 أشهر','(أ ÷ ب) × 100','سجل الموارد البشرية','شهري','الإدارة التنفيذية'])]));
"""


@pytest.mark.skipif(not shutil.which('node'), reason='node is not installed')
def test_a_table_keeps_the_columns_it_was_written_with():
    out = subprocess.run(['node', '-e', _NODE], capture_output=True, text=True,
                         check=True).stdout
    roadmap, guide, older, errors = json.loads(out)
    assert roadmap is None and guide is None    # no empty column, none dropped
    assert older == 'roadmap'
    assert errors == []


def _sections():
    def table(head, rows):
        return '\n'.join(['| ' + ' | '.join(head) + ' |',
                          '|' + '---|' * len(head)]
                         + ['| ' + ' | '.join(r) + ' |' for r in rows])
    return {
        'gaps': '## 4. تحليل الفجوات\n\n' + table(
            ['#', 'الفجوة', 'الوصف'], [['1', 'حسابات مشتركة', 'س'], ['2', 'لا مراقبة ليلية', 'س'],
                                       ['3', 'فشل الاستعادة', 'س']]),
        'pillars': '## 2. الركائز\n\n' + table(
            ['#', 'المبادرة', 'الوصف'], [['1', 'حسابات فردية', 'س'], ['2', 'خدمة مراقبة', 'س']]),
        'kpis': '## 6. المؤشرات\n\n' + table(
            ['#', 'وصف المؤشر'], [['1', 'نسبة الحسابات الفردية'], ['2', 'ساعات التغطية']]),
        'confidence': '## 7. المخاطر\n\n' + table(
            ['#', 'المخاطر'], [['1', 'تكرار الحادثة']]),
    }


def test_matrix_accepts_several_numbers_in_a_cell():
    answer = ('| 1 | 1، 2 | 1 | 1 | 1 | إدارة هويات الدخول |\n'
              '**2** | 2 | 2 | 0 | 0 | مراقبة الأحداث\n3 | 0 | 0 | 1 | 1 | النسخ الاحتياطية')
    got = ws.trace_section(answer, _sections(), ['NCA ECC'], 'ar')
    assert 'حسابات فردية؛ خدمة مراقبة' in got
    assert got.count('| NCA ECC |') == 3


def test_matrix_needs_every_gap_first_and_most_of_them_at_the_end():
    answer = '1 | 1 | 1 | 1 | 1 | إدارة الهويات\n2 | 2 | 2 | 1 | 1 | المراقبة'
    assert ws.trace_section(answer, _sections(), ['NCA ECC'], 'ar') == ''
    got = ws.trace_section(answer, _sections(), ['NCA ECC'], 'ar', True)
    assert '| — | — | فشل الاستعادة | — | — | — |' in got
    assert ws.trace_section('تعذر', _sections(), ['NCA ECC'], 'ar', True) == ''


def test_matrix_survives_the_answer_clean_up():
    """The clean-up put the first number of «1 | 3 | …» on its own line, and
    every matrix was refused after it."""
    import app
    rows = ['1 | 1 | 1 | 1 | 2 | تعريف البيانات', '2 | 2 | 2 | 1 | 1 | الموافقة',
            '3 | 2 | 2 | 0 | 2 | الحفظ']
    names = ['PDPL', 'NDMO Data Governance Framework']
    for answer in ('\n'.join(rows),
                   '\n'.join(f'| {r} |' for r in rows),
                   ws.trace_prompt(_sections(), names, 'ar').split('\n\n')[-1]
                   + '\n' + '\n'.join(f'| {r} |' for r in rows)):
        got = ws.trace_section(
            app.clean_ai_response(answer), _sections(), names, 'ar')
        assert got.count('| NDMO Data Governance Framework |') == 2, answer
        assert '| PDPL | الموافقة | لا مراقبة ليلية | خدمة مراقبة |' in got


def test_matrix_accepts_names_in_place_of_numbers():
    names = ['PDPL', 'ISO 27001', 'NIST CSF 2']
    answer = ('| 1 | حسابات فردية | 1 | 1 | ISO 27001 | الهويات |\n'
              '| 2 | 2 | 2 | 1 | PDPL | المراقبة |\n'
              '| 3 | 0 | 0 | 1 | NIST CSF 2 | الاستعادة |')
    got = ws.trace_section(answer, _sections(), names, 'ar')
    assert '| ISO 27001 | الهويات | حسابات مشتركة | حسابات فردية |' in got
    assert '| NIST CSF 2 | الاستعادة | فشل الاستعادة | — | — |' in got


def test_matrix_accepts_the_arabic_name_of_a_framework():
    """With two frameworks the matrix was missing from the page: the answer
    named them, and only a number was read."""
    names = ['PDPL', 'NDMO Data Governance Framework']
    also = ['نظام حماية البيانات الشخصية (PDPL)', 'إطار حوكمة البيانات (NDMO)']
    answer = ('| 1 | 1 | 1 | 1 | إطار حوكمة البيانات | تعريف البيانات |\n'
              '| 2 | 2 | 2 | 1 | نظام حماية البيانات الشخصية | الموافقة |\n'
              '| 3 | 2 | 2 | 1 | NDMO | الحفظ |')
    got = ws.trace_section(answer, _sections(), names, 'ar', False, also)
    assert got.count('| NDMO Data Governance Framework |') == 2
    assert '| PDPL | الموافقة |' in got


def test_the_name_of_the_framework_is_not_doubled():
    text = '## 1. الرؤية\n\nالالتزام بضوابط الضوابط الأساسية للأمن السيبراني'
    got = ws.split(text, lambda line: 'vision')['vision']
    assert 'الالتزام بالضوابط الأساسية' in got


def test_gaps_carry_one_timetable_for_every_section():
    answer = json.dumps([
        {'name': f'حسابات مشتركة للمقاولين {i}', 'priority': 'high',
         'description': 'لا يمكن معرفة من دخل إلى الشبكة عن بعد',
         'action': 'إصدار حسابات فردية', 'months': m}
        for i, m in enumerate(['2-4', '9-3', '5-30', '6-8'])], ensure_ascii=False)
    gaps = gd.parse(answer)
    assert [g.get('months') for g in gaps] == ['2-4', None, None, '6-8']
    rule = gd.schedule_rule(gaps, 'ar', 'غياب الإدارة')
    assert 'الفجوة 1 (غياب الإدارة)' in rule and 'الأشهر 1-3' in rule
    assert 'الفجوة 2 (حسابات مشتركة للمقاولين 0)' in rule
    assert 'الفجوة 5 (حسابات مشتركة للمقاولين 3)' in rule and 'الفجوة 3' not in rule
    assert gd.schedule_rule([{'name': 'x', 'description': 'y'}], 'en') == ''


def test_a_missing_department_is_not_named_twice():
    profile = {'org_name': 'x', 'challenges': 'لا مراقبة', 'org_structure_is_none': True}
    assert 'لا تكرره' in gd.request(profile, 'cyber', 'NCA ECC', 'ar')
    profile['org_structure_is_none'] = False
    assert 'لا تكرره' not in gd.request(profile, 'cyber', 'NCA ECC', 'ar')


def test_domains_of_the_selected_framework_have_their_own_names():
    rule = strategy_control_rule(['NCA ECC (Essential Cybersecurity Controls)'], 'ar')
    assert '3: صمود الأمن السيبراني' in rule and '2-10: إدارة الثغرات' in rule
    assert 'ECC' not in strategy_control_rule(['ISO 31000'], 'ar')


def test_evidence_is_one_list_under_its_own_label():
    import app
    md = ('## 4. الفجوات\n\n**الأدلة المطلوبة:**\n☐ قرار معتمد\n☐ سجل محدث\n\n'
          '**الأدلة المطلوبة:** ☐ تقرير أول\n☐ تقرير ثانٍ\n')
    blocks = app._sections_to_json({'gaps': md}, 'Cyber Security', 'ar')['sections'][0]['blocks']
    assert [(b['type'], b['label'], len(b['items'])) for b in blocks] == [
        ('evidence', 'الأدلة المطلوبة', 2)] * 2


def test_signs_without_a_glyph_use_a_font_that_has_them():
    import app
    got = app._pdf_signs('☐ ≥ 90% ✓')
    assert 'ZapfDingbats' in got and 'Symbol' in got and '☐' not in got


def test_the_notice_says_that_documents_are_saved():
    import app
    for lang in ('ar', 'en'):
        text = app.TRANSLATIONS[lang]['disclaimer'] if hasattr(
            app, 'TRANSLATIONS') else ''
        assert 'لا يحفظ' not in text and 'does not save' not in text


@pytest.mark.parametrize('board', [True, False])
def test_the_status_route_returns_the_written_document(board):
    import uuid

    import app as A
    keys = ('vision', 'pillars', 'gaps', 'roadmap', 'kpis', 'confidence')
    sections = {k: f'## {i}. قسم {k}\n\nنص القسم كما كتبه النموذج.'
                for i, k in enumerate(keys, 1)}
    if not board:
        sections['environment'] = '## 3. البيئة\n\nنص.'
        sections[ws.TRACE] = '## 8. مصفوفة تتبع الأطر المرجعية\n\n| أ | ب |\n|---|---|\n| 1 | 2 |'
    name, task = 'st' + uuid.uuid4().hex[:8], uuid.uuid4().hex
    with A.app.app_context():
        conn = A.get_db()
        conn.execute('INSERT INTO users(username,email,password_hash) VALUES(?,?,?)',
                     (name, name + '@x', 'x'))
        conn.commit()
        uid = conn.execute('SELECT id FROM users WHERE username=?', (name,)).fetchone()[0]
    with A.app.test_request_context('/'):
        A.session['user_id'] = uid
        saved = A._store_written_strategy(
            sections, {'domain': 'Digital Transformation', 'org_name': 'x'},
            'Digital Transformation', 'ar', 'عنوان', board=board).get_json()
    A.create_background_task(task, uid, 'Digital Transformation')
    A.complete_background_task(task, json.dumps(
        {'success': True, 'strategy_id': saved['strategy_id']}))
    client = A.app.test_client()
    with client.session_transaction() as s:
        s.update(user_id=uid, username=name, role='user', lang='ar')
    got = client.get('/api/strategy-status/' + task).get_json()
    assert got['status'] == 'done', got
    assert set(got['result']['sections']) == set(sections)
    assert len(got['result']['content_json']['sections']) == len(sections)


def test_a_table_of_scored_risks_gives_the_level_of_the_worst():
    from release_engine_v3.risk_level import concluded, likelihood_and_impact
    text = ('| المعرّف | وصف الخطر | الاحتمالية | التأثير | الدرجة المتأصلة | الخطورة '
            '| الدرجة المتبقية | الخطورة المتبقية |\n|---|---|---|---|---|---|---|---|\n'
            '| R-2 | لا رؤية لأداء المورد | 4 | 3 | 12 | عالٍ | 4 | منخفض |\n'
            '| R-1 | توقف بوابة الدفع | 5 | 5 | 25 | حرج | 8 | متوسط |\n')
    assert concluded(text) == 'CRITICAL'
    assert likelihood_and_impact(text) == (5, 5)
    # a treatment plan has no scores
    assert concluded('| الإجراء | الأثر |\n|---|---|\n| 1 | أقل |') == ''


def test_a_strategy_with_two_frameworks_is_saved_with_its_matrix(monkeypatch):
    import app
    body = dict({k: 'س' for k in ws.ORDER}, **_sections())
    monkeypatch.setattr(ws, 'split', lambda text, find: dict(body))
    monkeypatch.setattr(ws, 'problems', lambda sections, lang: {})
    monkeypatch.setattr(app, '_generate_document', lambda *a, **k: (
        app.clean_ai_response(
            '1 | 1 | 1 | 1 | مكتب إدارة البيانات الوطنية | تعريف البيانات\n'
            '2 | 2 | 2 | 1 | نظام حماية البيانات الشخصية | الموافقة\n'
            '3 | 2 | 2 | 1 | 2 | الحفظ'), True))
    monkeypatch.setattr(app, '_store_written_strategy',
                        lambda sections, *a, **k: sections)
    with app.app.test_request_context('/'):
        app.session['user_id'] = 1
        got = app._save_written_strategy('x', '[SECTION]' * 6, {
            'frameworks': ['PDPL (Personal Data Protection Law)',
                           'NDMO Data Governance Framework']},
            'Data Management', 'ar')
    assert got[ws.TRACE].count('| NDMO Data Governance Framework |') == 2
    assert '| PDPL | الموافقة |' in got[ws.TRACE]
