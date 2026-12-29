# -*- coding: utf-8 -*-
"""Names shown by the traceability window, and the language of the tables,
the evidence gate and that window itself."""
import json
import os
import shutil
import subprocess

import pytest

from release_engine_v3.strategy_task_rows import linked_names

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONFIDENCE = """### عوامل درجة الثقة

| # | العامل | الدرجة |
|---|---|---|
| 1 | اكتمال المدخلات | 80 |
| 2 | جاهزية الموارد | 60 |

### المخاطر الرئيسية

| # | الخطر | الاحتمالية | التأثير | خطة المعالجة |
|---|---|---|---|---|
| 1 | تأخر الموردين في التسليم | عالية | عالي | عقد بديل |
| 2 | مقاومة التغيير | متوسطة | عالي | تدريب |
"""


def test_risks_are_the_risk_table_not_the_confidence_factors():
    assert linked_names(CONFIDENCE, 'risk') == [
        'تأخر الموردين في التسليم', 'مقاومة التغيير']


def test_long_names_are_kept_and_repeats_dropped():
    name = 'A register of every model in use, its owner, its purpose and the date of its last review'
    text = ('| # | Gap | Description |\n|---|---|---|\n'
            f'| 1 | {name} | a |\n| 2 | {name} | b |\n')
    assert linked_names(text, 'gap') == [name]


def _node(script):
    if not shutil.which('node'):
        pytest.skip('node is not installed')
    done = subprocess.run(['node', '-e', script], capture_output=True,
                          text=True, cwd=ROOT, encoding='utf-8')
    assert done.returncode == 0, done.stderr
    return done.stdout


def _bound(headers, schema):
    src = open(os.path.join(ROOT, 'static/js/strategy-renderer.js'),
               encoding='utf-8').read()
    at = src.index('  function bindSchemaTable(')
    src = (src[:at] + '  global.__bind = function(a,b,c){return bindSchemaTable(a,b,c);};\n'
           + src[at:])
    row = [str(i) for i in range(len(headers))]
    return json.loads(_node(
        'global.window=global;' + src
        + f';console.log(JSON.stringify(__bind({json.dumps(headers)},'
          f'[{json.dumps(row)}],"{schema}").headers))'))


def test_english_tables_keep_english_headers():
    headers = ['#', 'Objective', 'Target Metric', 'Justification', 'Timeframe']
    assert _bound(headers, 'strategic-objectives') == headers
    arabic = _bound(['#', 'الهدف', 'المؤشر المستهدف', 'المبرر', 'الإطار الزمني'],
                    'strategic-objectives')
    assert arabic[1] == 'الهدف الاستراتيجي'


def test_traceability_window_follows_the_page_language():
    src = open(os.path.join(ROOT, 'static/js/main.js'), encoding='utf-8').read()
    at = src.index('function traceabilityRows(')
    fn = src[at:src.index('window.traceabilityRows', at)]
    record = {
        'source_frameworks': ['DGA'], 'evidence_sufficiency': 'low',
        'linked_gaps': ['<b>x</b>'], 'linked_risks': [],
        'user_inputs_used': {'domain': 'Digital Transformation', 'org_name': 'Oasis', 'maturity': 'initial',
                             'technologies': []},
    }
    ar, en = json.loads(_node(
        fn + f';const r={json.dumps(record)};'
             'console.log(JSON.stringify([traceabilityRows(r,true),traceabilityRows(r,false)]))'))
    ar, en = dict(ar), dict(en)
    assert ar['مستوى الأدلة'] == 'منخفض'
    assert ar['مدخلات المستخدم'] == 'المنظمة: Oasis؛ النضج: ابتدائي؛ المجال: التحول الرقمي'
    assert en['User inputs'] == 'Organisation: Oasis; Maturity: initial; Domain: Digital Transformation'
    assert en['Linked gaps'] == '&lt;b&gt;x&lt;/b&gt;'
    assert en['Linked risks'] == '—'


@pytest.fixture(scope='module')
def app_module(tmp_path_factory):
    os.environ.setdefault('SECRET_KEY', 'test-secret')
    import app
    return app


def test_evidence_gate_items_are_whole(app_module):
    out = app_module._sections_to_json({
        'roadmap': '**Evidence Gate:** ☐ Signed charter '
                   '☐ Evidence gates of Workstream 1 independently verified'},
        lang='en')
    text = json.dumps(out, ensure_ascii=False)
    assert 'Evidence gates of Workstream 1 independently verified' in text
    block = [b for b in _blocks(out) if b.get('type') == 'evidence'][0]
    assert block['items'] == [
        'Signed charter',
        'Evidence gates of Workstream 1 independently verified']


def _blocks(node):
    if isinstance(node, dict):
        if 'type' in node:
            yield node
        node = list(node.values())
    if isinstance(node, list):
        for child in node:
            yield from _blocks(child)
