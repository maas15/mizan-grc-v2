"""After a generation the page must show that generation's strategy.

The page stopped polling after 180 s of quiet, during a healthy AI call, and
asked for "the latest saved strategy". The server answered with the previous
organisation's strategy although the new one was still being written."""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('SECRET_KEY', 'x' * 40)
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault(
    'DATABASE_PATH', os.path.join(tempfile.mkdtemp(), 'test.db'))

import app as app_module  # noqa: E402

AR = 'الأمن السيبراني'


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db = str(tmp_path / 't.db')
    with sqlite3.connect(db) as c:
        c.execute('CREATE TABLE background_tasks (task_id TEXT PRIMARY KEY,'
                  'user_id INTEGER, status TEXT, result TEXT, error TEXT,'
                  'callback_domain TEXT, stage TEXT, substage TEXT,'
                  'in_ai_call INTEGER,'
                  'updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,'
                  'created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)')
        c.execute('CREATE TABLE strategies (id INTEGER PRIMARY KEY,'
                  'user_id INTEGER, domain TEXT, sections_json TEXT,'
                  'content_json TEXT, content TEXT, language TEXT,'
                  'document_title TEXT,'
                  'created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)')
        c.execute('INSERT INTO strategies (id,user_id,domain,content,language)'
                  " VALUES (38, 5, ?, 'bank', 'ar')", (AR,))
        c.execute('INSERT INTO strategies (id,user_id,domain,content,language)'
                  " VALUES (90, 6, ?, 'someone else', 'ar')", (AR,))

    def connect():
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        return conn
    monkeypatch.setattr(app_module, 'get_db_direct', connect)
    monkeypatch.setattr(app_module, 'check_generation_rate_limit',
                        lambda *_: (True, 0))
    monkeypatch.setattr(app_module, 'check_usage_limit',
                        lambda *_a, **_k: (True, 0, 10))
    monkeypatch.setattr(app_module, '_run_strategy_generation_task',
                        lambda *_a, **_k: None)
    app_module.app.config['TESTING'] = True
    with app_module.app.test_client() as c:
        with c.session_transaction() as s:
            s['user_id'] = 5
            s['csrf_token'] = 'tok'
        c.db = connect
        yield c


def _start(client):
    r = client.post('/api/generate-strategy-async', json={'domain': AR},
                    headers={'X-CSRFToken': 'tok'})
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


def test_running_generation_never_returns_the_previous_strategy(client):
    started = _start(client)
    assert started['after_strategy_id'] == 38
    r = client.get('/api/strategy/latest', query_string={
        'domain': AR, 'lang': 'ar', 'after_id': started['after_strategy_id']})
    body = r.get_json()
    assert body.get('pending') is True and body['task_id'] == started['task_id']
    assert 'sections' not in body


def test_recovery_finds_only_the_new_strategy(client):
    after = _start(client)['after_strategy_id']
    find = app_module.ensure_latest_strategy_recoverable
    assert find(5, AR, 1, 0, after_id=after)[0] is None
    with client.db() as c:
        c.execute('INSERT INTO strategies (id,user_id,domain,content,language)'
                  " VALUES (39, 5, ?, 'hospital', 'ar')", (AR,))
    assert find(5, AR, 1, 0, after_id=after)[0]['content'] == 'hospital'


def test_status_tells_the_page_how_long_quiet_is_healthy(client):
    tid = _start(client)['task_id']
    s = client.get('/api/strategy-status/' + tid).get_json()
    assert s['idle_threshold_s'] == app_module.IDLE_THRESHOLD_SECONDS


def _poll(replies, start):
    """Run the page's own polling code against scripted server replies."""
    with open(os.path.join(ROOT, 'templates', 'domain.html'),
              encoding='utf-8') as fh:
        page = fh.read()
    a = page.index('  var IDLE_CEILING_S=')
    b = page.index('  setTimeout(pollStrategy,4000);', a)
    code = page[a:b]
    assert not re.search(r'\{\{|\{%', code)
    js = """
const replies=%s, startData=%s, seen=[], shown=[], banner=[], toast=[];
const data={domain:'d',language:'ar'}, lang='ar', isRtl=true;
const T=m=>toast.push(m), Toast={error:T,info:T,success:T,warning:T};
const hideLoading=()=>{},stopStrategyProgressAnimation=()=>{},
 updateStrategyProgressFromPoll=()=>{},
 renderStrategyPendingBanner=t=>banner.push(t),
 _onStrategyResult=r=>shown.push(r.id);
const out=console.log; console.log=console.warn=console.error=()=>{};
const real=setTimeout; let n=0;
setTimeout=(f)=>{ if(n++<50) real(f,0); };
globalThis.fetch=async u=>{ seen.push(u);
 const k=u.startsWith('/api/strategy/latest')?'latest':'status';
 const q=replies[k]; const v=q.length>1?q.shift():q[0];
 return {status:200,json:async()=>v}; };
(async()=>{ %s
 pollStrategy(); await new Promise(r=>real(r,300));
 out(JSON.stringify({seen,shown,banner,toast})); })();
""" % (json.dumps(replies), json.dumps(start), code)
    done = subprocess.run(['node', '-e', js], text=True, capture_output=True,
                          check=True)
    return json.loads(done.stdout)


node = pytest.mark.skipif(not shutil.which('node'), reason='no node')
START = {'task_id': 'task-1', 'after_strategy_id': 38}


@node
def test_page_keeps_waiting_through_a_long_ai_call():
    quiet = {'status': 'pending', 'idle_s': 400, 'elapsed_s': 600,
             'idle_threshold_s': 900}
    done = {'status': 'done', 'result': {'success': True, 'id': 39,
                                         'sections': {'vision': 'v'}}}
    r = _poll({'status': [quiet, quiet, done], 'latest': [{'id': 38}]}, START)
    assert r['shown'] == [39]
    assert not [u for u in r['seen'] if 'latest' in u]


@node
def test_page_recovery_names_the_strategy_it_must_not_show():
    quiet = {'status': 'pending', 'idle_s': 901, 'idle_threshold_s': 900}
    r = _poll({'status': [quiet],
               'latest': [{'pending': True, 'task_id': 'task-1'}]}, START)
    asked = [u for u in r['seen'] if 'latest' in u]
    assert asked and asked[0].endswith('&after_id=38')
    assert r['shown'] == [] and r['banner'] == ['task-1']


@node
def test_page_says_so_when_it_joins_an_earlier_generation():
    done = {'status': 'done', 'result': {'success': True, 'id': 39,
                                         'sections': {'vision': 'v'}}}
    r = _poll({'status': [done], 'latest': [{}]}, dict(START, reused=True))
    assert any('توليد سابق' in t for t in r['toast'])
