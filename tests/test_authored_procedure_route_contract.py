"""Exercise the actual sync and async procedure entry points offline."""
import sqlite3
import pytest
from tests.test_pr146_full_worker_replay_local import replay_app, queued_post


def supplied_document(lang, valid):
    if lang == 'ar':
        purpose, scope, role = 'الغرض', 'النطاق', 'المسؤوليات'
        labels = 'المدخلات', 'معايير القبول', 'الاستثناءات'
        table = '\n'.join([
            '## الخطوات التنفيذية',
            'يتحمل المسؤول الموضح في كل صف مسؤولية التحقق من الخطوة قبل الانتقال.',
            '| # | الخطوة | المسؤول | المخرج أو الدليل |',
            '|---|---|---|---|',
            '| 1 | افحص سجل طلبات الاستعادة المصرح بها | مشرف التشغيل | سجل التأكيد |',
            '| 2 | وثق نتيجة الاختبار في السجل المعتمد | المحلل | محضر اختبار |',
        ])
        paragraph = 'توثق الجهة نتائج اختبار استعادة الخدمة وتربط الدليل بسجل التنفيذ قبل اعتماد الخطوة أو التصعيد.'
    else:
        purpose, scope, role = 'Purpose', 'Scope', 'Responsibilities'
        labels = 'Inputs', 'Acceptance Criteria', 'Exceptions'
        table = '\n'.join([
            '## Operational steps',
            'Each named owner validates its assigned transition before continuing to the next step.',
            '| # | Step | Owner | Output or Evidence |',
            '|---|---|---|---|',
            '| 1 | Confirm the authorized recovery request | Service supervisor | Approval record |',
            '| 2 | Record restoration outcome in review register | Reviewer | Verification log |',
        ])
        paragraph = 'The service owner reviews the evidence maintained by the incident response team before closure.'
    return '\n\n'.join(f'## {name}\n\n' + ((paragraph+' ') * 4)
                       for name in (purpose,scope,role,*(labels if valid else ()))) + ('\n\n'+table if valid else '')


@pytest.mark.parametrize('lang', ['ar', 'en'])
@pytest.mark.parametrize('route', ['/api/generate-policy','/api/generate-policy-async'])
@pytest.mark.parametrize('valid', [False,True])
def test_procedure_reviewability_distinguishes_policy_prose_from_executable_steps(replay_app,monkeypatch,lang,route,valid):
    app=replay_app
    calls=[]
    def reply(prompt,*a,**k):
        assert ('عقد الخطوات التنفيذية' if lang=='ar' else 'Operational steps contract') in prompt
        calls.append(True)
        return supplied_document(lang, valid)
    monkeypatch.setattr(app,'generate_ai_content',reply)
    monkeypatch.setattr(app,'check_generation_rate_limit',lambda *a:(True,0))
    monkeypatch.setattr(app,'check_usage_limit',lambda *a:(True,0,10))
    c=app.app.test_client()
    token='offline-procedure-csrf'
    with c.session_transaction() as sess:
        sess.update(user_id=67,username='fixture-maas',role='user',lang=lang,csrf_token=token)
    r=queued_post(app,c,monkeypatch,route,{'domain':'Cyber Security','language':lang,'framework':'NCA ECC',
                                'policy_name':'Service recovery demonstration','is_procedure':True},token)
    assert r.status_code==200,r.get_json()
    with sqlite3.connect(app.config.DB_PATH) as conn:
        records=conn.execute('select is_procedure,artifact_status from policies where user_id=67').fetchall()
    assert records == [(1,'reviewed' if valid else 'draft')]
    assert calls == [True]


@pytest.mark.parametrize('lang', ['ar', 'en'])
@pytest.mark.parametrize('route', ['/api/generate-policy', '/api/generate-policy-async'])
def test_recovery_operating_context_reaches_provider_and_saved_history(replay_app, monkeypatch, lang, route):
    import json
    app = replay_app
    cases = (
        'Internal database lead performs restoration at the in-house recovery site.',
        'Managed database service owner performs restoration under recovery agreement RA-17.',
    )
    owners = {
        'ar': ('مسؤول قواعد البيانات الداخلي', 'مسؤول خدمة قواعد البيانات المدارة'),
        'en': ('Internal database lead', 'Managed database service owner'),
    }[lang]
    seen = []

    def reply(prompt, *args, **kwargs):
        context = json.loads(prompt.split('PROCEDURE_CASE_JSON: ', 1)[1])['operating_context']
        seen.append(context)
        original = 'مشرف التشغيل' if lang == 'ar' else 'Service supervisor'
        return supplied_document(lang, True).replace(original, owners[cases.index(context)])

    monkeypatch.setattr(app, 'generate_ai_content', reply)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *args: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *args: (True, 0, 10))
    c = app.app.test_client()
    token = 'offline-paired-procedure-csrf'
    with c.session_transaction() as sess:
        sess.update(user_id=67, username='fixture-maas', role='user', lang=lang, csrf_token=token)

    ids = []
    for i, facts in enumerate(cases):
        response = queued_post(app, c, monkeypatch, route, {
            'domain': 'dt', 'language': lang, 'framework': '',
            'policy_name': 'Service recovery demonstration', 'is_procedure': True,
            'operating_context': facts,
        }, token)
        assert response.status_code == 200, response.get_json()
        result = response.get_json()
        if result.get('task_id'):
            status = c.get('/api/policy-status/' + result['task_id'])
            assert status.status_code == 200, status.get_json()
            result = status.get_json()['result']
        record = result['policy_id']
        assert type(record) is int and record > 0
        ids.append(record)
        history = c.get('/history?lang=' + lang)
        assert history.status_code == 200
        assert f"viewDocument('procedure', {record})" in history.get_data(as_text=True)
        loaded = c.get('/api/document/procedure/' + str(record)).get_json()
        assert loaded['success']
        assert owners[i] in loaded['content'] and owners[1-i] not in loaded['content']
        assert ('| المحلل | محضر اختبار |' if lang == 'ar' else '| Reviewer | Verification log |') in loaded['content']
    assert ids[0] != ids[1]
    assert seen == list(cases)
    with c.session_transaction() as sess:
        sess['user_id'] = 68
    assert c.get('/api/document/procedure/' + str(ids[0])).status_code == 404


@pytest.mark.parametrize('lang', ['ar', 'en'])
@pytest.mark.parametrize('route', ['/api/generate-policy', '/api/generate-policy-async'])
@pytest.mark.parametrize('procedure', [False, True])
def test_policy_and_procedure_quota_refusal_does_not_queue_call_or_save(replay_app, monkeypatch, lang, route, procedure):
    app = replay_app
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *args: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *args: (True, 0, 10))
    monkeypatch.setattr(app, 'check_token_quota', lambda user_id: (False, 500340, 500000))
    monkeypatch.setattr(app, 'get_ai_provider', lambda *args: pytest.fail('provider attempted'))
    monkeypatch.setattr(app, 'create_background_task', lambda *args: pytest.fail('job queued'))
    client = app.app.test_client()
    token = 'offline-quota-refusal'
    with client.session_transaction() as sess:
        sess.update(user_id=67, username='fixture-maas', role='user', lang=lang, csrf_token=token)
    result = client.post(route, json={'language': lang, 'is_procedure': procedure},
                         headers={'X-CSRFToken': token})
    assert result.status_code == 429 and result.json['error_code'] == 'quota_exceeded', result.json
    assert 'content' not in result.json and 'task_id' not in result.json
    with sqlite3.connect(app.config.DB_PATH) as conn:
        assert conn.execute('select count(*) from policies where user_id=67').fetchone()[0] == 0
