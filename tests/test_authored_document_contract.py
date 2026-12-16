"""Document-authoring boundary: no fixture text may substitute for a user's request."""
import json

import pytest

from release_engine_v3.authored_document_contract import (
    DOCUMENT_TYPES, DocumentAuthoringError, authoring_instruction,
    bilingual_prompt, matches_case_evidence, requested_language_present,
)
@pytest.fixture
def structural_application(monkeypatch, tmp_path):
    import socket
    def offline(*args, **kwargs):
        pytest.fail('network path is forbidden')
    monkeypatch.setattr(socket.socket, 'connect', offline)
    monkeypatch.setattr(socket, 'create_connection', offline)
    for key in ('OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GOOGLE_API_KEY',
                'GROQ_API_KEY', 'GEMINI_API_KEY', 'DEEPSEEK_API_KEY'):
        monkeypatch.setenv(key, '')
    monkeypatch.setenv('PYTHON_DOTENV_DISABLED', '1')
    monkeypatch.setenv('ADMIN_PASSWORD', 'offline-only-authorship-user')
    monkeypatch.setenv('SECRET_KEY', 'offline-only-authorship-not-a-secret')
    monkeypatch.setenv('DATABASE_URL', 'sqlite:///' + str(tmp_path / 'contract.db'))
    import app
    return app


@pytest.mark.parametrize('lang', ['ar', 'en'])
@pytest.mark.parametrize('kind', sorted(DOCUMENT_TYPES - {'strategy'}))
def test_missing_provider_never_calls_simulation(structural_application, monkeypatch, lang, kind):
    a = structural_application
    monkeypatch.setattr(a, 'get_ai_provider', lambda *args: None)
    monkeypatch.setattr(a, 'generate_simulation_content',
                        lambda *args, **kwargs: pytest.fail('simulation escaped into a new document'))
    with pytest.raises(DocumentAuthoringError, match='(No AI provider|لا يوجد)') as caught:
        a.generate_ai_content('new document', lang, content_type=kind)
    assert caught.value.code == 'provider_missing'


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_provider_error_does_not_become_canned_report(structural_application, monkeypatch, lang):
    a = structural_application
    monkeypatch.setattr(a, 'get_ai_provider', lambda *args: 'openai')
    def fail(*args):
        raise RuntimeError('mock transport failure')
    monkeypatch.setattr(a, '_generate_openai', fail)
    monkeypatch.setattr(a, 'generate_simulation_content',
                        lambda *args, **kwargs: pytest.fail('static fallback called'))
    with pytest.raises(DocumentAuthoringError) as caught:
        a.generate_ai_content('new document', lang, content_type='audit')
    assert caught.value.code == 'provider_failed'


def test_new_cases_get_different_prompts_but_languages_share_source_facts():
    first = {'domain':'Data Management', 'org_name':'Synthetic Lab A',
             'policy_name':'Retention', 'scope':'Archived sensor readings for Site A',
             'frameworks':['NDMO'], 'ignored_internal_secret':'do not forward'}
    second = {**first, 'scope':'Visitor videos for Site B', 'org_name':'Synthetic Lab B'}
    def context(resource, lang):
        p = bilingual_prompt(resource, 'policy', lang)
        return json.loads(p.split('INPUT_CONTEXT_JSON:\n',1)[1])
    ar, en = [context(first, lang) for lang in ('ar','en')]
    assert ar == en
    assert 'ignored_internal_secret' not in en
    assert context(second,'en') != en
    assert first['scope'] in en.values() and second['scope'] not in en.values()
    assert authoring_instruction('ar', 'policy') != authoring_instruction('en', 'policy')


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_bilingual_preflight_never_invents_audit_findings(lang):
    with pytest.raises(DocumentAuthoringError) as exc:
        bilingual_prompt({'scope':'Asset sample', 'audit_topic':'Account review'}, 'audit', lang)
    assert exc.value.code == 'evidence_required'


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_http_audit_requires_evidence_before_provider(structural_application, monkeypatch, lang):
    a = structural_application
    monkeypatch.setattr(a, 'check_usage_limit',lambda *a:(True,0,10))
    monkeypatch.setattr(a, 'check_generation_rate_limit',lambda *a:(True,0))
    monkeypatch.setattr(a, 'generate_ai_content',lambda *a, **kw: pytest.fail('audit provider called'))
    monkeypatch.setattr(a, 'create_background_task',lambda *a: pytest.fail('audit job queued'))
    for path, view in [('/api/generate-audit', a.api_generate_audit),
                       ('/api/generate-audit-async', a.api_generate_audit_async)]:
        with a.app.test_request_context(path, method='POST', data={'language':lang, 'audit_scope':'full'}):
            from flask import session
            session['user_id'] = 67
            response, status = view()
            assert status == 422 and response.json['error_code'] == 'evidence_required'


def test_language_and_scenario_checks_use_real_text():
    ar = 'تعالج الوثيقة حماية القراءات التجريبية وتضع مسؤولية المراجعة على مالك السجل.'
    en = 'The document defines review ownership and evidence retention for the sensor readings.'
    assert requested_language_present(ar,'ar') and not requested_language_present(ar,'en')
    assert requested_language_present(en,'en') and not requested_language_present(en,'ar')
    assert matches_case_evidence(en,['sensor readings'])
    assert not matches_case_evidence(en,['visitor video'])


@pytest.mark.parametrize('valid_ar', [True, False])
def test_bilingual_http_never_returns_a_half_valid_pair(structural_application, monkeypatch, valid_ar):
    a = structural_application
    monkeypatch.setattr(a, 'check_usage_limit', lambda *a: (True,0,10))
    request_data = {'type':'policy', 'domain':'Data Management',
                    'policy_name':'Sensor Record Retention', 'scope':'Facility Delta: pressure sensor archive'}
    english = "\n\n".join('## ' + h + '\n' + t*8 for h, t in [
        ('Purpose', 'Facility Delta protects pressure sensor evidence against premature deletion. '),
        ('Scope', 'The policy applies to pressure sensor archive records at Facility Delta only. '),
        ('Responsibilities', 'The register owner signs deletion approvals and tracks missing evidence. '),
    ])
    arabic = "\n\n".join('## ' + h + '\n' + t*8 for h, t in [
        ('الغرض', 'توضح السياسة كيف تحتفظ منشأة دلتا بقراءات الضغط اللازمة للتدقيق والتحقق. '),
        ('النطاق', 'تسري السياسة على سجلات أرشيف حساسات الضغط في منشأة دلتا وحدها. '),
        ('المسؤوليات', 'يعتمد مالك السجل طلبات الإتلاف ويراجع سجل الأدلة المفقودة. '),
    ])
    seen=[]
    def fake(prompt, lang, **kw):
        seen.append((lang, json.loads(prompt.split('INPUT_CONTEXT_JSON:\n')[1])))
        assert kw['content_type'] == 'policy'
        return arabic if lang == 'ar' and valid_ar else english
    monkeypatch.setattr(a,'generate_ai_content',fake)
    with a.app.test_request_context('/api/generate-bilingual', method='POST', json=request_data):
        from flask import session
        session['user_id'] = 67
        result = a.api_generate_bilingual()
        assert len(seen) == 2 and seen[0][1] == seen[1][1]
        assert seen[0][1]['scope'] == request_data['scope']
        if valid_ar:
            assert result.json['success']
            assert result.json['content'] == {'ar':arabic, 'en':english}
        else:
            response, status = result
            assert status == 422 and response.json['success'] is False
            assert 'content' not in response.json


def test_async_risk_stops_before_provider_or_task_without_asset_threat(structural_application, monkeypatch):
    a = structural_application
    monkeypatch.setattr(a, 'generate_ai_content', lambda *a, **kw: pytest.fail('provider called'))
    monkeypatch.setattr(a, 'create_background_task', lambda *a: pytest.fail('background task queued'))
    with a.app.test_request_context('/api/generate-risk-async', method='POST', json={'language':'ar'}):
        from flask import session
        session['user_id'] = 67
        response, status = a.api_generate_risk_async()
        assert status == 422 and response.json['error_code'] == 'inputs_required'


@pytest.mark.parametrize('register,summary,treatment', [
    ('سجل المخاطر', 'ملخص المخاطر', 'خطة معالجة المخاطر'),
    ('Risk Register', 'Risk Summary', 'Risk Treatment Plan'),
])
def test_risk_summary_does_not_erase_authored_register(register,summary,treatment):
    from release_engine_v3.rel33_risk_artifact import _split_risk_markdown
    d = _split_risk_markdown(f'## {register}\ncase row one\n## {treatment}\ncase action\n'
                             f'## {register}\ncase row two\n## {summary}\nsummary text')
    assert 'case row one' in d['register'] and 'case row two' in d['register']
    assert 'summary text' not in d['register'] and 'case action' in d['treatments']


@pytest.mark.parametrize('valid', [True,False])
def test_risk_worker_writes_only_case_specific_authored_text(structural_application, monkeypatch, valid):
    import sqlite3
    a = structural_application
    from release_engine_v3 import rel33_risk_native_compiler
    monkeypatch.setattr(rel33_risk_native_compiler, 'compile_risk_native_artifact',
                        lambda *a, **kw: pytest.fail('static risk catalog reached'))
    raw = """## Scenario
The Delta Sensor Archive is affected by Late Export. The data owner reconciles gaps using the signed inventory and the overnight run record before determining how late delivery affects the operations dashboard.

## Risk Register
| Risk | Likelihood | Impact | Owner |
|---|---|---|---|
| Delayed readings in the Delta Sensor Archive | Likely | Delayed decisions | Archive lead |

## Risk Treatment Plan
| Risk | Treatment | Owner | Verification |
|---|---|---|---|
| Late Export | Reconcile scheduled jobs to archived timestamps | Archive lead | Signed job reconciliation |

## Risk Summary
The case-specific verification is to match timestamped records and compare outcomes against the defined reporting cutoff.
"""
    if not valid:
        raw = raw.replace('Delta Sensor Archive', 'Unrelated Reader').replace('Late Export', 'Unrelated Event')
    db=sqlite3.connect(':memory:')
    db.execute("""create table risks(id integer primary key, user_id, domain, asset_name, threat, risk_level,
                    analysis, language, artifact_status, publishability_score)""")
    db.execute("""create table traceability_records(user_id, artifact_type, artifact_id, section_key,
                    source_frameworks, user_inputs_used, evidence_sufficiency, unresolved_ambiguities)""")
    class KeepOpen:
        def __getattr__(self,k):
            return getattr(db,k)
        def close(self):
            pass
    monkeypatch.setattr(a,'get_db_direct',lambda:KeepOpen())
    monkeypatch.setattr(a,'generate_ai_content',lambda *a, **kw: raw)
    monkeypatch.setattr(a,'log_action',lambda *a, **kw: None)
    status={}
    monkeypatch.setattr(a,'fail_background_task',lambda _,why: status.update(error=why))
    monkeypatch.setattr(a,'complete_background_task',lambda _,payload: status.update(result=json.loads(payload)))
    a._run_risk_generation_task('offline-risk',67,{'domain':'Enterprise Risk Management','_prompt':'fixture',
       'language':'en','asset':'Delta Sensor Archive','threat':'Late Export','_risk_level':'MEDIUM'})
    if valid:
        saved, = db.execute('select analysis from risks').fetchone()
        assert 'Signed job reconciliation' in saved and 'Delta Sensor Archive' in saved
        assert status['result']['risk_id'] == 1 and status['result']['analysis'] == saved
    else:
        assert 'error' in status and db.execute('select count(*) from risks').fetchone() == (0,)


@pytest.mark.parametrize('kind', sorted(DOCUMENT_TYPES))
def test_authoring_requires_complete_but_case_scoped_output(kind):
    ar, en = [authoring_instruction(lang, kind) for lang in ('ar', 'en')]
    assert 'جميع الأجزاء اللازمة' in ar
    assert 'خدم قرارًا أو إجراءً داخل نطاق المستخدم' in ar
    assert 'تضف محتوى لبلوغ عدد' in ar
    assert 'every part required' in en
    assert 'decision or action within the user’s scope' in en
    assert 'pad to a count' in en


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_same_type_same_keys_preserve_different_decision_owner_and_proof(lang):
    a = dict(org_name='Delta Lab', domain='Cyber Security', scope='Portal A',
             purpose='Continuity', decision='Restore only after proof of data consistency',
             operating_context='Recovery lead validates restored data', evidence='DR-01 restore log')
    b = dict(a, purpose='Access governance', decision='Keep or revoke each privileged account',
             operating_context='IAM lead removes unapproved access', evidence='IAM-02 access-review register')
    def split(case):
        prompt = bilingual_prompt(case, 'procedure', lang)
        plan, data = prompt.split('CASE_PLAN_JSON:\n',1)[1].split('\nINPUT_CONTEXT_JSON:\n',1)
        return json.loads(plan), json.loads(data)
    plan_a, data_a = split(a)
    plan_b, data_b = split(b)
    assert plan_a == plan_b  # shared check labels are not evidence of tailored document content
    assert set(data_a)==set(data_b) and data_a['scope']==data_b['scope']
    assert {key for key in data_a if data_a[key] != data_b[key]} == {
        'purpose','decision','operating_context','evidence'}
    _, owner_changed = split(dict(a, operating_context='Backup operator validates restored data'))
    assert {key for key in data_a if owner_changed[key] != data_a[key]} == {'operating_context'}


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_actual_remediation_route_optional_budget_follows_case(structural_application, monkeypatch, lang):
    from flask import session
    a=structural_application
    seen=[]
    def provider(prompt, code, **kw):
        assert code==lang and kw=={'content_type':'gap_remediation'}
        seen.append(prompt)
        return 'Simulated authored plan for this case.'
    monkeypatch.setattr(a,'generate_ai_content',provider)
    first={'domain':'Cyber Security','language':lang,'framework':'NCA ECC',
           'gaps':['DR-01 lacks the attested restore result'], 'include_budget':False,
           'purpose':'Decide if the service can be restored'}
    second=dict(first,gaps=['IAM-02 lacks revocation evidence'],include_budget=True,
                purpose='Fund the prioritized privileged access remediation')
    for data in [first,second]:
        with a.app.test_request_context('/api/gap-remediation',method='POST',json=data):
            session['user_id']=67
            response=a.api_gap_remediation()
            assert response.json['success'] is True
    assert len(seen)==2
    assert 'DR-01' in seen[0] and 'DR-01' not in seen[1]
    assert 'IAM-02' in seen[1] and 'IAM-02' not in seen[0]
    no=('لا تضف ميزانية تقديرية' if lang=='ar' else 'Do not add a budget estimate')
    yes=('حدد الموارد وما يجب تسعيره دون اختلاق تكلفة' if lang=='ar' else
         'identify what must be costed without inventing prices')
    assert no in seen[0] and no not in seen[1]
    assert yes in seen[1] and yes not in seen[0]


def test_remediation_route_missing_scope_will_not_generate(structural_application, monkeypatch):
    from flask import session
    a=structural_application
    monkeypatch.setattr(a,'generate_ai_content',lambda *a,**kw:pytest.fail('provider called'))
    with a.app.test_request_context('/api/gap-remediation',method='POST',json={'gaps':[' ']}):
        session['user_id']=67
        response,code=a.api_gap_remediation()
        assert code==422 and response.json['error_code']=='inputs_required'
