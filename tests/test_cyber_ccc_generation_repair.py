"""NCA CCC convergence repairs and preservation of repair-request context.

The provider is stubbed at its actual adapter boundary. Coverage decisions,
candidate rollback and section-prompt construction use the application code.
No live AI request, user database or export is required.
"""

from __future__ import annotations

import copy
import os
from pathlib import Path
import sys
import tempfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_DB_DIR = tempfile.TemporaryDirectory(prefix="mizan-ccc-repair-")
os.environ.setdefault("PYTHON_DOTENV_DISABLED", "1")
os.environ.setdefault("ADMIN_PASSWORD", "test-admin-password")
os.environ.setdefault("SECRET_KEY", "test-secret-key")
os.environ.setdefault("DATABASE_PATH", str(Path(_DB_DIR.name) / "test.db"))
os.environ.setdefault("OPENAI_API_KEY", "")
os.environ.setdefault("ANTHROPIC_API_KEY", "")
os.environ.setdefault("GOOGLE_API_KEY", "")

import app as application  # noqa: E402


CCC_TARGETS = ("pillars", "environment", "gaps", "roadmap", "kpis")
BASE_CONTENT = {
    "ar": (
        "حوكمة الأمن السيبراني وسياساته، إدارة الهوية والوصول IAM، "
        "مركز العمليات الأمنية SOC، الاستجابة للحوادث CSIRT، إدارة الثغرات. "
        "تصنيف البيانات والتشفير ومنع تسرب البيانات DLP ومعالجة البيانات "
        "الحساسة وحماية البيانات. المصادقة متعددة العوامل MFA."
    ),
    "en": (
        "Cybersecurity governance and policy; identity and access IAM; "
        "SOC monitoring; incident response CSIRT; vulnerability management. "
        "Data classification, encryption, DLP, sensitive data handling and "
        "data protection. Multi-factor authentication MFA."
    ),
}
def ccc_rows(lang, section="roadmap"):
    concepts = (
        ["حوكمة السحابة والمسؤولية المشتركة", "توطين البيانات السحابية", "إدارة IAM السحابي"]
        if lang == "ar" else
        ["Cloud governance and shared responsibility", "Cloud data residency", "Cloud IAM access review"]
    )
    if section == "kpis":
        headers = ["Indicator", "Target", "Formula", "Owner", "Data Source"]
        rows = [[concept, "100%", "compliant / total * 100", "Cloud security owner", "Audit evidence"]
                for concept in concepts]
    else:
        headers = ["Initiative", "Owner", "Timeframe", "Deliverable"]
        rows = [[concept, "Cloud security owner", "Q1", "Approved control evidence and test report"]
                for concept in concepts]
    return "\n".join(["| " + " | ".join(headers) + " |", "|---|---|---|---|" if section != "kpis" else "|---|---|---|---|---|"]
                     + ["| " + " | ".join(row) + " |" for row in rows])


CCC_CONTENT = {lang: ccc_rows(lang) for lang in ("ar", "en")}


def sections_for(lang):
    sections = {
        key: f"ORIGINAL-{key}-CONTENT"
        for key in (*CCC_TARGETS, "vision", "confidence")
    }
    sections["pillars"] += "\n" + BASE_CONTENT[lang]
    return sections


def coverage(sections, frameworks, lang="ar"):
    return application._compute_missing_selected_framework_coverage(
        sections, frameworks, domain="Cyber Security", lang=lang)


def repair(sections, frameworks, log, lang="ar", domain="Cyber Security"):
    return application._convergence_cyber_framework_coverage_repair(
        sections, lang, domain,
        {"frameworks": frameworks, "generation_mode": "consulting"}, log, 1)


def test_incident_shape_requires_scoped_iam_and_executable_cloud_plan():
    missing = coverage(sections_for("ar"), ["NCA ECC", "NCA DCC", "NCA CCC"])
    assert set(missing) == {
        ("CCC", family, target)
        for family in ("cloud_governance", "data_residency", "cloud_iam")
        for target in CCC_TARGETS
    } | {("CCC", "executable_roadmap", "roadmap"), ("CCC", "measurable_kpi", "kpis")}


@pytest.mark.parametrize("lang", ["ar", "en"])
@pytest.mark.parametrize("frameworks", [["NCA CCC"], ["NCA ECC", "NCA DCC", "NCA CCC"]])
def test_ccc_coverage_reaches_provider_and_accepts_preserving_repair(
        monkeypatch, lang, frameworks):
    sections = sections_for(lang)
    before = copy.deepcopy(sections)
    calls = []
    repaired = {}

    def provider(prompt, **kwargs):
        key = ("pillars", "roadmap", "kpis")[len(calls)]
        calls.append((prompt, kwargs))
        assert before[key] in prompt
        if key == "pillars":
            for term in ("CCC:cloud_governance", "CCC:data_residency", "CCC:cloud_iam",
                         "حوكمة السحابة", "توطين البيانات", "cloud governance", "data residency"):
                assert term in prompt
        assert "generic enterprise MFA" in prompt
        heading = application._AI_REPAIR_SECTION_HEADINGS[key][lang]
        repaired[key] = f"## {heading}\n" + before[key] + "\n" + ccc_rows(lang, key)
        return repaired[key]

    monkeypatch.setattr(application, "generate_ai_content", provider)
    log = {}
    assert repair(sections, frameworks, log, lang) == 5
    assert coverage(sections, frameworks, lang) == []
    assert log["synth_status"] == {}
    assert len(calls) == 3
    for key in before:
        assert sections[key] == repaired.get(key, before[key])
    assert calls[0][1] == {
        "language": lang, "task_type": "generate", "content_type": "strategy"}
    if frameworks == ["NCA CCC"]:
        assert "NCA DCC" not in calls[0][0]
        assert "DCC:" not in calls[0][0]


@pytest.mark.parametrize("lang", ["ar", "en"])
def test_all_three_ccc_families_are_repaired_when_cloud_iam_is_also_absent(monkeypatch, lang):
    sections = {key: f"ORIGINAL-{key}-CONTENT" for key in CCC_TARGETS}
    calls = []

    def ai_section(**kwargs):
        calls.append(kwargs["validation_error"])
        return kwargs["sections"][kwargs["section_key"]] + "\n" + ccc_rows(lang, kwargs["section_key"])

    monkeypatch.setattr(application, "ai_repair_strategy_section", ai_section)
    assert repair(sections, ["CCC"], {}, lang) == 5
    assert coverage(sections, ["CCC"], lang) == []
    assert len(calls) == 3
    assert "CCC:cloud_iam" in calls[0]


def test_ccc_repair_rejects_candidate_that_drops_existing_ecc_and_dcc(monkeypatch, capsys):
    sections = sections_for("ar")
    before = copy.deepcopy(sections)

    def ai_section(**kwargs):
        if kwargs["section_key"] == "pillars":
            return "## 2. الركائز الاستراتيجية\n" + CCC_CONTENT["ar"]
        return kwargs["sections"][kwargs["section_key"]]

    monkeypatch.setattr(application, "ai_repair_strategy_section", ai_section)
    log = {}
    assert repair(sections, ["ECC", "DCC", "CCC"], log) == 0
    assert sections == before
    assert log["synth_status"]["pillars"] == "failed"
    output = capsys.readouterr().out
    assert "reject_reason=increased" in output
    assert "('ECC', 'governance')" in output
    assert "('DCC', 'encryption')" in output


@pytest.mark.parametrize("failure_mode", ["unchanged", "empty", "unavailable"])
def test_unsuccessful_ai_repair_keeps_original_and_fails_closed(monkeypatch, failure_mode):
    sections = sections_for("ar")
    before = copy.deepcopy(sections)
    calls = []

    def ai_section(**kwargs):
        calls.append(kwargs["section_key"])
        if failure_mode == "unavailable":
            raise application.RepairError("provider unavailable in test")
        if failure_mode == "empty":
            return ""
        return kwargs["sections"][kwargs["section_key"]]

    monkeypatch.setattr(application, "ai_repair_strategy_section", ai_section)
    log = {}
    assert repair(sections, ["ECC", "DCC", "CCC"], log) == 0
    assert sections == before
    assert set(calls) == set(CCC_TARGETS)
    assert set(log["synth_status"]) == set(CCC_TARGETS)
    assert set(log["synth_status"].values()) == {"failed"}
    assert coverage(sections, ["ECC", "DCC", "CCC"])
    defects = application._final_strategy_audit(
        copy.deepcopy(sections), "ar", None,
        synth_status=log["synth_status"],
        selected_frameworks=["ECC", "DCC", "CCC"],
        domain="Cyber Security")
    assert {f"synth_failed:{key}" for key in CCC_TARGETS}.issubset(
        {defect[1] for defect in defects})


@pytest.mark.parametrize("failure_mode", ["unchanged", "empty", "unavailable"])
@pytest.mark.parametrize("prior_status", [{}, {"vision": "failed", "pillars": "failed"}])
def test_later_section_can_restore_coverage_without_stale_failure(
        monkeypatch, failure_mode, prior_status):
    sections = sections_for("ar")
    before = copy.deepcopy(sections)
    calls = []

    def ai_section(**kwargs):
        key = kwargs["section_key"]
        calls.append(key)
        if key == "pillars":
            if failure_mode == "unavailable":
                raise application.RepairError("first target unavailable")
            if failure_mode == "empty":
                return ""
            return kwargs["sections"][key]
        if key == "environment":
            return kwargs["sections"][key]
        return kwargs["sections"][key] + "\n" + ccc_rows("ar", key)

    monkeypatch.setattr(application, "ai_repair_strategy_section", ai_section)
    log = {"synth_status": dict(prior_status)}
    assert repair(sections, ["ECC", "DCC", "CCC"], log) == 5
    assert coverage(sections, ["ECC", "DCC", "CCC"]) == []
    assert calls[-1] == "kpis"
    assert set(calls) == set(CCC_TARGETS)
    for key in before:
        expected = before[key]
        if key in ("gaps", "roadmap", "kpis"):
            expected += "\n" + ccc_rows("ar", key)
        assert sections[key] == expected
    # Never clear an unrelated failure, including one for the same section
    # that existed before this coverage pass.
    assert log["synth_status"] == prior_status
    defects = application._final_strategy_audit(
        copy.deepcopy(sections), "ar", None,
        synth_status=log["synth_status"],
        selected_frameworks=["ECC", "DCC", "CCC"],
        domain="Cyber Security")
    assert {defect[1] for defect in defects if defect[1].startswith("synth_failed:")} == {
        f"synth_failed:{key}" for key in prior_status
    }


@pytest.mark.parametrize("scenario", ["already_covered", "not_selected", "different_domain"])
def test_no_provider_call_without_applicable_missing_ccc(monkeypatch, scenario):
    sections = sections_for("ar")
    frameworks = ["ECC", "DCC", "CCC"]
    domain = "Cyber Security"
    if scenario == "already_covered":
        sections["roadmap"] += "\n" + ccc_rows("ar", "roadmap")
        sections["kpis"] += "\n" + ccc_rows("ar", "kpis")
    elif scenario == "not_selected":
        frameworks = ["ECC", "DCC"]
    else:
        domain = "Data Management"
    before = copy.deepcopy(sections)

    def unexpected_provider(**kwargs):
        pytest.fail("No AI call is appropriate for this case")

    monkeypatch.setattr(application, "ai_repair_strategy_section", unexpected_provider)
    assert repair(sections, frameworks, {}, domain=domain) == 0
    assert sections == before


@pytest.mark.parametrize("lang", ["ar", "en"])
@pytest.mark.parametrize("section", CCC_TARGETS)
def test_provider_receives_complete_target_section_and_requirements_only(
        monkeypatch, lang, section):
    # Both tail markers were previously unavailable to the provider:
    # validation_error was cut at 500 chars and sections was unused.
    original = "BEGIN-ACCEPTED-SOURCE\n" + ("Valid existing row.\n" * 700) + "END-ACCEPTED-SOURCE"
    requirements = "Repair every required capability. " * 35 + "LAST-REQUIRED-CAPABILITY"
    sections = {section: original, "other-section": "UNRELATED-PRIVATE-CONTENT"}
    before = copy.deepcopy(sections)
    context = dict(application.get_strategy_domain_context("Cyber Security"))
    context["selected_frameworks"] = ["NCA ECC", "NCA DCC", "NCA CCC"]
    expected = f"## {application._AI_REPAIR_SECTION_HEADINGS[section][lang]}\n" + (
        "تم إصلاح القسم بواسطة المزود مع الحفاظ على تفاصيل المحتوى السابق."
        if lang == "ar" else "Provider repaired the section while preserving its existing valid content.")
    captured = []

    def provider(prompt, **kwargs):
        captured.append(prompt)
        return expected

    monkeypatch.setattr(application, "generate_ai_content", provider)
    actual = application.ai_repair_strategy_section(
        section, sections, lang, context, validation_error=requirements)
    assert len(captured) == 1
    assert original in captured[0]
    assert requirements in captured[0]
    assert "UNRELATED-PRIVATE-CONTENT" not in captured[0]
    assert sections == before
    # Host code adds prompt context; it must not add deterministic body rows.
    assert actual == expected


@pytest.mark.parametrize("provider_output", ["", "forbidden-marker " * 5])
def test_adapter_keeps_empty_and_cross_domain_output_guards(monkeypatch, provider_output):
    context = dict(application.get_strategy_domain_context("Cyber Security"))
    context["forbidden_terms"] = ["forbidden-marker"]
    sections = {"pillars": "Original valid content remains unchanged."}
    before = copy.deepcopy(sections)
    monkeypatch.setattr(application, "generate_ai_content", lambda *args, **kwargs: provider_output)
    with pytest.raises(application.RepairError):
        application.ai_repair_strategy_section("pillars", sections, "en", context)
    assert sections == before


def test_missing_governance_and_traceability_are_repaired_from_original_context(monkeypatch):
    from tests.fixtures.pr146_provider_strategy import provider_sections, SELECTED_FRAMEWORKS
    from release_engine_v3.rel32_compiler import validate_provider_strategy_sections
    complete = provider_sections()
    sections = copy.deepcopy(complete)
    sections['governance'] = 'Accepted governance note: original decision remains binding.'
    sections['traceability'] = ''
    before = copy.deepcopy(sections)
    calls = []
    request = application._pr146_capture_framework_request({
        'frameworks': SELECTED_FRAMEWORKS, 'org_name': 'Original organisation 146',
        'sector': 'Government', 'maturity': 'initial',
        'constraints': 'Keep original cloud tenant and data regions.',
        'generation_mode': 'consulting',
    })

    def provider(prompt, **kwargs):
        key = ('governance', 'traceability')[len(calls)]
        calls.append((key, prompt))
        assert before[key] in prompt
        assert request['org_name'] in prompt
        assert request['constraints'] in prompt
        assert 'nca_ccc' in prompt
        # Traceability/governance decisions must use all accepted source rows,
        # including the final rows that a prompt truncation would discard.
        assert complete['roadmap'] in prompt
        assert complete['kpis'] in prompt
        if key == 'traceability':
            assert '| الإطار | المبادرة | المؤشر | المخاطر |' in prompt
            assert '| الإطار المرجعي | مجال القدرة | الفجوة |' in prompt
        return ('## ' + application._AI_REPAIR_SECTION_HEADINGS[key]['ar']
                + '\n' + complete[key].split('\n', 1)[1]).replace(
                    'لجنة حوكمة البيانات', 'لجنة حماية البيانات')

    monkeypatch.setattr(application, 'generate_ai_content', provider)
    proof = application._pr146_repair_provider_source_sections(sections, 'ar', request)
    assert proof['attempted_sections'] == ['governance', 'traceability']
    assert proof['repaired_sections'] == ['governance', 'traceability']
    assert proof['blocking_errors'] == []
    assert not validate_provider_strategy_sections(sections, lang='ar')
    assert len(calls) == 2
    for key in complete:
        if key not in ('governance', 'traceability'):
            assert sections[key] == before[key]


@pytest.mark.parametrize('failure', ['unavailable', 'source_rows_removed'])
def test_source_schema_repair_retains_original_and_reports_precise_failure(monkeypatch, failure):
    from tests.fixtures.pr146_provider_strategy import provider_sections, SELECTED_FRAMEWORKS, PROVIDER_MARKER
    complete = provider_sections()
    sections = copy.deepcopy(complete)
    sections['governance'] += '\n| broken | source |\n'
    before = copy.deepcopy(sections)

    def provider(**kwargs):
        if failure == 'unavailable':
            raise application.RepairError('unavailable')
        return complete['governance'].replace('مدير حوكمة الأمن السحابي', 'مدير بديل', 1)

    monkeypatch.setattr(application, 'ai_repair_strategy_section', provider)
    context = application._pr146_capture_framework_request({'frameworks': SELECTED_FRAMEWORKS})
    proof = application._pr146_repair_provider_source_sections(sections, 'ar', context)
    assert sections == before
    assert proof['attempted_sections'] == ['governance']
    assert proof['repaired_sections'] == []
    assert any('provider_source_repair_failed:governance:' in code
               for code in proof['blocking_errors'])
    assert any('rel32_provider_schema:governance:' in code
               for code in proof['blocking_errors'])


def test_final_ccc_blocker_revokes_previously_allowed_rel31_save():
    artifact = {
        'final_markdown': 'Cloud governance, data residency, cloud IAM. NCA CCC. MFA.',
        'sealed': True, 'blocking_errors': [], 'final_hash': 'previously-approved',
        'final_contract_result': {'final_hash': 'previously-approved', 'blocking_errors': []},
        'rel31_authoritative': True,
        'rel31_generation_contract': {'generation_save_allowed': True,
                                      'blocking_errors': [], 'canonical_hash': 'previously-approved'},
        'rel3_artifact': {'release_ready_final_passed': True, 'blocking_errors': []},
    }
    checked = application._pr146_apply_final_framework_gate(
        artifact, ['CCC'], {'requested_frameworks': ['CCC']}, 'en', 'cyber')
    assert checked['blocking_errors']
    assert not checked['sealed']
    assert not checked['rel31_generation_contract']['generation_save_allowed']
    assert checked['rel31_generation_contract']['blocking_errors'] == checked['blocking_errors']
    assert checked['final_contract_result']['blocking_errors'] == checked['blocking_errors']
    assert not checked['rel3_artifact']['release_ready_final_passed']
    allowed, reason, _ = application._prcy37_contract_guard_result(checked)
    assert not allowed
    assert 'selected_framework_coverage_missing:CCC:' in reason


def test_cloud_owner_does_not_turn_generic_enterprise_mfa_into_ccc():
    sections = {'kpis': (
        '| وصف المؤشر | القيمة المستهدفة | صيغة الاحتساب | المالك |\n'
        '|---|---|---|---|\n'
        '| نسبة MFA للحسابات المؤسسية | 100% | عدد الحسابات المفعلة / إجمالي الحسابات × 100 | مدير الخدمة السحابية |')}
    evidence = application._pr146_ccc_executable_evidence(sections)
    assert evidence['cloud_iam'] == []
    assert evidence['measurable_kpi'] == []
    missing = coverage(sections, ['CCC'])
    assert ('CCC', 'measurable_kpi', 'kpis') in missing
    assert any(family == 'cloud_iam' for _, family, _ in missing)


def test_cloud_iam_governance_does_not_replace_shared_responsibility_governance():
    sections = {'roadmap': (
        '| المبادرة | المالك | الإطار الزمني | المخرج |\n'
        '|---|---|---|---|\n'
        '| حوكمة الهوية والوصول Cloud IAM وMFA | مدير الأمن | 6 أشهر | مراجعة الأدوار السحابية |')}
    evidence = application._pr146_ccc_executable_evidence(sections)
    assert evidence['cloud_iam']
    assert not evidence['cloud_governance']


def test_coverage_repair_cannot_drop_valid_rows_even_when_families_survive_elsewhere(monkeypatch, capsys):
    from tests.fixtures.pr146_provider_strategy import provider_sections, SELECTED_FRAMEWORKS
    sections = provider_sections()
    # Keep family concepts in the other operational sections; only the cloud
    # roadmap requirement is missing. Restoring it cannot replace valid ECC rows.
    original_roadmap = sections['roadmap']
    sections['roadmap'] = '\n'.join(
        line for line in original_roadmap.splitlines()
        if not ('|' in line and ('CCC' in line or 'السحاب' in line)))
    before = copy.deepcopy(sections)
    dropped_ecc = next(line for line in original_roadmap.splitlines()
                       if line.startswith('|') and 'تمرين CSIRT' in line)
    candidate = '\n'.join(line for line in original_roadmap.splitlines()
                          if line != dropped_ecc)
    monkeypatch.setattr(application, 'ai_repair_strategy_section',
                        lambda **kwargs: candidate)
    proof = {}
    assert repair(sections, SELECTED_FRAMEWORKS, proof) == 0
    assert sections == before
    assert proof['synth_status']['roadmap'] == 'failed'
    assert 'source_rows_removed' in capsys.readouterr().out


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_pr146_strategy_quota_refusal_is_not_generated_content(monkeypatch, lang):
    monkeypatch.setattr(application, 'check_token_quota',
                        lambda user_id: (False, 500340, 500000))
    monkeypatch.setattr(application, 'get_ai_provider',
                        lambda *args: pytest.fail('quota must stop before provider selection'))
    with application.app.test_request_context('/api/generate-strategy', method='POST'):
        application.session['user_id'] = 67
        with pytest.raises(RuntimeError) as caught:
            application.generate_ai_content('strategy input', lang, content_type='strategy')
        assert getattr(caught.value, 'code', None) == 'token_quota_exceeded'
        assert (caught.value.used, caught.value.limit) == (500340, 500000)
        assert '500,340' in str(caught.value)
        # Repeated callers in this request reuse the same refusal, even if
        # another administrator changes the account while it is unwinding.
        monkeypatch.setattr(application, 'check_token_quota',
                            lambda user_id: pytest.fail('refused request must not recheck'))
        with pytest.raises(RuntimeError) as repeated:
            application.generate_ai_content('another section', lang, content_type='strategy')
        assert repeated.value is caught.value


def test_pr146_quota_refusal_does_not_enter_repair_content_validation(monkeypatch):
    monkeypatch.setattr(application, 'check_token_quota',
                        lambda user_id: (False, 500340, 500000))
    monkeypatch.setattr(application, 'get_ai_provider',
                        lambda *args: pytest.fail('no provider dispatch at exhausted quota'))
    sections = {'kpis': 'Original accepted KPI cells and guide content'}
    before = copy.deepcopy(sections)
    domain_context = application.get_strategy_domain_context(
        'Cyber Security', 'ar', selected_frameworks=['NCA ECC', 'NCA DCC', 'NCA CCC'])
    with application.app.test_request_context('/api/generate-strategy', method='POST'):
        application.session['user_id'] = 67
        with pytest.raises(RuntimeError) as caught:
            application.ai_repair_strategy_section(
                section_key='kpis', sections=sections, lang='ar',
                domain_context=domain_context, generation_mode='consulting',
                validation_error='kpi guide mismatch')
        assert getattr(caught.value, 'code', None) == 'token_quota_exceeded'
        assert not isinstance(caught.value, application.RepairError)
    assert sections == before


def test_pr146_async_quota_preflight_does_not_queue_a_new_worker(monkeypatch):
    import threading
    events = []
    monkeypatch.setattr(application, 'check_generation_rate_limit', lambda *args: (True, 0))
    monkeypatch.setattr(application, 'check_usage_limit', lambda *args: (True, 1, 10))
    monkeypatch.setattr(application, 'find_active_strategy_task', lambda *args: None)
    monkeypatch.setattr(application, 'check_token_quota',
                        lambda user_id: (False, 500340, 500000))
    monkeypatch.setattr(application, 'create_background_task',
                        lambda *args: events.append('created'))

    class ThreadProbe:
        def __init__(self, *args, **kwargs):
            events.append('thread_constructed')

        def start(self):
            events.append('thread_started')

    monkeypatch.setattr(threading, 'Thread', ThreadProbe)
    with application.app.test_request_context('/api/generate-strategy-async', method='POST',
            json={'domain': 'Cyber Security', 'language': 'ar'}):
        application.session['user_id'] = 67
        response = application.app.make_response(application.api_generate_strategy_async())
    assert response.status_code == 429
    payload = response.get_json()
    assert payload['error_code'] == 'token_quota_exceeded'
    assert payload['limit_reached'] and payload['retryable'] is False
    assert payload['strategy_id'] is None and 'task_id' not in payload
    assert events == []


def test_pr146_active_task_reuse_precedes_quota_preflight(monkeypatch):
    monkeypatch.setattr(application, 'check_generation_rate_limit', lambda *args: (True, 0))
    monkeypatch.setattr(application, 'check_usage_limit', lambda *args: (True, 1, 10))
    monkeypatch.setattr(application, 'find_active_strategy_task', lambda *args: 'existing-task')
    monkeypatch.setattr(application, 'check_token_quota',
                        lambda *args: pytest.fail('do not hide an existing active task'))
    monkeypatch.setattr(application, 'create_background_task',
                        lambda *args: pytest.fail('do not duplicate the active worker'))
    with application.app.test_request_context('/api/generate-strategy-async', method='POST',
            json={'domain': 'Cyber Security', 'language': 'ar'}):
        application.session['user_id'] = 67
        response = application.app.make_response(application.api_generate_strategy_async())
    assert response.get_json() == {'task_id': 'existing-task', 'reused': True}


def test_pr146_sync_quota_preflight_stops_before_the_generation_pipeline(monkeypatch):
    monkeypatch.setattr(application, 'check_token_quota',
                        lambda user_id: (False, 500340, 500000))
    entered = []
    monkeypatch.setattr(application, 'check_generation_rate_limit',
                        lambda *args: entered.append('generation') or (False, 60))
    with application.app.test_request_context('/api/generate-strategy', method='POST',
            json={'domain': 'Cyber Security', 'language': 'ar'}):
        application.session['user_id'] = 67
        response = application.app.make_response(application.api_generate_strategy())
    assert response.status_code == 429
    assert response.get_json().get('error_code') == 'token_quota_exceeded'
    assert entered == []


def test_pr146_mid_worker_quota_cannot_be_replaced_by_shape_failure(monkeypatch):
    checks = iter([(True, 499900, 500000), (False, 500340, 500000)])
    monkeypatch.setattr(application, 'check_token_quota', lambda *args: next(checks))
    monkeypatch.setattr(application, 'get_ai_provider',
                        lambda *args: pytest.fail('no provider after quota refusal'))
    # Model a legacy best-effort section catch using the real provider/quota
    # boundary. The actual background worker must persist the true cause.
    boundary = getattr(application, '_strategy_quota_boundary', lambda function: function)

    @boundary
    def generation_with_legacy_catch():
        try:
            application.generate_ai_content('repair input', 'ar', content_type='strategy')
        except Exception:
            return application.jsonify(success=False, error='pillars_insufficient 0/3'), 422
        return application.jsonify(success=False, error='kpis rows=0/10'), 422

    failures = []
    terminal = []
    monkeypatch.setattr(application, 'api_generate_strategy', generation_with_legacy_catch)
    monkeypatch.setattr(application, 'bump_background_task_progress', lambda *args, **kwargs: None)
    monkeypatch.setattr(application, 'fail_background_task',
                        lambda task, error: failures.append((task, error)))
    monkeypatch.setattr(application, 'complete_background_task',
                        lambda *args: pytest.fail('quota failure must never complete'))
    monkeypatch.setattr(application, 'ensure_strategy_task_terminal_state',
                        lambda task, **kwargs: terminal.append(task))
    application._run_strategy_generation_task('quota-worker-test', 67,
        {'domain': 'Cyber Security', 'language': 'ar', 'frameworks': ['NCA CCC']})
    assert len(failures) == 1 and failures[0][0] == 'quota-worker-test'
    assert '500,340' in failures[0][1] and '500,000' in failures[0][1]
    assert 'pillars_insufficient' not in failures[0][1] and 'rows=0' not in failures[0][1]
    assert terminal == ['quota-worker-test']


def test_pr146_quota_refusal_blocks_insert_after_a_legacy_catch(monkeypatch):
    import sqlite3
    monkeypatch.setattr(application, 'check_token_quota',
                        lambda user_id: (False, 500340, 500000))
    with sqlite3.connect(':memory:') as connection:
        connection.execute('CREATE TABLE strategies(content TEXT)')
        with application.app.test_request_context('/api/generate-strategy', method='POST'):
            application.session['user_id'] = 67
            try:
                application.generate_ai_content('repair input', 'ar', content_type='strategy')
            except RuntimeError:
                pass
            with pytest.raises(RuntimeError):
                application._raise_strategy_quota_if_blocked()
                connection.execute('INSERT INTO strategies VALUES (?)', ('partial',))
        assert connection.execute('SELECT COUNT(*) FROM strategies').fetchone()[0] == 0


def test_pr146_successful_final_call_is_not_revoked_by_later_usage_total(monkeypatch):
    checks = []
    def quota(user_id):
        checks.append(user_id)
        return (True, 499900, 500000) if len(checks) == 1 else (False, 500340, 500000)
    monkeypatch.setattr(application, 'check_token_quota', quota)
    @application._strategy_quota_boundary
    def completed_document():
        return application.jsonify(success=True, strategy_id=731)
    with application.app.test_request_context('/api/generate-strategy', method='POST',
            json={'language': 'ar'}):
        application.session['user_id'] = 67
        response = application.app.make_response(completed_document())
    assert response.status_code == 200
    assert response.get_json() == {'success': True, 'strategy_id': 731}
    assert checks == [67]


def test_pr146_real_save_handler_propagates_quota_before_downstream_actions(monkeypatch):
    """Execute the real save guard/handler and following audit call together."""
    import ast
    import sqlite3
    tree = ast.parse((ROOT / 'app.py').read_text())
    function = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == 'api_generate_strategy')
    parents = {id(child): node for node in ast.walk(function)
               for child in ast.iter_child_nodes(node)}
    insert = next(node for node in ast.walk(function)
                  if isinstance(node, ast.Constant) and isinstance(node.value, str)
                  and 'INSERT INTO strategies' in node.value)
    insert_statement = insert
    while not isinstance(insert_statement, ast.stmt):
        insert_statement = parents[id(insert_statement)]
    save_try = insert_statement
    while not isinstance(save_try, ast.Try):
        save_try = parents[id(save_try)]
    guard = next(node for node in ast.walk(save_try)
                 if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                 and isinstance(node.value.func, ast.Name)
                 and node.value.func.id == '_raise_strategy_quota_if_blocked')
    downstream = next(node for node in ast.walk(function)
                      if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                      and isinstance(node.value.func, ast.Name)
                      and node.value.func.id == 'log_action'
                      and any(isinstance(arg, ast.Constant) and arg.value == 'generate_strategy'
                              for arg in node.value.args))
    fragment = ast.Module(body=[ast.Try(
        body=[copy.deepcopy(guard), copy.deepcopy(insert_statement)],
        handlers=copy.deepcopy(save_try.handlers), orelse=[], finalbody=[]),
        copy.deepcopy(downstream)], type_ignores=[])
    compiled = compile(ast.fix_missing_locations(fragment), '<actual-strategy-save-boundary>', 'exec')
    monkeypatch.setattr(application, 'check_token_quota',
                        lambda user_id: (False, 500340, 500000))
    actions = []
    with sqlite3.connect(':memory:') as connection:
        connection.execute('CREATE TABLE strategies(content TEXT)')
        namespace = dict(vars(application), conn=connection, data={}, lang='ar',
                         log_action=lambda *args: actions.append(args))
        with application.app.test_request_context('/api/generate-strategy', method='POST'):
            application.session['user_id'] = 67
            with pytest.raises(RuntimeError):
                application.generate_ai_content('repair input', 'ar', content_type='strategy')
            with pytest.raises(RuntimeError) as caught:
                exec(compiled, namespace)
            assert getattr(caught.value, 'code', None) == 'token_quota_exceeded'
        assert actions == []
        assert connection.execute('SELECT COUNT(*) FROM strategies').fetchone()[0] == 0


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_pr146_non_document_quota_advisory_retains_existing_behavior(monkeypatch, lang):
    monkeypatch.setattr(application, 'check_token_quota',
                        lambda user_id: (False, 500340, 500000))
    monkeypatch.setattr(application, 'get_ai_provider',
                        lambda *args: pytest.fail('no provider after quota refusal'))
    with application.app.test_request_context('/api/chat-document', method='POST'):
        application.session['user_id'] = 67
        advisory = application.generate_ai_content('chat input', lang, content_type='chat')
    assert isinstance(advisory, str) and '500,340' in advisory and '500,000' in advisory


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_pr146_policy_quota_refusal_is_not_document_content(monkeypatch, lang):
    from release_engine_v3.authored_document_contract import DocumentAuthoringError

    monkeypatch.setattr(application, 'check_token_quota',
                        lambda user_id: (False, 500340, 500000))
    monkeypatch.setattr(application, 'get_ai_provider',
                        lambda *args: pytest.fail('no provider after quota refusal'))
    with application.app.test_request_context('/api/generate-policy', method='POST'):
        application.session['user_id'] = 67
        with pytest.raises(DocumentAuthoringError) as caught:
            application.generate_ai_content('policy input', lang, content_type='policy')
    assert caught.value.code == 'quota_exceeded'
