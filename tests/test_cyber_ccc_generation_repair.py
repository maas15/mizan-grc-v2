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
CCC_CONTENT = {
    "ar": "حوكمة السحابة وتوطين البيانات وإدارة IAM السحابي.",
    "en": "Cloud governance, data residency and cloud IAM.",
}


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


def test_incident_shape_is_ccc_cloud_governance_and_residency_on_five_targets():
    missing = coverage(sections_for("ar"), ["NCA ECC", "NCA DCC", "NCA CCC"])
    assert set(missing) == {
        ("CCC", family, target)
        for family in ("cloud_governance", "data_residency")
        for target in CCC_TARGETS
    }


@pytest.mark.parametrize("lang", ["ar", "en"])
@pytest.mark.parametrize("frameworks", [["NCA CCC"], ["NCA ECC", "NCA DCC", "NCA CCC"]])
def test_ccc_coverage_reaches_provider_and_accepts_preserving_repair(
        monkeypatch, lang, frameworks):
    sections = sections_for(lang)
    before = copy.deepcopy(sections)
    calls = []
    heading = application._AI_REPAIR_SECTION_HEADINGS["pillars"][lang]
    provider_result = f"## {heading}\n" + sections["pillars"] + "\n" + CCC_CONTENT[lang]

    def provider(prompt, **kwargs):
        calls.append((prompt, kwargs))
        assert sections["pillars"] in prompt
        assert "CCC:cloud_governance" in prompt
        assert "CCC:data_residency" in prompt
        assert "حوكمة السحابة" in prompt
        assert "توطين البيانات" in prompt
        assert "cloud governance" in prompt
        assert "data residency" in prompt
        return provider_result

    monkeypatch.setattr(application, "generate_ai_content", provider)
    log = {}
    assert repair(sections, frameworks, log, lang) == 2
    assert coverage(sections, frameworks, lang) == []
    assert sections["pillars"] == provider_result
    assert log["synth_status"] == {}
    # Coverage is global across required sections. Later stale targets must
    # not rewrite already valid content or incur more provider calls.
    assert len(calls) == 1
    for key in before:
        if key != "pillars":
            assert sections[key] == before[key]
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
        return kwargs["sections"][kwargs["section_key"]] + "\n" + CCC_CONTENT[lang]

    monkeypatch.setattr(application, "ai_repair_strategy_section", ai_section)
    assert repair(sections, ["CCC"], {}, lang) == 3
    assert coverage(sections, ["CCC"], lang) == []
    assert len(calls) == 1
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
        assert key == "environment"
        return kwargs["sections"][key] + "\n" + CCC_CONTENT["ar"]

    monkeypatch.setattr(application, "ai_repair_strategy_section", ai_section)
    log = {"synth_status": dict(prior_status)}
    assert repair(sections, ["ECC", "DCC", "CCC"], log) == 2
    assert coverage(sections, ["ECC", "DCC", "CCC"]) == []
    assert calls[-1] == "environment"
    assert set(calls) == {"pillars", "environment"}
    # The rejected section is unchanged. Only the successful fallback
    # section contributes coverage; later stale targets are not rewritten.
    assert sections["environment"] == before["environment"] + "\n" + CCC_CONTENT["ar"]
    for key in before:
        if key != "environment":
            assert sections[key] == before[key]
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
        sections["roadmap"] += "\n" + CCC_CONTENT["ar"]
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
