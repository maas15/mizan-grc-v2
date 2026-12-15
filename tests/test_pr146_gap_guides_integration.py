"""Offline PR146 regression: finish missing gap guides before the final gate.

The live incident retained fourteen accepted gap rows after two whole-section
responses supplied only nine/eight guide headings. These tests enter the real
application synthesizer, convergence and audit boundaries. Only the provider
boundary is replaced; sockets and HTTP are denied for every test.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import sys
import tempfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_DB_DIR = tempfile.TemporaryDirectory(prefix="mizan-gap-guides-integration-")
os.environ.setdefault("PYTHON_DOTENV_DISABLED", "1")
os.environ.setdefault("ADMIN_PASSWORD", "test-admin-password")
os.environ.setdefault("SECRET_KEY", "test-secret-key")
os.environ.setdefault("DATABASE_URL", "sqlite:///" + str(Path(_DB_DIR.name) / "app.db"))
os.environ.setdefault("REL2_SKIP_EXPORT_EVIDENCE", "1")
for _key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_API_KEY",
             "GROQ_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY"):
    os.environ.setdefault(_key, "")

import app as application  # noqa: E402
from tests.fixtures.pr146_provider_strategy import (  # noqa: E402
    SELECTED_FRAMEWORKS, provider_sections,
)


CANONICAL_FRAMEWORKS = ["nca_ecc", "nca_dcc", "nca_ccc"]
GUIDE_HEADER = ["الخطوة", "الإجراء", "المسؤول", "الإطار الزمني", "الناتج"]


def _table(headers, rows):
    return "\n".join([
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
        *("| " + " | ".join(map(str, row)) + " |" for row in rows),
    ])


def _main_rows(markdown):
    """Independent source-cell reader, retaining the original numbered IDs."""
    prefix = re.split(r"(?m)^#{3,6}\s", markdown, maxsplit=1)[0]
    return [
        tuple(cell.strip() for cell in line.strip().strip("|").split("|"))
        for line in prefix.splitlines()
        if re.match(r"^\|\s*\d+\s*\|", line)
    ]


def _gap_specs(ids=None):
    ids = list(ids or range(1, 15))
    baseline = _main_rows(provider_sections()["gaps"])
    rows = [list(row) for row in baseline]
    extras = [
        ("غياب مصفوفة المسؤولية المشتركة السحابية", "توثيق مسؤوليات مزود السحابة والجهة وفق NCA CCC واعتماد صاحب القرار لكل ضابط"),
        ("قصور سجل إقامة البيانات السحابية", "تصنيف نسخ البيانات السحابية وحصر مناطق الإقامة داخل المملكة ومنع النقل غير المعتمد وفق NCA DCC وNCA CCC"),
        ("غياب مراجعة صلاحيات المستأجر السحابي", "اختبار أدوار Cloud IAM وMFA وPAM في المستأجر السحابي وإلغاء الامتيازات الزائدة وفق NCA CCC"),
        ("قصور مراقبة الأدلة السحابية", "ربط سجلات الضبط السحابي بالتنبيهات وأدلة الاختبار وحفظ مسؤول المراجعة وفق NCA ECC وNCA CCC"),
    ]
    rows.extend([[str(11 + i), name, desc, "عالية", "مفتوحة"]
                 for i, (name, desc) in enumerate(extras)])
    assert len(rows) == len(ids) == 14
    return [dict(zip(("gap_id", "gap_name", "description", "priority", "status"),
                     [str(gap_id), *row[1:]]))
            for gap_id, row in zip(ids, rows)]


def _guide(spec, *, steps=4, heading_word="تنفيذ", empty_column=None,
           gap_id=None, gap_name=None):
    gap_id = str(gap_id if gap_id is not None else spec["gap_id"])
    name = gap_name if gap_name is not None else spec["gap_name"]
    rows = []
    for number in range(1, steps + 1):
        row = [str(number),
               f"تنفيذ اختبار {number} لمعالجة {spec['gap_name']} وتوثيق نتيجة الضبط",
               f"مالك الضبط السحابي {spec['gap_id']}",
               f"الأسبوع {number} من الربع الأول",
               f"سجل إثبات الفجوة {spec['gap_id']} والخطوة {number} مع موافقة المالك"]
        if number == 1 and empty_column is not None:
            row[empty_column] = ""
        rows.append(row)
    return (f"#### دليل {heading_word} الفجوة رقم {gap_id}: {name}\n\n"
            + _table(GUIDE_HEADER, rows))


def _gaps(complete=9, *, steps=4, heading_word="تنفيذ", ids=None):
    specs = _gap_specs(ids)
    main = "## 4. تحليل الفجوات\n\n" + _table(
        ["#", "الفجوة", "الوصف", "الأولوية", "الحالة"],
        [[row[key] for key in ("gap_id", "gap_name", "description", "priority", "status")]
         for row in specs])
    guides = [_guide(spec, steps=steps, heading_word=heading_word)
              for spec in specs[:complete]]
    text = main + ("\n\n" + "\n\n".join(guides) if guides else "")
    return text, specs, main, guides


def _context():
    return {
        "requested_frameworks": tuple(CANONICAL_FRAMEWORKS),
        "frameworks": list(SELECTED_FRAMEWORKS),
        "org_name": "جهة قبول الأدلة السحابية 146",
        "sector": "حكومي",
        "maturity": "developing",
        "generation_mode": "consulting",
        "constraints": "حفظ حدود المستأجر السحابي ومناطق إقامة البيانات المعتمدة",
        "budget": "1-5 مليون ريال",
    }


def _requested(prompt):
    marker = "REQUESTED_GAPS_JSON:\n"
    assert marker in prompt, "Provider prompt must expose its exact bounded gap manifest"
    payload = json.loads(prompt.split(marker, 1)[1].splitlines()[0])
    assert isinstance(payload, list) and 1 <= len(payload) <= 4
    assert len({row["gap_id"] for row in payload}) == len(payload)
    return payload


def _synthesize(sections, context):
    return application.synthesize_gaps_depth(
        sections, "ar", domain="Cyber Security", fw_short="NCA ECC, NCA DCC, NCA CCC",
        sector=context["sector"], org_name=context["org_name"],
        maturity=context["maturity"], generation_mode="consulting",
        selected_frameworks=SELECTED_FRAMEWORKS, request_context=context,
    )


def _audit(sections, *, synth_status=None, request_context=None):
    return application._final_strategy_audit(
        sections, "ar", synth_status=synth_status,
        selected_frameworks=CANONICAL_FRAMEWORKS, domain="Cyber Security",
        document_type="strategy", request_context=request_context,
    )


@pytest.fixture(autouse=True)
def _offline_only(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("No live provider or network call is allowed in this regression")

    monkeypatch.setattr(application, "generate_ai_content", forbidden)
    monkeypatch.setattr(application, "ai_repair_strategy_section", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    import requests
    monkeypatch.setattr(requests.sessions.Session, "request", forbidden)
    for key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_API_KEY",
                "GROQ_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY"):
        monkeypatch.setenv(key, "")


@pytest.mark.parametrize("already_complete", [9, 8])
@pytest.mark.parametrize("ids", [None, tuple(range(10, 150, 10))],
                         ids=["live-sequential-ids", "nonconsecutive-source-ids"])
def test_observed_fourteen_gaps_recover_by_missing_ids_only(
        monkeypatch, already_complete, ids):
    original, specs, main, existing = _gaps(already_complete, ids=ids)
    sections = {"gaps": original, "roadmap": "ACCEPTED-ROADMAP-UNCHANGED"}
    context = _context()
    requests_seen = []

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        requests_seen.append(batch)
        assert context["org_name"] in prompt
        assert context["constraints"] in prompt
        assert all(framework in prompt for framework in CANONICAL_FRAMEWORKS)
        assert kwargs == {"language": "ar", "task_type": "generate", "content_type": "strategy"}
        assert not ({row["gap_id"] for row in specs[:already_complete]}
                    & {row["gap_id"] for row in batch})
        return "\n\n".join(_guide(row) for row in batch)

    monkeypatch.setattr(application, "generate_ai_content", provider)
    result = _synthesize(sections, context)
    assert result["rebuilt"]
    assert len(requests_seen) == 2
    requested_ids = [row["gap_id"] for batch in requests_seen for row in batch]
    assert requested_ids == [row["gap_id"] for row in specs[already_complete:]]
    assert sections["gaps"].startswith(original)
    assert _main_rows(sections["gaps"]) == _main_rows(main)
    assert all(sections["gaps"].count(block) == 1 for block in existing)
    assert sections["roadmap"] == "ACCEPTED-ROADMAP-UNCHANGED"
    assert not [d for d in _audit(sections) if d[0] == "gaps"]


@pytest.mark.parametrize("steps", [1, 3])
@pytest.mark.parametrize("heading_word", ["تنفيذ", "تطبيق", "معالجة"])
def test_previously_valid_guides_are_preserved_without_provider_calls(steps, heading_word):
    original, _, _, _ = _gaps(14, steps=steps, heading_word=heading_word)
    sections = {"gaps": original}
    result = _synthesize(sections, _context())
    assert not result["rebuilt"]
    assert sections["gaps"] == original
    assert not [d for d in _audit(sections) if d[0] == "gaps"]


@pytest.mark.parametrize("bad_response", [
    "duplicate_id", "unknown_id", "mismatched_name", "empty_action", "empty_owner",
    "empty_timeframe", "empty_output", "headings_only", "three_new_steps",
])
def test_invalid_provider_guides_cannot_replace_source_or_clear_failure(
        monkeypatch, bad_response):
    original, specs, _, _ = _gaps(13)
    sections = {"gaps": original}
    calls = []

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        calls.append(batch)
        assert [row["gap_id"] for row in batch] == ["14"]
        row = batch[0]
        if bad_response == "duplicate_id":
            return _guide(row) + "\n\n" + _guide(row)
        if bad_response == "unknown_id":
            return _guide(row) + "\n\n" + _guide(row, gap_id="999")
        if bad_response == "mismatched_name":
            return _guide(row, gap_name=specs[0]["gap_name"])
        if bad_response.startswith("empty_"):
            column = {"empty_action": 1, "empty_owner": 2,
                      "empty_timeframe": 3, "empty_output": 4}[bad_response]
            return _guide(row, empty_column=column)
        if bad_response == "headings_only":
            return f"#### دليل تنفيذ الفجوة رقم 14: {row['gap_name']}"
        return _guide(row, steps=3)

    monkeypatch.setattr(application, "generate_ai_content", provider)
    with pytest.raises(application.RepairError) as failure:
        _synthesize(sections, _context())
    assert getattr(failure.value, "section", None) == "gaps"
    assert 1 <= len(calls) <= 4
    assert sections["gaps"] == original
    defects = _audit(sections, synth_status={"gaps": "failed"})
    assert ("gaps", "synth_failed:gaps", 0, 1) in defects
    assert any(d[0] == "gaps" and d[1] == "gap_guide_coverage_incomplete" for d in defects)


@pytest.mark.parametrize("tamper", ["duplicate_id", "unknown_id", "wrong_name", "empty_owner"])
def test_actual_final_audit_rejects_bad_guides_even_when_heading_counts_match(tamper):
    _, specs, main, guides = _gaps(14)
    if tamper == "duplicate_id":
        guides[-1] = _guide(specs[0])
    elif tamper == "unknown_id":
        guides[-1] = _guide(specs[-1], gap_id="999")
    elif tamper == "wrong_name":
        guides[-1] = _guide(specs[-1], gap_name=specs[0]["gap_name"])
    else:
        # Every data row lacks an owner, so the old heading-only check still
        # sees fourteen guides while no usable action exists for the last gap.
        guides[-1] = _guide(specs[-1]).replace("مالك الضبط السحابي 14", "")
    sections = {"gaps": main + "\n\n" + "\n\n".join(guides)}
    assert application.count_gap_guides(sections["gaps"]) == 14
    defects = _audit(sections)
    assert any(d[0] == "gaps" and d[1] == "gap_guide_coverage_incomplete" for d in defects)


def test_shared_request_budget_cannot_restart_at_a_later_synthesis_tier(monkeypatch):
    original, _, _, _ = _gaps(8)
    context = _context()
    sections = {"gaps": original}
    calls = []

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        calls.append(batch)
        # Return a verifiable proper subset so progress cannot justify an
        # unbounded loop or a fresh four-call allowance at the next tier.
        return _guide(batch[0])

    monkeypatch.setattr(application, "generate_ai_content", provider)
    for _ in range(6):
        with pytest.raises(application.RepairError):
            _synthesize(sections, context)
    # Preflight may stop before using all four calls when the remaining
    # allowance cannot cover the missing IDs. Six later tiers must still
    # share one allowance, rather than making six independent calls.
    assert 1 <= len(calls) <= 4
    assert sections["gaps"] == original


def test_failure_in_later_batch_does_not_publish_partial_guide_completion(monkeypatch):
    original, specs, _, existing = _gaps(8)
    sections = {"gaps": original}
    calls = []

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        calls.append(batch)
        if len(calls) == 1:
            return "\n\n".join(_guide(row) for row in batch)
        return "\n\n".join(_guide(row, gap_name=specs[0]["gap_name"])
                            for row in batch)

    monkeypatch.setattr(application, "generate_ai_content", provider)
    with pytest.raises(application.RepairError):
        _synthesize(sections, _context())
    assert [[row["gap_id"] for row in batch] for batch in calls] == [
        ["9", "10", "11", "12"], ["13", "14"]]
    assert sections["gaps"] == original
    assert all(sections["gaps"].count(block) == 1 for block in existing)


def test_explicit_empty_request_does_not_activate_ccc_guide_generation(monkeypatch):
    original, _, _, _ = _gaps(9)
    complete, _, _, _ = _gaps(14)
    context = _context()
    context["requested_frameworks"] = []
    calls = []

    def legacy_section(**kwargs):
        calls.append(kwargs)
        return complete

    monkeypatch.setattr(application, "ai_repair_strategy_section", legacy_section)
    sections = {"gaps": original}
    _synthesize(sections, context)
    assert len(calls) == 1
    assert sections["gaps"] == complete


@pytest.mark.parametrize("doc_type,use_bounded_guides", [
    ("risk", False), (" Strategy Document ", True),
])
def test_early_request_doc_type_controls_guide_repair_scope(
        monkeypatch, doc_type, use_bounded_guides):
    original, _, _, _ = _gaps(13)
    complete, _, _, _ = _gaps(14)
    context = _context()
    context["doc_type"] = doc_type
    calls = {"bounded": [], "legacy": []}

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        calls["bounded"].append(batch)
        return "\n\n".join(_guide(row) for row in batch)

    def legacy_section(**kwargs):
        calls["legacy"].append(kwargs)
        return complete

    monkeypatch.setattr(application, "generate_ai_content", provider)
    monkeypatch.setattr(application, "ai_repair_strategy_section", legacy_section)
    sections = {"gaps": original}
    _synthesize(sections, context)
    assert len(calls["bounded"]) == int(use_bounded_guides)
    assert len(calls["legacy"]) == int(not use_bounded_guides)
    assert _main_rows(sections["gaps"]) == _main_rows(original)


def _audit_ready_sections(gaps):
    sections = provider_sections()
    sections["gaps"] = gaps
    sections["environment"] += (
        "\n\nتستند الأولويات التشغيلية إلى مقابلات أصحاب الخدمات ونتائج اختبارات الضبط، "
        "مع توثيق أثر توقف الأنظمة الحساسة ودورية مراجعة المخاطر وخطة متابعة المسؤولين.")
    sections["confidence"] += "\n\n" + _table(
        ["#", "العامل", "الوصف", "الأهمية"],
        [[i, f"عامل نجاح البرنامج {i}", f"اعتماد أدلة اختبار الضوابط وتوفير مالك الخدمة {i}", "عالية"]
         for i in range(1, 5)])
    sections["confidence"] += "\n\n" + _table(
        ["#", "الخطر", "الاحتمالية", "الأثر", "المعالجة"],
        [[i, f"تأخر إثبات ضابط الخدمة {i}", "متوسطة", "عالٍ", f"مراجعة مستقلة وإغلاق الملاحظة {i}"]
         for i in range(1, 5)])
    return sections


def test_convergence_cannot_claim_success_while_original_gap_failure_remains(monkeypatch):
    original, _, _, _ = _gaps(9)
    sections = _audit_ready_sections(original)
    context = _context()
    status = {"gaps": "failed"}

    def unavailable(prompt, **kwargs):
        raise application.RepairError("offline provider unavailable for missing gap guides")

    monkeypatch.setattr(application, "generate_ai_content", unavailable)
    result = application.converge_strategy_sections(
        sections, "ar", "Cyber Security", "NCA ECC, NCA DCC, NCA CCC",
        ctx=context, doc_subtype="technical", max_iter=1, synth_status=status,
    )
    assert not result["converged"]
    assert result["synth_status"]["gaps"] == "failed"
    assert any(d[0] == "gaps" for d in result["final_defects"])
    assert sections["gaps"] == original


def test_validated_guide_repair_reconciles_only_gap_failure_and_reaudits(monkeypatch):
    original, _, main, existing = _gaps(9)
    sections = _audit_ready_sections(original)
    context = _context()
    calls = []

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        calls.append(batch)
        return "\n\n".join(_guide(row) for row in batch)

    monkeypatch.setattr(application, "generate_ai_content", provider)
    result = application.converge_strategy_sections(
        sections, "ar", "Cyber Security", "NCA ECC, NCA DCC, NCA CCC",
        ctx=context, doc_subtype="technical", max_iter=1,
        synth_status={"gaps": "failed", "vision": "failed"},
    )
    assert len(calls) == 2
    assert result["synth_status"].get("gaps") != "failed"
    assert result["synth_status"]["vision"] == "failed"
    assert not result["converged"]
    assert _main_rows(sections["gaps"]) == _main_rows(main)
    assert all(sections["gaps"].count(block) == 1 for block in existing)
    assert not [d for d in _audit(sections, synth_status=result["synth_status"]) if d[0] == "gaps"]
    # A later mutation must be judged from current content, not the successful
    # receipt or the historical clearing of one failure entry.
    sections["gaps"] = original
    assert any(d[0] == "gaps" and d[1] == "gap_guide_coverage_incomplete"
               for d in _audit(sections, synth_status=result["synth_status"]))


def test_complete_looking_guides_do_not_clear_failure_without_recorded_source():
    text, _, _, _ = _gaps(14, steps=1)
    status = {"gaps": "failed", "vision": "failed"}
    assert not application._pr146_reconcile_gap_synth_failure(
        status, {"gaps": text}, "ar", "Cyber Security",
        CANONICAL_FRAMEWORKS, _context(),
    )
    assert status == {"gaps": "failed", "vision": "failed"}


@pytest.mark.parametrize("mutation", ["truncate_steps", "change_accepted_owner"])
def test_accepted_new_guides_cannot_change_before_final_audit(monkeypatch, mutation):
    original, specs, _, _ = _gaps(13)
    sections = {"gaps": original}
    context = _context()
    calls = []

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        calls.append(batch)
        return "\n\n".join(_guide(row) for row in batch)

    monkeypatch.setattr(application, "generate_ai_content", provider)
    _synthesize(sections, context)
    assert len(calls) == 1
    accepted = _guide(specs[-1])
    assert accepted in sections["gaps"]
    if mutation == "truncate_steps":
        changed = _guide(specs[-1], steps=1)
    else:
        changed = accepted.replace("مالك الضبط السحابي 14", "مالك مختلف غير معتمد", 1)
    sections["gaps"] = sections["gaps"].replace(accepted, changed, 1)

    # A current-content audit must catch this even without a prior failure
    # marker. Existing one/three-step source guides remain valid elsewhere.
    assert any(d[0] == "gaps" and d[1] == "gap_guide_coverage_incomplete"
               for d in _audit(sections, request_context=context))
    status = {"gaps": "failed", "vision": "failed"}
    assert not application._pr146_reconcile_gap_synth_failure(
        status, sections, "ar", "Cyber Security", CANONICAL_FRAMEWORKS, context,
    )
    assert status == {"gaps": "failed", "vision": "failed"}
    assert len(calls) == 1


def _accepted_twelve_gap_cleanup_case(*, line_ending="\n", blank_lines=1):
    """A recorded 12-guide receipt followed by a misplaced duplicate main table."""
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides

    all_specs = _gap_specs()
    # Keep all CCC capabilities in 12 rows by assigning tenant IAM evidence
    # to the shared-responsibility gap, alongside its governance evidence.
    specs = [dict(row) for row in all_specs[:12]]
    specs[10]["gap_name"] += "؛ " + all_specs[12]["gap_name"]
    specs[10]["description"] += "؛ " + all_specs[12]["description"]
    main_table = _table(
        ["#", "الفجوة", "الوصف", "الأولوية", "الحالة"],
        [[row[key] for key in ("gap_id", "gap_name", "description", "priority", "status")]
         for row in specs])
    source = "## 4. تحليل الفجوات\n\n" + main_table
    guides = [_guide(row).replace("\n\n", "\n" * (blank_lines + 1), 1)
              .replace("\n", line_ending) for row in specs]
    accepted = source + "\n\n" + "\n\n".join(guides)
    coverage = inspect_gap_guides(accepted, lang="ar", min_steps=4)
    assert coverage.complete and coverage.row_count == 12
    context = _context()
    context["_pr146_gap_guide_state"] = {
        "source_markdown": source,
        "calls_used": 3,
        "completed_guide_ids": coverage.gap_ids,
        "accepted_guide_blocks": dict(coverage.valid_guide_blocks),
    }
    sections = {
        "gaps": accepted,
        "environment": (
            "## 3. تحليل البيئة\n\n"
            "هذا وصف البيئة المقبول ويجب أن يبقى في قسم البيئة.\n\n"
            "### الفجوات المحددة\n\n" + main_table + "\n"),
        "roadmap": "ACCEPTED-ROADMAP-UNCHANGED",
    }
    return sections, context, accepted


def _cleanup_recorded_gap_tables(sections):
    # This is the actual post-completeness sequence from the production route.
    assert application._resection_misrouted_content(sections, "ar") == [
        ("environment", "gaps", "gap_table", 1)]
    assert application.dedupe_arabic_section_families(sections, "ar") == {
        "tables_collapsed": ["gaps"]}
    assert application.cleanup_subheading_residue(sections, "ar") == [
        ("trimmed_trailing_orphan", "gaps", None, "orphan_heading")]


def _recorded_gap_validation_kwargs(context):
    state = context["_pr146_gap_guide_state"]
    return {
        "source": state["source_markdown"],
        "completed_guide_ids": state["completed_guide_ids"],
        "accepted_guide_blocks": state["accepted_guide_blocks"],
    }


@pytest.mark.parametrize(("line_ending", "blank_lines"), [
    ("\n", 1), ("\n", 3), ("\r\n", 2),
], ids=["normal-spacing", "multiple-blank-lines", "crlf-guide-blocks"])
def test_resection_collapse_preserves_recorded_guides_through_strict_guard(
        line_ending, blank_lines):
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables

    sections, context, accepted = _accepted_twelve_gap_cleanup_case(
        line_ending=line_ending, blank_lines=blank_lines)
    state = copy.deepcopy(context["_pr146_gap_guide_state"])
    kwargs = _recorded_gap_validation_kwargs(context)
    assert application._pr146_gap_guide_content_issue(
        accepted, "ar", "Cyber Security", CANONICAL_FRAMEWORKS, **kwargs) is None

    _cleanup_recorded_gap_tables(sections)
    cleaned = sections["gaps"]
    coverage = inspect_gap_guides(cleaned, lang="ar", min_steps=4)
    assert coverage.complete and coverage.row_count == 12
    assert [guide.step_count for guide in coverage.guides] == [4] * 12
    # Merging duplicate main tables must not rewrite any accepted guide bytes.
    assert coverage.valid_guide_blocks == state["accepted_guide_blocks"]
    for schema in ("gap_main", "gap_action"):
        _, before, before_errors = _canonicalize_provider_tables(accepted, schema, lang="ar")
        _, after, after_errors = _canonicalize_provider_tables(cleaned, schema, lang="ar")
        assert not before_errors and not after_errors
        assert after == before
    assert cleaned.count("| # | الفجوة | الوصف | الأولوية | الحالة |") == 1
    assert "| # | الفجوة |" not in sections["environment"]
    assert "هذا وصف البيئة المقبول" in sections["environment"]
    assert sections["roadmap"] == "ACCEPTED-ROADMAP-UNCHANGED"
    assert application._pr146_gap_guide_content_issue(
        cleaned, "ar", "Cyber Security", CANONICAL_FRAMEWORKS, **kwargs) is None
    assert not _synthesize(sections, context)["rebuilt"]
    assert sections["gaps"] == cleaned
    assert context["_pr146_gap_guide_state"] == state  # no new call budget used
    status = {"gaps": "failed", "vision": "failed"}
    assert application._pr146_reconcile_gap_synth_failure(
        status, sections, "ar", "Cyber Security", CANONICAL_FRAMEWORKS, context)
    assert status == {"vision": "failed"}
    assert not [item for item in _audit(
        sections, request_context=context, synth_status=status) if item[0] == "gaps"]


@pytest.mark.parametrize(("before", "after"), [
    ("تنفيذ اختبار 1", "إلغاء اختبار 1"),
    ("مالك الضبط السحابي 1", "مالك بديل غير معتمد"),
    ("الأسبوع 1 من الربع الأول", "العام الخامس"),
    ("سجل إثبات الفجوة 1 والخطوة 1", "محضر نتيجة بديلة غير معتمدة"),
    ("\n\n| الخطوة", "\n\nملاحظة تغيّر نطاق اعتماد الضبط.\n\n| الخطوة"),
], ids=["action", "owner", "timeframe", "output", "narrative"])
def test_resection_collapse_does_not_authorize_semantic_guide_changes(
        capsys, before, after):
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides

    sections, context, accepted = _accepted_twelve_gap_cleanup_case()
    _cleanup_recorded_gap_tables(sections)
    state = copy.deepcopy(context["_pr146_gap_guide_state"])
    kwargs = _recorded_gap_validation_kwargs(context)
    assert application._pr146_gap_guide_content_issue(
        sections["gaps"], "ar", "Cyber Security", CANONICAL_FRAMEWORKS, **kwargs) is None
    block = state["accepted_guide_blocks"]["1"]
    changed = block.replace(before, after, 1)
    assert changed != block
    sections["gaps"] = sections["gaps"].replace(block, changed, 1)
    mutated = sections["gaps"]
    coverage = inspect_gap_guides(mutated, lang="ar", min_steps=4)
    assert coverage.complete and coverage.row_count == 12
    assert application._pr146_gap_guide_content_issue(
        mutated, "ar", "Cyber Security", CANONICAL_FRAMEWORKS,
        **kwargs) == "accepted_guide_block_changed:1"
    with pytest.raises(application.RepairError):
        _synthesize(sections, context)
    assert "accepted_guide_block_changed:1" in capsys.readouterr().out
    assert sections["gaps"] == mutated
    assert context["_pr146_gap_guide_state"] == state
    status = {"gaps": "failed", "vision": "failed"}
    assert not application._pr146_reconcile_gap_synth_failure(
        status, sections, "ar", "Cyber Security", CANONICAL_FRAMEWORKS, context)
    assert status == {"gaps": "failed", "vision": "failed"}
    assert ("gaps", "gap_guide_coverage_incomplete", 12, 12) in _audit(
        sections, request_context=context, synth_status=status)


def test_table_collapse_keeps_distinct_rows_and_interstitial_text():
    header = "| # | Gap | Description | Priority | Status |"
    separator = "|---|---|---|---|---|"
    first = "| 7 | Accepted gap | Source evidence | High | Open |"
    duplicate = "| 91 | Accepted gap | Source evidence | High | Open |"
    added = "| 93 | Another gap | Separate evidence | Medium | Open |"
    interstitial = "\n\n### Accepted narrative\n\n \t\nExact source narrative.\n\n"
    tail = "\n\n### Retained appendix\n\nAppendix source."
    source = "\n".join([header, separator, first]) + interstitial
    source += "\n".join([header, separator, duplicate, added]) + tail
    matcher = re.compile(r"^\|\s*#\s*\|\s*Gap\s*\|", re.IGNORECASE)
    merged = application._ts_collapse_table_blocks(source, matcher)
    assert merged.count(header) == 1
    actual_rows = [line for line in merged.splitlines()
                   if re.match(r"^\|\s*\d+\s*\|", line)]
    assert actual_rows == [
        "| 1 | Accepted gap | Source evidence | High | Open |",
        "| 2 | Another gap | Separate evidence | Medium | Open |",
    ]
    assert interstitial.strip("\n") in merged
    assert merged.endswith(tail)
    assert application._ts_collapse_table_blocks(merged, matcher) == merged

def test_completed_guides_keep_recorded_bytes_through_actual_dedupe_and_revalidation(
        monkeypatch):
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables

    original, specs, main, existing = _gaps(9)
    sections = {"gaps": original}
    context = _context()
    calls = []

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        calls.append(batch)
        # This is valid provider output: blank space between a guide heading
        # and its table does not remove any of the five required action fields.
        return "\n\n".join(_guide(row).replace("\n\n", "\n\n\n", 1)
                            for row in batch)

    monkeypatch.setattr(application, "generate_ai_content", provider)
    first = _synthesize(sections, context)
    assert first["rebuilt"] and len(calls) == 2
    state = context["_pr146_gap_guide_state"]
    assert state["source_markdown"] == original
    assert state["completed_guide_ids"] == tuple(
        spec["gap_id"] for spec in specs[9:])
    assert all("\n\n\n|" in block
               for block in state["accepted_guide_blocks"].values())
    recorded_state = copy.deepcopy(state)
    before_tables = {}
    for schema in ("gap_main", "gap_action"):
        _, before_tables[schema], errors = _canonicalize_provider_tables(
            sections["gaps"], schema, lang="ar")
        assert not errors

    # Exercise the real later pipeline transform, not the protection helper
    # directly. Its cleanup must not invalidate the receipt it consumes next.
    application.dedupe_arabic_section_families(sections, "ar")
    after_dedupe = sections["gaps"]
    coverage = inspect_gap_guides(after_dedupe, lang="ar", min_steps=4)
    assert coverage.complete and coverage.row_count == 14
    assert _main_rows(after_dedupe) == _main_rows(main)
    assert all(after_dedupe.count(block) == 1 for block in existing)
    assert all(coverage.valid_guide_blocks[gap_id] == block
               for gap_id, block in recorded_state["accepted_guide_blocks"].items())
    for schema, expected in before_tables.items():
        _, actual, errors = _canonicalize_provider_tables(
            after_dedupe, schema, lang="ar")
        assert not errors and actual == expected

    validation_kwargs = {
        "source": state["source_markdown"],
        "completed_guide_ids": state["completed_guide_ids"],
        "accepted_guide_blocks": state["accepted_guide_blocks"],
    }
    assert application._pr146_gap_guide_content_issue(
        after_dedupe, "ar", "Cyber Security", CANONICAL_FRAMEWORKS,
        **validation_kwargs) is None
    assert application._pr146_gap_guide_content_valid(
        after_dedupe, "ar", "Cyber Security", CANONICAL_FRAMEWORKS,
        **validation_kwargs)
    second = _synthesize(sections, context)
    assert not second["rebuilt"]
    assert sections["gaps"] == after_dedupe
    assert context["_pr146_gap_guide_state"] == recorded_state
    status = {"gaps": "failed", "vision": "failed"}
    assert application._pr146_reconcile_gap_synth_failure(
        status, sections, "ar", "Cyber Security", CANONICAL_FRAMEWORKS, context)
    assert status == {"vision": "failed"}
    assert not [defect for defect in _audit(
        sections, synth_status=status, request_context=context) if defect[0] == "gaps"]
    assert len(calls) == 2


def test_one_step_source_guides_with_narrative_survive_actual_dedupe():
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides

    original, _, main, _ = _gaps(14, steps=1)
    original = original.replace(
        "\n\n| الخطوة", "\n\n\nملاحظة تنفيذية معتمدة لمراجعة الضبط السحابي.\n\n\n| الخطوة")
    sections = {"gaps": original}
    context = _context()
    assert not _synthesize(sections, context)["rebuilt"]
    recorded_state = copy.deepcopy(context["_pr146_gap_guide_state"])
    application.dedupe_arabic_section_families(sections, "ar")
    coverage = inspect_gap_guides(sections["gaps"], lang="ar", min_steps=1)
    original_coverage = inspect_gap_guides(original, lang="ar", min_steps=1)
    assert coverage.complete and [guide.step_count for guide in coverage.guides] == [1] * 14
    assert coverage.valid_guide_blocks == original_coverage.valid_guide_blocks
    assert _main_rows(sections["gaps"]) == _main_rows(main)
    assert not _synthesize(sections, context)["rebuilt"]
    assert context["_pr146_gap_guide_state"] == recorded_state
    assert application._pr146_gap_guide_content_issue(
        sections["gaps"], "ar", "Cyber Security", CANONICAL_FRAMEWORKS,
        source=recorded_state["source_markdown"]) is None
    assert not [defect for defect in _audit(
        sections, request_context=context) if defect[0] == "gaps"]


@pytest.mark.parametrize("mutation", ["owner", "action", "narrative", "deletion"])
def test_dedupe_never_reauthorizes_changed_new_guide_and_reports_reason(
        monkeypatch, capsys, mutation):
    original, _, _, _ = _gaps(13)
    sections = {"gaps": original}
    context = _context()
    calls = []

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        calls.append(batch)
        return "\n\n".join(_guide(row).replace("\n\n", "\n\n\n", 1)
                            for row in batch)

    monkeypatch.setattr(application, "generate_ai_content", provider)
    _synthesize(sections, context)
    state = context["_pr146_gap_guide_state"]
    recorded_state = copy.deepcopy(state)
    accepted = state["accepted_guide_blocks"]["14"]
    if mutation == "owner":
        changed = accepted.replace("مالك الضبط السحابي 14", "مالك بديل غير معتمد", 1)
    elif mutation == "action":
        changed = accepted.replace("تنفيذ اختبار 1", "إلغاء اختبار 1", 1)
    elif mutation == "narrative":
        changed = accepted + "\n\n\nملاحظة جديدة تغيّر نطاق اعتماد الضبط السحابي."
    else:
        changed = ""
    sections["gaps"] = sections["gaps"].replace(accepted, changed, 1)
    application.dedupe_arabic_section_families(sections, "ar")
    after_dedupe = sections["gaps"]
    assert context["_pr146_gap_guide_state"] == recorded_state
    validation_kwargs = {
        "source": state["source_markdown"],
        "completed_guide_ids": state["completed_guide_ids"],
        "accepted_guide_blocks": state["accepted_guide_blocks"],
    }
    expected_issue = ("guide_coverage_incomplete" if mutation == "deletion"
                      else "accepted_guide_block_changed:14")
    assert application._pr146_gap_guide_content_issue(
        after_dedupe, "ar", "Cyber Security", CANONICAL_FRAMEWORKS,
        **validation_kwargs) == expected_issue
    assert not application._pr146_gap_guide_content_valid(
        after_dedupe, "ar", "Cyber Security", CANONICAL_FRAMEWORKS,
        **validation_kwargs)
    assert any(defect[0] == "gaps" and defect[1] == "gap_guide_coverage_incomplete"
               for defect in _audit(sections, request_context=context))
    status = {"gaps": "failed", "vision": "failed"}
    assert not application._pr146_reconcile_gap_synth_failure(
        status, sections, "ar", "Cyber Security", CANONICAL_FRAMEWORKS, context)
    assert status == {"gaps": "failed", "vision": "failed"}

    if mutation != "deletion":
        # Coverage is still complete, so a subsequent tier must reject the
        # changed receipt without generating replacement actions or hiding why.
        capsys.readouterr()
        with pytest.raises(application.RepairError):
            _synthesize(sections, context)
        logged = capsys.readouterr().out
        assert "code=gap_guide_final_validation_failed" in logged
        assert "accepted_guide_block_changed:14" in logged
        assert "مالك بديل غير معتمد" not in logged
        assert "إلغاء اختبار 1" not in logged
        assert "ملاحظة جديدة" not in logged
        assert sections["gaps"] == after_dedupe
        assert context["_pr146_gap_guide_state"] == recorded_state
    assert len(calls) == 1


@pytest.mark.parametrize("mutation", ["owner", "narrative"])
def test_original_source_guide_mutations_remain_blocked_after_dedupe(mutation):
    original, _, _, blocks = _gaps(14, steps=1)
    sections = {"gaps": original}
    context = _context()
    assert not _synthesize(sections, context)["rebuilt"]
    recorded_state = copy.deepcopy(context["_pr146_gap_guide_state"])
    if mutation == "owner":
        changed = blocks[0].replace("مالك الضبط السحابي 1", "مالك أصلي تغيّر", 1)
    else:
        changed = blocks[0] + "\n\n\nملاحظة إضافية غير موجودة في المصدر المقبول."
    sections["gaps"] = sections["gaps"].replace(blocks[0], changed, 1)
    application.dedupe_arabic_section_families(sections, "ar")
    assert application._pr146_gap_guide_content_issue(
        sections["gaps"], "ar", "Cyber Security", CANONICAL_FRAMEWORKS,
        source=recorded_state["source_markdown"]) == "source_guide_block_changed:1"
    assert not application._pr146_gap_guide_content_valid(
        sections["gaps"], "ar", "Cyber Security", CANONICAL_FRAMEWORKS,
        source=recorded_state["source_markdown"])
    status = {"gaps": "failed"}
    assert not application._pr146_reconcile_gap_synth_failure(
        status, sections, "ar", "Cyber Security", CANONICAL_FRAMEWORKS, context)
    assert status == {"gaps": "failed"}
    assert context["_pr146_gap_guide_state"] == recorded_state


def test_final_guide_audit_uses_original_frameworks_when_derived_list_is_narrowed():
    original, _, _, _ = _gaps(13)
    context = _context()
    context["frameworks"] = ["nca_ecc"]
    defects = application._final_strategy_audit(
        {"gaps": original}, "ar", domain="Cyber Security",
        selected_frameworks=["nca_ecc"], document_type="strategy",
        request_context=context,
    )
    assert any(d[0] == "gaps" and d[1] == "gap_guide_coverage_incomplete"
               for d in defects)


def test_non_ccc_convergence_keeps_existing_path_and_final_failure_gate():
    text, _, _, _ = _gaps(14)
    sections = _audit_ready_sections(text)
    context = _context()
    context["requested_frameworks"] = ("nca_ecc",)
    context["frameworks"] = ["nca_ecc"]
    status = {"gaps": "failed"}
    result = application.converge_strategy_sections(
        sections, "ar", "Cyber Security", "NCA ECC", ctx=context,
        doc_subtype="technical", max_iter=0, synth_status=status,
    )
    assert result["synth_status"] == {}
    assert status == {"gaps": "failed"}
    defects = application._final_strategy_audit(
        sections, "ar", domain="Cyber Security", synth_status=status,
        selected_frameworks=["nca_ecc"], request_context=context,
    )
    assert any(d[0] == "gaps" and d[1] == "synth_failed:gaps" for d in defects)


@pytest.mark.parametrize('scope', ['broad', 'narrow'])
def test_repaired_guides_survive_real_freeze_database_save_and_reopen(monkeypatch, tmp_path, scope):
    from release_engine_v3.canonical_document import clear_artifact_registry
    from release_engine_v3.orchestrator import clear_rel3_caches
    from release_engine_v3.rel31_authority import clear_rel3_route_artifact_hashes
    from release_engine_v3.rel32_frozen_export_lock import clear_rel32_frozen_export_lock
    from release_engine_v3.rel32_frozen_artifact_persist import (
        REL32_FROZEN_DB_KEY, build_persist_blob_from_generation_art,
        clear_rel32_db_load_diag,
    )
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables

    def clear():
        clear_artifact_registry()
        clear_rel3_caches()
        clear_rel3_route_artifact_hashes()
        clear_rel32_frozen_export_lock()
        clear_rel32_db_load_diag()

    clear()
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    from tests.test_pr146_provider_compiler_preservation import _scoped_gap_provider_fixture
    sections = provider_sections() if scope == 'broad' else _scoped_gap_provider_fixture()
    expected = inspect_gap_guides(sections["gaps"]).gap_ids
    # Preserve all supplied guides except the two deliberately withheld.
    fragments = re.split(r"(?m)(?=^####\s)", sections["gaps"])
    original = "".join(fragments[:-2]).rstrip()
    sections["gaps"] = original
    before_other = {key: value for key, value in sections.items() if key != "gaps"}
    calls = []

    def provider(prompt, **kwargs):
        batch = _requested(prompt)
        calls.append(batch)
        assert tuple(row["gap_id"] for row in batch) == expected[-2:]
        return "\n\n".join(_guide(row) for row in batch)

    monkeypatch.setattr(application, "generate_ai_content", provider)
    _synthesize(sections, _context())
    assert len(calls) == 1
    assert sections["gaps"].startswith(original)
    assert {key: value for key, value in sections.items() if key != "gaps"} == before_other
    accepted_gaps = sections["gaps"]

    def no_further_provider(*args, **kwargs):
        raise AssertionError("Accepted guides must not be regenerated during freeze or reopen")

    monkeypatch.setattr(application, "generate_ai_content", no_further_provider)
    artifact = application._build_cyber_final_strategy_artifact(
        application._prcy65_rebuild_content_from_sections(sections, None),
        sections=copy.deepcopy(sections),
        metadata={"domain": "cyber", "requested_frameworks": CANONICAL_FRAMEWORKS},
        selected_frameworks=SELECTED_FRAMEWORKS, lang="ar", domain="cyber",
        output_type="generation", task_id="pr146-missing-gap-guides-lifecycle",
        request_context={"route_name": "generation"},
        generation_mode="consulting", doc_subtype="technical",
    )
    assert artifact.get("sealed"), artifact.get("blocking_errors")
    assert not artifact.get("blocking_errors"), artifact.get("blocking_errors")
    blob = build_persist_blob_from_generation_art(artifact)
    assert blob and blob["frozen_artifact_complete"]
    payload = dict(artifact["content_json"])
    payload[REL32_FROZEN_DB_KEY] = blob
    database = tmp_path / "repaired-guides.db"
    with sqlite3.connect(database) as connection:
        connection.execute(
            "CREATE TABLE strategies (id INTEGER PRIMARY KEY, user_id INTEGER, "
            "content TEXT, content_json TEXT, sections_json TEXT, language TEXT, domain TEXT)")
        connection.execute(
            "INSERT INTO strategies VALUES (?, ?, ?, ?, ?, ?, ?)",
            (14602, 67, artifact["final_markdown"], json.dumps(payload, ensure_ascii=False),
             json.dumps(artifact["sections"], ensure_ascii=False), "ar", "cyber"))

    def connect():
        connection = sqlite3.connect(database)
        connection.row_factory = sqlite3.Row
        return connection

    monkeypatch.setattr(application, "get_db_direct", connect)
    clear()
    reopened = application._rel3_load_artifact_from_db_for_export("14602", user_id=67)
    assert reopened["_rel32_artifact_loaded_from"] == "db_complete_artifact"
    assert reopened["contract_meta"]["requested_frameworks"] == CANONICAL_FRAMEWORKS
    assert reopened["final_markdown"] == artifact["final_markdown"]
    if scope == 'narrow':
        import release_engine_v3.pr146_source_traceability as trace
        from release_engine_v3.rel32_frozen_artifact_persist import final_document_artifact_from_dict
        from release_engine_v3.orchestrator import rel3_build_render_tree
        restored = final_document_artifact_from_dict(blob["artifact"])
        preview = rel3_build_render_tree(restored).markdown_view
        reference = trace.source_traceability_from_artifact(restored)
        assert trace.evaluate_rendered_source_traceability(reference, preview) == []
        assert len(reference['accepted_rows']) == 4
    for schema in ("gap_main", "gap_action"):
        _, wanted, source_errors = _canonicalize_provider_tables(accepted_gaps, schema, lang="ar")
        _, actual, actual_errors = _canonicalize_provider_tables(reopened["sections"]["gaps"], schema, lang="ar")
        assert not source_errors and not actual_errors
        # Include heading association as well as every semantic cell, rather
        # than a bag of words that could conceal reassigned action guides.
        assert actual == wanted
    assert inspect_gap_guides(reopened["sections"]["gaps"]).gap_ids == expected
    assert len(calls) == 1
    clear()

