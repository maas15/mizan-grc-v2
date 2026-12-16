"""Keep framework cleanup from flattening live strategy Markdown.

The route owns a nested cleaner. Load that exact function, its actual framework
catalog, and the pure formatter/parser functions without importing application
startup or making provider calls. These are controlled Markdown fixtures, not a
reconstruction of unavailable live provider response bodies.
"""

import ast
import os
from pathlib import Path
import re

from functools import lru_cache
import unittest


SELECTED = (
    "NCA ECC (Essential Cybersecurity Controls)",
    "NCA DCC (Data Cybersecurity Controls)",
    "NCA CCC (Cloud Cybersecurity Controls)",
)


@lru_cache(maxsize=1)
def production():
    default_source = Path(__file__).resolve().parents[1] / "app.py"
    source = Path(os.environ.get("MIZAN_CLEANUP_APP_SOURCE", default_source))
    module = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    top_functions = {
        node.name: node for node in module.body if isinstance(node, ast.FunctionDef)
    }
    route = top_functions["api_generate_strategy"]
    cleaners = [
        node for node in ast.walk(route)
        if isinstance(node, ast.FunctionDef) and node.name == "clean_framework_leaks"
    ]
    catalogs = [
        node for node in ast.walk(route)
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "all_known_frameworks"
                for t in node.targets)
    ]
    assert len(cleaners) == len(catalogs) == 1
    catalog = ast.literal_eval(catalogs[0].value)
    unselected = [
        alias for framework, aliases in catalog.items()
        if not any(framework.upper() in selected.upper() for selected in SELECTED)
        for alias in aliases
    ]
    # Exercise the real route condition that triggered this defect: other known
    # frameworks are unselected, even when the text contains none of them.
    assert unselected and "ISO 27001" in unselected and "SAMA CSF" in unselected

    wanted = {
        "ensure_markdown_formatting", "_ts_table_rows", "_strip_trace_comments",
        "_count_substantive_paragraphs", "_extract_existing_pillars",
    }
    pending = list(wanted)
    while pending:
        name = pending.pop()
        for node in ast.walk(top_functions[name]):
            if (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                    and node.id in top_functions and node.id not in wanted):
                wanted.add(node.id)
                pending.append(node.id)

    constants = {
        "_TRACE_STRIP_RE", "_HTML_COMMENT_RE", "_TS_TRACE_COMMENT_RE",
        "_RICHNESS_MIN_ENV_PARA_CHARS", "_PILLAR_HEADING_RE_GLOBAL",
    }
    selected_constants = [
        node for node in module.body if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id in constants for t in node.targets)
    ]
    assert len(selected_constants) == len(constants)
    definitions = selected_constants + [top_functions[n] for n in wanted] + cleaners
    namespace = {"_ts_re": re, "re": re, "unauthorized_names": unselected}
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), "exec"),
         namespace)
    return namespace


def _with_eol(text, eol):
    return text.replace("\n", eol)


def _after_pipeline(production, text):
    return production["ensure_markdown_formatting"](
        production["clean_framework_leaks"](text)
    )


def _check_canonical_heading_and_vision_callout_keep_their_boundaries(production, eol):
    # The heading/callout prefix is the form seen in the initial live parse log.
    text = _with_eol(
        "## 1. الرؤية والأهداف الاستراتيجية\n\n"
        "**الرؤية الاستراتيجية:**\n\n"
        "تطبق الجهة NCA ECC وNCA DCC وNCA CCC على الأنظمة المحلية والسحابية.\n\n"
        "تتولى الإدارة متابعة المبادرات والقياسات والأدلة في دورة مراجعة موثقة.\n",
        eol,
    )
    assert production["clean_framework_leaks"](text) == text
    result = _after_pipeline(production, text)
    assert result == production["ensure_markdown_formatting"](text)
    assert result.splitlines()[0] == "## 1. الرؤية والأهداف الاستراتيجية"


def _check_environment_keeps_three_substantive_paragraphs(production, eol):
    paragraphs = [
        "تفرض البيئة الهجينة إدارة مترابطة للمخاطر عبر الأنظمة المحلية والخدمات "
        "السحابية، مع ربط كل إجراء بمالك محدد وأدلة تشغيلية قابلة للفحص وفق NCA ECC.",
        "تحتاج البيانات الحساسة إلى تصنيف وضوابط وصول وتشفير وإدارة دورة حياة، "
        "وتوثق الجهة مسؤوليات التطبيق والتحقق من فعاليتها بصورة دورية وفق NCA DCC.",
        "تتطلب الخدمات السحابية توثيق المسؤولية المشتركة وإقامة البيانات وحسابات "
        "الوصول المميز، ثم قياس الالتزام من مصادر مستقلة وأدلة محفوظة وفق NCA CCC.",
    ]
    text = _with_eol("## 3. البيئة التنظيمية والتهديدات\n\n"
                     + "\n\n".join(paragraphs) + "\n", eol)
    count = production["_count_substantive_paragraphs"]
    assert count(text) == 3
    assert count(_after_pipeline(production, text)) == 3


def _check_adjacent_gap_rows_and_their_cells_survive_the_actual_parser(production, eol):
    rows = [
        ["1", "تصنيف البيانات", "تصنيف الأصول الحساسة وفق NCA DCC", "عالٍ", "مفتوح"],
        ["2", "الهوية السحابية", "مراجعة الصلاحيات المميزة وفق NCA CCC", "عالٍ", "مفتوح"],
        ["3", "حوكمة الأمن", "اعتماد السياسات وأدلة المراجعة وفق NCA ECC", "متوسط", "مفتوح"],
    ]
    text = _with_eol(
        "## 4. تحليل الفجوات\n\n"
        "| # | الفجوة | الوصف | الأولوية | الحالة |\n"
        "|---|---|---|---|---|\n"
        + "\n".join("| " + " | ".join(row) + " |" for row in rows) + "\n",
        eol,
    )
    header = re.compile(r"^\|\s*#\s*\|\s*الفجوة\s*\|")
    assert production["_ts_table_rows"](text, header) == rows
    result = _after_pipeline(production, text)
    assert production["_ts_table_rows"](result, header) == rows


def _check_kpi_values_formulas_and_owner_rows_remain_separate(production, eol):
    rows = [
        ["1", "تغطية التصنيف", "95%", "الأصول المصنفة / إجمالي الأصول × 100",
         "حماية البيانات الحساسة وفق NCA DCC", "6 أشهر"],
        ["2", "مراجعة الصلاحيات", "100%", "الحسابات المراجعة / إجمالي الحسابات × 100",
         "ضبط الحسابات السحابية وفق NCA CCC", "3 أشهر"],
    ]
    text = _with_eol(
        "## 6. مؤشرات الأداء الرئيسية\n\n"
        "| # | وصف مؤشر الأداء | القيمة المستهدفة | صيغة الحساب | المبرر | الإطار الزمني |\n"
        "|---|---|---|---|---|---|\n"
        + "\n".join("| " + " | ".join(row) + " |" for row in rows) + "\n\n"
        "| رقم المؤشر | المالك | مصدر البيانات | دورية القياس |\n"
        "|---|---|---|---|\n"
        "| 1 | مسؤول البيانات | سجل التصنيف | شهري |\n"
        "| 2 | مسؤول السحابة | سجل الوصول | شهري |\n",
        eol,
    )
    clean = production["clean_framework_leaks"](text)
    assert clean == text
    result = _after_pipeline(production, text)
    header = re.compile(r"^\|\s*#\s*\|\s*وصف مؤشر الأداء\s*\|")
    # The companion table remains a distinct row group. This assertion concerns
    # the main rows before it, not a replacement for the canonical KPI gate.
    parsed = production["_ts_table_rows"](result.split("| رقم المؤشر", 1)[0], header)
    assert parsed == rows


def _check_pillar_title_does_not_absorb_its_narrative(production, eol):
    narrative = ("تحدد هذه الركيزة المسؤوليات وقرارات الاعتماد وأدلة التنفيذ في البيئة "
                 "الهجينة، وتربط كل مبادرة بمالك ومخرج قابل للتحقق ضمن مراجعات NCA ECC.")
    text = _with_eol(
        "## 2. الركائز الاستراتيجية\n\n"
        "### الركيزة 1: حوكمة الأمن السيبراني ونموذج التشغيل\n\n"
        + narrative + "\n\n"
        "| # | المبادرة | الوصف | المخرج المتوقع |\n"
        "|---|---|---|---|\n"
        "| 1 | اعتماد المسؤوليات | توثيق أدوار التطبيق والمراجعة | مصفوفة مسؤوليات معتمدة |\n",
        eol,
    )
    pillars = production["_extract_existing_pillars"](_after_pipeline(production, text))
    assert len(pillars) == 1
    title, body = pillars[0]
    assert title == "الركيزة 1: حوكمة الأمن السيبراني ونموذج التشغيل"
    assert narrative in body
    assert production["_count_substantive_paragraphs"](body) == 1


def _check_guide_ids_actions_evidence_and_trace_boundaries_are_preserved(production, eol):
    text = _with_eol(
        "## 4. تحليل الفجوات\n\n"
        "#### دليل تنفيذ الفجوة رقم 2: الهوية السحابية\n\n"
        "تعالج هذه الخطوات مراجعة الحسابات المميزة وفق NCA CCC.\n\n"
        "<!-- trace:gap=2|framework=NCA CCC -->\n"
        "| الخطوة | الإجراء | المسؤول | دليل الإثبات |\n"
        "|---|---|---|---|\n"
        "| 1 | حصر الحسابات | مسؤول السحابة | سجل حسابات مؤرخ |\n"
        "| 2 | اعتماد المراجعة | مالك الخدمة | محضر اعتماد |\n\n"
        "#### دليل تنفيذ الفجوة رقم 3: حوكمة الأمن\n\n"
        "تربط المراجعة السياسات والأدلة المحددة في NCA ECC بمالك الاعتماد.\n",
        eol,
    )
    assert production["clean_framework_leaks"](text) == text
    assert _after_pipeline(production, text) == production["ensure_markdown_formatting"](text)


def _check_removing_an_unselected_framework_never_eats_next_line_numbers(production, eol):
    text = _with_eol(
        "NCA ECC, NCA DCC and NCA CCC\n\n"
        "ISO 27001\n\n"
        "2. مراجعة المالك والأدلة\n\n"
        "SAMA CSF\ncontrols remain a separate line\n",
        eol,
    )
    clean = production["clean_framework_leaks"](text)
    assert "ISO 27001" not in clean and "SAMA CSF" not in clean
    assert "NCA ECC, NCA DCC and NCA CCC" in clean
    assert "2. مراجعة المالك والأدلة" in clean.splitlines()
    assert "controls remain a separate line" in clean.splitlines()
    assert clean.count(eol) == text.count(eol)


def _check_empty_cells_are_not_filled_or_merged_with_the_next_row(production, eol):
    text = _with_eol("| # | Owner | Evidence |\n|---|---|---|\n"
                     "| 1 |   | proof-one |\n| 2 | owner-two | proof-two |\n", eol)
    clean = production["clean_framework_leaks"](text)
    rows = production["_ts_table_rows"](clean, re.compile(r"^\|\s*#\s*\|"))
    assert rows == [["1", "", "proof-one"], ["2", "owner-two", "proof-two"]]
    assert clean.count(eol) == text.count(eol)


def _check_same_line_leaks_still_disappear_and_horizontal_cleanup_still_runs(production):
    clean = production["clean_framework_leaks"](
        "NCA ECC, NCA DCC and NCA CCC. per ISO 27001 controls. "
        "SAMA CSF requirements. Keep  value () , , | \t |."
    )
    assert "ISO 27001" not in clean and "SAMA CSF" not in clean
    assert "NCA ECC, NCA DCC and NCA CCC" in clean
    assert "Keep value" in clean and "()" not in clean and "| |" in clean
    assert production["clean_framework_leaks"](clean) == clean


def _check_framework_token_inside_an_identifier_is_not_deleted(production):
    text = "CISO IAM CISA NCA ECC NCA DCC NCA CCC"
    assert production["clean_framework_leaks"](text) == text


class TestFrameworkCleanupBoundaries(unittest.TestCase):
    """Exercise each newline convention as its own reported test."""


def _install_cases():
    for name, check in tuple(globals().items()):
        if not name.startswith("_check_"):
            continue
        test_name = "test_" + name[len("_check_"):]
        if check.__code__.co_argcount == 2:
            for suffix, eol in (("lf", "\n"), ("crlf", "\r\n")):
                def run(self, fn=check, ending=eol):
                    fn(production(), ending)
                setattr(TestFrameworkCleanupBoundaries, test_name + "_" + suffix, run)
        else:
            def run(self, fn=check):
                fn(production())
            setattr(TestFrameworkCleanupBoundaries, test_name, run)


_install_cases()

if __name__ == "__main__":
    unittest.main()
