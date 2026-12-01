"""PR146: selected cloud controls survive the real saved-artifact lifecycle.

Only the provider and database connection boundary are isolated. Compilation,
freezing, JSON persistence, the database loader, and all three renderers are the
application implementations, so a late catalog rewrite cannot pass this suite.
"""

from __future__ import annotations

import copy
from collections import Counter
from io import BytesIO
import inspect
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import unicodedata

import pytest
import fitz
from bidi.algorithm import get_display
from docx import Document


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_DB_DIR = tempfile.TemporaryDirectory(prefix="mizan-pr146-acceptance-")
os.environ.setdefault("PYTHON_DOTENV_DISABLED", "1")
os.environ.setdefault("ADMIN_PASSWORD", "test-admin-password")
os.environ.setdefault("SECRET_KEY", "test-secret-key")
os.environ.setdefault("DATABASE_URL", "sqlite:///" + str(Path(_DB_DIR.name) / "app.db"))
os.environ.setdefault("OPENAI_API_KEY", "")
os.environ.setdefault("ANTHROPIC_API_KEY", "")
os.environ.setdefault("GOOGLE_API_KEY", "")
os.environ.setdefault("REL2_SKIP_EXPORT_EVIDENCE", "1")

import app as application  # noqa: E402
from release_engine_v3.canonical_document import clear_artifact_registry  # noqa: E402
from release_engine_v3.evidence.docx_text_extractor import extract_docx_visible_text  # noqa: E402
from release_engine_v3.evidence.pdf_text_extractor import extract_pdf_visible_text  # noqa: E402
from release_engine_v3.orchestrator import clear_rel3_caches  # noqa: E402
from release_engine_v3.rel32_compiler import (  # noqa: E402
    PROVIDER_SECTION_SCHEMAS, _canonicalize_provider_tables,
)
from release_engine_v3.rel32_table_schema_binding import (  # noqa: E402
    REL32_TABLE_SCHEMAS, schema_header_labels,
)
from release_engine_v3.rel31_authority import (  # noqa: E402
    clear_rel3_route_artifact_hashes,
    rel3_export_authoritative,
)
from release_engine_v3.rel32_frozen_artifact_persist import (  # noqa: E402
    build_persist_blob_from_generation_art,
    clear_rel32_db_load_diag,
    REL32_FROZEN_DB_KEY,
)
from release_engine_v3.rel32_frozen_export_lock import clear_rel32_frozen_export_lock  # noqa: E402
from tests.fixtures.pr146_provider_strategy import (  # noqa: E402
    PROVIDER_MARKER,
    SELECTED_FRAMEWORKS,
    provider_sections,
)


CANONICAL_FRAMEWORKS = ["nca_ecc", "nca_dcc", "nca_ccc"]
OPERATIONAL_SECTIONS = ("pillars", "gaps", "roadmap", "kpis")


def _clear_saved_artifact_caches():
    clear_rel3_caches()
    clear_rel3_route_artifact_hashes()
    clear_rel32_frozen_export_lock()
    clear_rel32_db_load_diag()
    clear_artifact_registry()


def _cloud_rows(markdown):
    return [
        line for line in str(markdown or "").splitlines()
        if line.lstrip().startswith("|")
        and re.search(r"\bCCC\b|السحاب|السحابة|cloud", line, re.I)
    ]


def _expected_roadmap_rows(markdown):
    _, parsed, errors = _canonicalize_provider_tables(markdown, "roadmap", lang="ar")
    assert not errors, errors
    keys = ("phase", "period", "initiative", "owner", "deliverable", "framework")
    return [[row[key] for key in keys] for _, row in parsed]


def _pdf_logical_cell(value):
    # PyMuPDF table extraction returns positioned Arabic glyphs in visual
    # order. Reorder each physical line before expanding presentation-form
    # ligatures; doing NFKC first would reverse the letters inside lam-alef.
    raw = str(value or "")
    decoded = []
    for line in raw.splitlines():
        if re.search(r"[\u0600-\u06ff\ufb50-\ufdff\ufe70-\ufeff]", line):
            # Threshold glyphs are painted in conventional LTR order. Keep
            # their actual comparator; an inverse bidi pass must not turn a
            # correctly painted ≤ into ≥ (or hide an incorrect comparator).
            line = re.sub(r'(?:<=|>=|[<>≤≥])\s*[+\-]?\d+(?:[.,]\d+)*(?:\s*%)?',
                          lambda match: '\u202a' + match[0] + '\u202c', line)
            line = get_display(line, base_dir='R')
        decoded.append(line)
    raw = ' '.join(decoded)
    return unicodedata.normalize("NFKC", raw)


def _pdf_cell_key(value):
    # Shaping omits Arabic vowel marks, and PDF wrapping adds whitespace.
    # Keep all actual letters, words, numbers and punctuation in their order.
    value = unicodedata.normalize("NFKC", str(value or ""))
    return "".join(character for character in value
                   if not character.isspace()
                   and unicodedata.category(character) not in ("Mn", "Cf"))


def _actual_pdf_provider_tables(pdf_bytes, schemas):
    header_schemas = {
        tuple(_pdf_cell_key(value) for value in schema_header_labels(schema, 'ar')): schema
        for schema in schemas
    }
    extracted = {schema: [] for schema in schemas}
    # These are bordered tables: inspect their actual vector grid. PyMuPDF 2.x
    # otherwise gates line candidates through layout analysis, which can drop
    # a valid header-plus-one-row continuation at the top of a page.
    # Page.find_tables is a **kwargs wrapper in 2.x; inspect its implementation
    # to retain compatibility with 1.x, where use_layout is not available.
    finder_options = {'strategy': 'lines'}
    if 'use_layout' in inspect.signature(fitz.table.find_tables).parameters:
        finder_options['use_layout'] = False
    with fitz.open(stream=pdf_bytes, filetype='pdf') as pdf:
        for page in pdf:
            for table in page.find_tables(**finder_options).tables:
                rows = table.extract()
                if not rows:
                    continue
                schema = header_schemas.get(tuple(
                    _pdf_cell_key(_pdf_logical_cell(value)) for value in rows[0]))
                if schema:
                    extracted[schema].extend([[_pdf_logical_cell(value) for value in row]
                                              for row in rows[1:]])
    return extracted


def _assert_actual_roadmap_cells(routes, source_roadmap, pdf_rows):
    expected = _expected_roadmap_rows(source_roadmap)
    headers = schema_header_labels("roadmap", "ar")
    # Compare the actual Word table, not a pre-export model or occurrences
    # elsewhere in the document. Long owners, outputs and CCC associations
    # must survive in the exact corresponding roadmap cells.
    word = Document(BytesIO(routes["docx"].docx_bytes))
    word_tables = [table for table in word.tables
                   if [cell.text for cell in table.rows[0].cells] == headers]
    assert len(word_tables) == 1
    word_rows = [[cell.text for cell in row.cells]
                 for row in word_tables[0].rows[1:]]
    assert word_rows == expected

    # Locate the visible PDF table by its rendered header and geometry. This
    # catches truncation, swapped phases, missing cells, and reversed wrapping
    # order even if all provider words occur elsewhere in the PDF.
    assert len(pdf_rows) == len(expected)
    for row_number, (actual_row, expected_row) in enumerate(zip(pdf_rows, expected), 1):
        assert len(actual_row) == len(expected_row)
        for column, (actual, wanted) in enumerate(zip(actual_row, expected_row), 1):
            assert _pdf_cell_key(actual) == _pdf_cell_key(wanted), {
                "row": row_number, "column": column,
                "actual": actual, "expected": wanted,
            }


def _expected_provider_tables(sections):
    schemas = {**PROVIDER_SECTION_SCHEMAS,
               'gap_actions': 'gap_action', 'trace_gaps': 'trace_fw_gap'}
    expected = {}
    for section, schema in schemas.items():
        source_section = {'gap_actions': 'gaps', 'trace_gaps': 'traceability'}.get(section, section)
        _, parsed, errors = _canonicalize_provider_tables(sections[source_section], schema, lang='ar')
        assert not errors and parsed, (schema, errors)
        keys = [column['key'] for column in REL32_TABLE_SCHEMAS[schema]['columns']]
        expected[schema] = [[row[key] for key in keys] for _, row in parsed]
    expected['kpi_formula'] = [[row[index] for index in (0, 1, 4, 5)]
                               for row in expected['kpi_main']]
    return expected


def _assert_actual_provider_tables(routes, sections):
    expected_tables = _expected_provider_tables(sections)
    document = Document(BytesIO(routes['docx'].docx_bytes))
    for schema, wanted in expected_tables.items():
        header = schema_header_labels(schema, 'ar')
        actual = [[cell.text for cell in row.cells]
                  for table in document.tables
                  if [cell.text for cell in table.rows[0].cells] == header
                  for row in table.rows[1:]]
        assert actual == wanted, schema
    pdf_tables = _actual_pdf_provider_tables(routes['pdf'].pdf_bytes, expected_tables)
    for schema, wanted in expected_tables.items():
        actual = pdf_tables[schema]
        assert len(actual) == len(wanted), (schema, len(actual), len(wanted))
        for row_number, (actual_row, wanted_row) in enumerate(zip(actual, wanted), 1):
            assert len(actual_row) == len(wanted_row), (schema, row_number)
            for column, (value, source) in enumerate(zip(actual_row, wanted_row), 1):
                # Mixed math and bidi punctuation can reorder within a PDF
                # extraction, but no source character may disappear or move
                # into another cell. Roadmap below additionally checks order.
                assert Counter(_pdf_cell_key(value)) == Counter(_pdf_cell_key(source)), {
                    'schema': schema, 'row': row_number, 'column': column,
                    'actual': value, 'expected': source,
                }
    _assert_actual_roadmap_cells(routes, sections['roadmap'], pdf_tables['roadmap'])


def _build(sections, *, read_only=False, metadata=None):
    return application._build_cyber_final_strategy_artifact(
        application._prcy65_rebuild_content_from_sections(sections, None),
        sections=copy.deepcopy(sections),
        metadata=metadata or {
            "domain": "cyber", "requested_frameworks": list(SELECTED_FRAMEWORKS),
        },
        selected_frameworks=list(SELECTED_FRAMEWORKS),
        lang="ar", domain="cyber", output_type="generation",
        task_id="pr146-final-artifact-acceptance",
        request_context={"route_name": "generation"},
        read_only=read_only, generation_mode="consulting",
        doc_subtype="technical",
    )


@pytest.fixture(autouse=True)
def _isolated_provider(monkeypatch):
    _clear_saved_artifact_caches()

    def no_live_provider(*args, **kwargs):
        raise RuntimeError("The PR146 acceptance fixture never calls a live provider")

    monkeypatch.setattr(application, "generate_ai_content", no_live_provider)
    yield
    _clear_saved_artifact_caches()


def test_provider_ccc_rows_survive_final_builder_database_reopen_and_exports(monkeypatch, tmp_path):
    sections = provider_sections("ar")
    artifact = _build(sections)
    assert artifact.get("sealed"), artifact.get("blocking_errors")
    assert not artifact.get("blocking_errors"), artifact.get("blocking_errors")
    assert artifact["contract_meta"]["requested_frameworks"] == CANONICAL_FRAMEWORKS
    for section in OPERATIONAL_SECTIONS:
        assert _cloud_rows(artifact["sections"][section]), section
        assert any(PROVIDER_MARKER in row for row in _cloud_rows(artifact["sections"][section])), section

    persisted = build_persist_blob_from_generation_art(artifact)
    assert persisted and persisted["frozen_artifact_complete"]
    assert persisted["artifact"]["final_markdown_view"] == artifact["final_markdown"]
    content_json = dict(artifact["content_json"])
    content_json[REL32_FROZEN_DB_KEY] = persisted
    # Deliberately use the existing content_json column, not an invented
    # frameworks column. A real SQLite round trip prevents shared dicts from
    # hiding missing persisted request context.
    db = tmp_path / "saved_strategy.db"
    with sqlite3.connect(db) as connection:
        connection.execute(
            "CREATE TABLE strategies (id INTEGER PRIMARY KEY, user_id INTEGER, "
            "content TEXT, content_json TEXT, sections_json TEXT, language TEXT, domain TEXT)"
        )
        connection.execute(
            "INSERT INTO strategies VALUES (?, ?, ?, ?, ?, ?, ?)",
            (14601, 67, artifact["final_markdown"],
             json.dumps(content_json, ensure_ascii=False),
             json.dumps(artifact["sections"], ensure_ascii=False), "ar", "cyber"),
        )

    def connect():
        connection = sqlite3.connect(db)
        connection.row_factory = sqlite3.Row
        return connection

    monkeypatch.setattr(application, "get_db_direct", connect)
    _clear_saved_artifact_caches()
    reopened = application._rel3_load_artifact_from_db_for_export("14601", user_id=67)
    assert reopened["_rel32_artifact_loaded_from"] == "db_complete_artifact"
    assert reopened["contract_meta"]["requested_frameworks"] == CANONICAL_FRAMEWORKS
    assert reopened["rel3_canonical_hash"] == artifact["rel3_canonical_hash"]
    assert reopened["final_markdown"] == artifact["final_markdown"]
    for section in OPERATIONAL_SECTIONS:
        assert _cloud_rows(reopened["sections"][section]), section
        assert any(PROVIDER_MARKER in row for row in _cloud_rows(reopened["sections"][section])), section

    # Exercise the async completion proof with the same stored bytes and
    # framework metadata. A canonical semantic hash is not interchangeable
    # with the SHA of the rendered Markdown.
    readonly = application._build_cyber_final_strategy_artifact(
        reopened["final_markdown"], sections=reopened["sections"],
        metadata=json.loads(json.dumps(content_json)),
        selected_frameworks=CANONICAL_FRAMEWORKS,
        domain="cyber", lang="ar", output_type="task_completed_success",
        read_only=True,
    )
    contract = application._prcy80_export_contract_adapter(readonly)
    completed, blocker, proof = application._prcy43_task_completed_guard(
        contract, "pr146-final-artifact-acceptance", 14601, 67, "cyber",
    )
    assert completed, {"blocker": blocker, "errors": proof.get("blocking_errors")}
    assert proof["guard_passed"]

    backend = application._rel31_backend_callables()
    backend["_rel32_export_user_id"] = 67
    import professional_strategy_render as renderer
    original_fallbacks = renderer.compute_pdf_export_layout_fallbacks

    def legacy_compact_fallback(model, lang='ar'):
        fallbacks = original_fallbacks(model, lang)
        if (model or {}).get('_frozen_provider_roadmap_rows'):
            # This historical fallback dropped descriptions and assumed a
            # leading numbered column. Accepted provider tables must keep
            # their full schema even when that legacy fallback is selected.
            fallbacks['pillar_initiatives'] = 'compact_3col'
        return fallbacks

    monkeypatch.setattr(renderer, 'compute_pdf_export_layout_fallbacks', legacy_compact_fallback)
    routes = {}
    for route in ("preview", "docx", "pdf"):
        export, evidence = rel3_export_authoritative(
            route, reopened, backend=backend,
            flags={"rel3": True, "rel31": True, "rel32": True},
            export_kwargs={
                "filename": "pr146-provider-strategy.docx", "lang": "ar", "domain": "cyber",
                "selected_frameworks": list(SELECTED_FRAMEWORKS),
            },
        )
        assert evidence.export_return_allowed, (route, evidence.blocking_errors)
        assert not evidence.blocking_errors, (route, evidence.blocking_errors)
        assert export.canonical_hash == artifact["rel3_canonical_hash"], route
        routes[route] = export
    assert len({result.render_tree_hash for result in routes.values()}) == 1

    visible = {
        "preview": routes["preview"].preview_text or routes["preview"].preview_html,
        "docx": extract_docx_visible_text(routes["docx"].docx_bytes),
        "pdf": extract_pdf_visible_text(routes["pdf"].pdf_bytes),
    }
    (tmp_path / "provider-strategy.docx").write_bytes(routes["docx"].docx_bytes)
    (tmp_path / "provider-strategy.pdf").write_bytes(routes["pdf"].pdf_bytes)
    (tmp_path / "provider-strategy-pdf-text.txt").write_text(visible["pdf"], encoding="utf-8")
    assert routes["docx"].docx_bytes.startswith(b"PK")
    assert routes["pdf"].pdf_bytes.startswith(b"%PDF")
    _assert_actual_provider_tables(routes, persisted['artifact']['legacy_sections'])
    for route, text in visible.items():
        assert "CCC" in text, route
        assert re.search(r"IAM|PAM", text), route
        if route == "pdf":
            # PDF extraction may emit the RTL Arabic/number boundary in visual
            # order. Require the complete marker in either legitimate ordering;
            # separate occurrences of its word and number are insufficient.
            normalized = re.sub(
                r"[\s\u200e\u200f\u202a-\u202e\u2066-\u2069]", "",
                unicodedata.normalize("NFKC", text),
            )
            assert PROVIDER_MARKER in normalized or "73-غيم" in normalized, route
        else:
            assert PROVIDER_MARKER in text, route


@pytest.mark.parametrize("missing_section", ("roadmap", "kpis"))
def test_seal_and_narrative_do_not_hide_missing_final_cloud_rows(missing_section):
    sections = provider_sections("ar")
    sections[missing_section] = "\n".join(
        line for line in sections[missing_section].splitlines()
        if line not in _cloud_rows(sections[missing_section])
    )
    # A stored seal must not override the missing semantic proof, even when
    # the environment paragraph still names all three requested frameworks.
    artifact = _build(sections, read_only=True, metadata={
        "domain": "cyber", "sealed": True, "quality_gate_passed": True,
        "requested_frameworks": list(SELECTED_FRAMEWORKS),
        "selected_frameworks": ["NCA ECC", "NCA DCC"],
    })
    assert not artifact.get("sealed")
    assert any("selected_framework_coverage_missing:CCC:" in blocker
               for blocker in artifact.get("blocking_errors", []))
    assert artifact["contract_meta"]["requested_frameworks"] == CANONICAL_FRAMEWORKS
