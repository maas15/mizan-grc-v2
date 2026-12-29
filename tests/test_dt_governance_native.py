"""Native DT governance content must survive real exports and fail closed.

The fixture is synthetic QA input. It is never a production text fallback.
Set MIZAN_GOVERNANCE_APP_ROOT to test the same assertions against another
checkout. MIZAN_GOVERNANCE_EVIDENCE_DIR retains each case in a unique folder.
No positive renderer or exporter is substituted by this module.
"""

from copy import deepcopy
from functools import wraps
from hashlib import sha256
from html.parser import HTMLParser
from io import BytesIO
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid
from unittest.mock import Mock

import pytest


FIXTURE_PATH = Path(__file__).parent / "fixtures" / "rel33_dt_governance_model_ar.json"
SECTION_KEYS = ("roles", "committees", "escalation", "raci")
FLAGS = {"rel3": True, "rel31": True, "rel32": True}
# Independent expectations: do not derive these from renderer output or its
# section/table parser. A lost section or changed RACI assignment must fail.
EXPECTED_MARKERS = (
    "DTGROLE01", "DTGROLE02", "DTGCOMM01", "DTGESC01", "DTGRACI01", "DTGRACI02",
)
EXPECTED_RACI_HEADER = (
    "المعرّف", "النشاط", "مدير التحول الرقمي", "مالك الخدمة", "فريق المنصات", "مكتب البيانات",
)
EXPECTED_RACI_ROWS = (
    ("DTGRACI01", "اعتماد إطلاق الخدمة", "A", "R", "C", "I"),
    ("DTGRACI02", "معالجة تعثر التكامل", "I", "A", "R", "C"),
)
EXPECTED_ROLES = ("مدير التحول الرقمي", "مالك الخدمة", "لجنة التحول الرقمي")
EXPECTED_SECTION_HEADINGS = (
    "الأدوار والمسؤوليات", "اللجان وصلاحياتها", "مسارات التصعيد", "مصفوفة المسؤوليات RACI",
)
EXPECTED_NATIVE_TABLE_HEADERS = (
    ("المعرّف", "الدور", "المسؤولية"),
    ("المعرّف", "اللجنة", "القرار", "دورية الاجتماع"),
    ("المعرّف", "الحالة", "المسؤول عن التصعيد", "جهة القرار", "المهلة"),
    EXPECTED_RACI_HEADER,
)
EXPORT_KWARGS = {
    "filename": "dt-governance-native.docx",
    "lang": "ar",
    "domain": "dt",
    "document_type": "governance_model",
    "doc_type": "نموذج الحوكمة",
    "org_name": "جهة اختبار حوكمة التحول الرقمي",
    "selected_frameworks": [],
}


class _VisibleHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


class _PreviewTables(HTMLParser):
    """Read actual HTML table boundaries independently of the renderer."""

    def __init__(self):
        super().__init__()
        self.tables = []
        self.errors = []
        self._table = None
        self._row = None
        self._cell = None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            if self._table is not None:
                self.errors.append("nested_table")
            self._table = []
            self.tables.append(self._table)
        elif tag == "tr":
            if self._table is None or self._row is not None:
                self.errors.append("row_boundary")
            self._row = []
            if self._table is not None:
                self._table.append(self._row)
        elif tag in ("td", "th"):
            if self._row is None or self._cell is not None:
                self.errors.append("cell_boundary")
            self._cell = []
        elif tag == "br" and self._cell is not None:
            self._cell.append("\n")

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)

    def handle_endtag(self, tag):
        if tag in ("td", "th"):
            if self._cell is None or self._row is None:
                self.errors.append("cell_close_boundary")
            else:
                self._row.append(_cell_text("".join(self._cell)))
            self._cell = None
        elif tag == "tr":
            if self._cell is not None or self._row is None:
                self.errors.append("row_close_boundary")
            self._row = None
        elif tag == "table":
            if self._row is not None or self._table is None:
                self.errors.append("table_close_boundary")
            self._table = None

    def finish(self):
        self.close()
        if any(value is not None for value in (self._table, self._row, self._cell)):
            self.errors.append("unclosed_table_structure")
        return [[tuple(row) for row in table] for table in self.tables]


def _visible_html(value):
    parser = _VisibleHTML()
    parser.feed(value)
    return "\n".join(parser.parts)


def _cell_text(value):
    # Ignore only layout controls and whitespace, not Arabic letters/marks,
    # role names, punctuation, identifiers, or responsibility assignments.
    bidi_controls = "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
    return " ".join(value.translate(str.maketrans("", "", bidi_controls)).split())


@pytest.fixture(scope="module")
def production_app(tmp_path_factory):
    root = Path(os.environ.get(
        "MIZAN_GOVERNANCE_APP_ROOT", str(Path(__file__).resolve().parents[1])
    )).resolve()
    assert (root / "app.py").is_file(), f"Missing application: {root}"
    # A baseline comparison must never silently reuse candidate modules.
    for name in ("app", "release_engine_v3", "release_engine"):
        loaded = sys.modules.get(name)
        filename = getattr(loaded, "__file__", None)
        if filename:
            assert Path(filename).resolve().is_relative_to(root), (name, filename, root)
    environment = pytest.MonkeyPatch()
    isolated = tmp_path_factory.mktemp("dt-governance-app")
    defaults = {
        "DATABASE_PATH": str(isolated / "app.db"),
        "DATABASE_URL": "sqlite:///" + str(isolated / "app.db"),
        "SECRET_KEY": "dt-governance-synthetic-qa-key",
        "ADMIN_PASSWORD": "dt-governance-synthetic-qa-password",
        "OPENAI_API_KEY": "",
    }
    for key, value in defaults.items():
        if key not in os.environ:
            environment.setenv(key, value)
    environment.syspath_prepend(str(root))
    try:
        # Import failures are failures, not skipped coverage.
        module = importlib.import_module("app")
        assert Path(module.__file__).resolve() == root / "app.py"
        yield module
    finally:
        environment.undo()


@pytest.fixture
def native_sections():
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["provenance"] == "synthetic_qa"
    assert (fixture["domain"], fixture["document_type"], fixture["lang"]) == (
        "dt", "governance_model", "ar"
    )
    assert tuple(fixture["sections"]) == SECTION_KEYS
    return deepcopy(fixture["sections"])


@pytest.fixture
def evidence_dir(tmp_path, request):
    configured = os.environ.get("MIZAN_GOVERNANCE_EVIDENCE_DIR")
    if configured:
        base = Path(configured)
        base.mkdir(parents=True, exist_ok=True)
        # Preserve earlier results, including development failures.
        target = Path(tempfile.mkdtemp(prefix=request.node.name + "--", dir=base))
    else:
        target = tmp_path
    print("governance_evidence_directory=" + str(target))
    return target


def _fresh_backend(production_app):
    from release_engine_v3.rel33_quality_matrix import _reset_export_state

    _reset_export_state()
    backend = dict(production_app._rel31_backend_callables())
    backend.update(flags=dict(FLAGS), domain="dt", lang="ar", document_type="governance_model")
    return backend


def _artifact(sections):
    return {
        "strategy_id": "qa-dt-governance-" + uuid.uuid4().hex,
        "domain": "dt",
        "language": "ar",
        "document_type": "governance_model",
        "artifact_type": "governance_model",
        "sections": deepcopy(sections),
        "final_markdown": "\n\n".join(
            sections[key].strip() for key in SECTION_KEYS if key in sections
        ),
        "contract_meta": {
            "lang": "ar", "domain": "dt", "document_type": "governance_model",
        },
    }


def _summarize_export(result, evidence):
    return {
        "export_return_allowed": getattr(evidence, "export_return_allowed", None),
        "evidence_passed": getattr(evidence, "evidence_passed", None),
        "result_blockers": list(getattr(result, "blocking_errors", None) or []),
        "evidence_blockers": list(getattr(evidence, "blocking_errors", None) or []),
        "canonical_hash": getattr(result, "canonical_hash", ""),
        "render_tree_hash": getattr(result, "render_tree_hash", ""),
        "docx_bytes": len(getattr(result, "docx_bytes", b"") or b""),
        "pdf_bytes": len(getattr(result, "pdf_bytes", b"") or b""),
        "returned_bytes_sha256": getattr(result, "returned_bytes_sha256", ""),
    }


def _save_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n",
                    encoding="utf-8")


def _block_writers(backend, calls):
    def forbidden(name):
        def invoke(*_args, **_kwargs):
            calls.append(name)
            raise AssertionError("Incomplete governance input reached writer: " + name)
        return invoke

    for name in ("build_docx_bytes", "build_pdf_bytes"):
        backend[name] = forbidden(name)


def _assert_refusal(exports, missing_key, writer_calls):
    expected = "rel33_section_missing:" + missing_key
    assert writer_calls == [], writer_calls
    for route, (result, evidence) in exports.items():
        errors = (list(getattr(result, "blocking_errors", None) or [])
                  + list(getattr(evidence, "blocking_errors", None) or []))
        assert getattr(evidence, "export_return_allowed", None) is False, (route, errors)
        assert any(expected in str(error) for error in errors), (route, errors)
        assert not getattr(result, "docx_bytes", None), route
        assert not getattr(result, "pdf_bytes", None), route
        assert not getattr(result, "bytes_data", None), route


def test_native_governance_survives_actual_preview_docx_pdf(
        production_app, native_sections, monkeypatch, evidence_dir):
    from docx import Document
    import fitz
    from release_engine_v3 import rel32_compiler
    from release_engine_v3.rel31_authority import (
        apply_rel31_authoritative_contract, rel3_export_authoritative,
    )

    backend = _fresh_backend(production_app)
    compiler = Mock(wraps=rel32_compiler.compile_canonical_strategy_document)
    monkeypatch.setattr(rel32_compiler, "compile_canonical_strategy_document", compiler)
    writer_calls = {"build_docx_bytes": 0, "build_pdf_bytes": 0}
    for name in writer_calls:
        original = backend[name]

        def make_observer(writer_name, writer):
            @wraps(writer)
            def observe(*args, **kwargs):
                writer_calls[writer_name] += 1
                return writer(*args, **kwargs)
            return observe

        backend[name] = make_observer(name, original)

    source = _artifact(native_sections)
    contracted = None
    exports = {}
    trace = {"source": source, "writer_calls": writer_calls, "routes": {}}
    try:
        contracted = apply_rel31_authoritative_contract(
            source, backend=backend, flags=dict(FLAGS)
        )
        trace["contracted_artifact"] = contracted
        for route in ("preview", "docx", "pdf"):
            result, evidence = rel3_export_authoritative(
                route, contracted, backend=backend, flags=dict(FLAGS),
                export_kwargs=dict(EXPORT_KWARGS),
            )
            exports[route] = (result, evidence)
            trace["routes"][route] = _summarize_export(result, evidence)
            if route == "preview":
                (evidence_dir / "preview.html").write_text(
                    result.preview_html or "", encoding="utf-8"
                )
                (evidence_dir / "preview.txt").write_text(
                    result.preview_text or "", encoding="utf-8"
                )
            else:
                data = getattr(result, route + "_bytes", b"") or b""
                if data:
                    (evidence_dir / ("governance." + route)).write_bytes(data)

        contract = contracted.get("rel31_generation_contract") or {}
        assert contract.get("generation_save_allowed") is True, contract
        frozen = contracted.get("rel3_artifact") or {}
        assert frozen.get("document_type") == "governance_model", frozen
        assert set(frozen.get("canonical_sections") or {}) == set(SECTION_KEYS), frozen
        assert compiler.call_count == 0, compiler.call_args_list
        canonical_text = json.dumps(frozen.get("canonical_sections"), ensure_ascii=False)
        for marker in EXPECTED_MARKERS:
            assert marker in canonical_text, marker

        for route, (result, evidence) in exports.items():
            assert evidence.export_return_allowed is True, (route, evidence.blocking_errors)
            assert not result.blocking_errors, (route, result.blocking_errors)
        preview = exports["preview"][0]
        assert preview.preview_html
        preview_text = _visible_html(preview.preview_html)
        for value in EXPECTED_MARKERS + EXPECTED_ROLES + EXPECTED_SECTION_HEADINGS:
            assert value in preview_text, ("preview", value)
        html_tables = _PreviewTables()
        html_tables.feed(preview.preview_html)
        preview_tables = html_tables.finish()
        _save_json(evidence_dir / "preview-tables.json", preview_tables)
        assert not html_tables.errors, html_tables.errors
        assert len(preview_tables) == 4, preview_tables
        for expected_header, actual_table in zip(EXPECTED_NATIVE_TABLE_HEADERS, preview_tables):
            assert actual_table and actual_table[0] == expected_header, (expected_header, actual_table)
        # A header-only table followed by a separate data table is a visible
        # defect even when all text tokens are somewhere in the preview.
        assert preview_tables[-1] == [EXPECTED_RACI_HEADER, *EXPECTED_RACI_ROWS], preview_tables[-1]

        docx_bytes = exports["docx"][0].docx_bytes
        pdf_bytes = exports["pdf"][0].pdf_bytes
        assert docx_bytes.startswith(b"PK")
        assert pdf_bytes.startswith(b"%PDF")
        assert all(count >= 1 for count in writer_calls.values()), writer_calls
        for route, data in (("docx", docx_bytes), ("pdf", pdf_bytes)):
            exported = exports[route][0]
            assert exported.returned_bytes_sha256 == sha256(data).hexdigest()
            assert exported.evidence_bytes_sha256 == sha256(data).hexdigest()

        document = Document(BytesIO(docx_bytes))
        tables = [
            [tuple(_cell_text(cell.text) for cell in row.cells) for row in table.rows]
            for table in document.tables
        ]
        docx_text = "\n".join(
            [paragraph.text for paragraph in document.paragraphs]
            + [" | ".join(row) for table in tables for row in table]
        )
        (evidence_dir / "docx-visible.txt").write_text(docx_text, encoding="utf-8")
        _save_json(evidence_dir / "docx-tables.json", tables)
        for value in EXPECTED_MARKERS + EXPECTED_ROLES:
            assert value in docx_text, ("docx", value)
        raci_tables = [table for table in tables if any("DTGRACI01" in row for row in table)]
        assert len(raci_tables) == 1, raci_tables
        raci = raci_tables[0]
        assert EXPECTED_RACI_HEADER in raci, raci
        for expected_row in EXPECTED_RACI_ROWS:
            assert expected_row in raci, (expected_row, raci)

        with fitz.open(stream=pdf_bytes, filetype="pdf") as pdf:
            assert pdf.page_count > 0
            trace["pdf_page_count"] = pdf.page_count
            pdf_text = "\n".join(page.get_text("text") for page in pdf)
        (evidence_dir / "pdf-visible.txt").write_text(pdf_text, encoding="utf-8")
        for marker in EXPECTED_MARKERS:
            assert marker in pdf_text, ("pdf", marker)
    finally:
        trace["strategy_compiler_calls"] = compiler.call_count
        _save_json(evidence_dir / "observations.json", trace)


@pytest.mark.parametrize("missing_key", SECTION_KEYS)
@pytest.mark.parametrize("mutation", ("absent", "blank"))
def test_incomplete_governance_contract_refuses_before_writers(
        production_app, native_sections, evidence_dir, missing_key, mutation):
    from release_engine_v3.rel31_authority import (
        apply_rel31_authoritative_contract, rel3_export_authoritative,
    )

    if mutation == "absent":
        native_sections.pop(missing_key)
    else:
        native_sections[missing_key] = "  \n\t"
    backend = _fresh_backend(production_app)
    writer_calls = []
    _block_writers(backend, writer_calls)
    source = _artifact(native_sections)
    trace = {"source": source, "writer_calls": writer_calls, "routes": {}}
    exports = {}
    try:
        contracted = apply_rel31_authoritative_contract(
            source, backend=backend, flags=dict(FLAGS)
        )
        trace["contracted_artifact"] = contracted
        for route in ("docx", "pdf"):
            result, evidence = rel3_export_authoritative(
                route, contracted, backend=backend, flags=dict(FLAGS),
                export_kwargs=dict(EXPORT_KWARGS),
            )
            exports[route] = (result, evidence)
            trace["routes"][route] = _summarize_export(result, evidence)
        contract = contracted.get("rel31_generation_contract") or {}
        expected = "rel33_section_missing:" + missing_key
        assert contract.get("generation_save_allowed") is False, contract
        assert any(expected in str(error) for error in contract.get("blocking_errors", [])), contract
        assert not str((contracted.get("sections") or {}).get(missing_key) or "").strip()
        _assert_refusal(exports, missing_key, writer_calls)
    finally:
        _save_json(evidence_dir / "observations.json", trace)


@pytest.mark.parametrize("missing_key", SECTION_KEYS)
@pytest.mark.parametrize("mutation", ("absent", "blank"))
def test_direct_incomplete_governance_export_refuses_before_writers(
        production_app, native_sections, evidence_dir, missing_key, mutation):
    from release_engine_v3.rel31_authority import rel3_export_authoritative

    if mutation == "absent":
        native_sections.pop(missing_key)
    else:
        native_sections[missing_key] = "  \n\t"
    backend = _fresh_backend(production_app)
    writer_calls = []
    _block_writers(backend, writer_calls)
    source = _artifact(native_sections)
    trace = {"source": source, "writer_calls": writer_calls, "routes": {}}
    exports = {}
    try:
        # Deliberately do not call the generation contract first: the export
        # boundary must reject an incomplete supplied artifact by itself.
        for route in ("docx", "pdf"):
            result, evidence = rel3_export_authoritative(
                route, source, backend=backend, flags=dict(FLAGS),
                export_kwargs=dict(EXPORT_KWARGS),
            )
            exports[route] = (result, evidence)
            trace["routes"][route] = _summarize_export(result, evidence)
        _assert_refusal(exports, missing_key, writer_calls)
    finally:
        _save_json(evidence_dir / "observations.json", trace)


@pytest.mark.parametrize("tamper", ("raci_assignment", "committee_marker"))
def test_actual_docx_content_tamper_is_refused(
        production_app, native_sections, evidence_dir, tamper):
    """Matching byte hashes cannot make a semantically changed DOCX acceptable."""
    from docx import Document
    from release_engine_v3.rel31_authority import (
        apply_rel31_authoritative_contract, rel3_export_authoritative,
    )

    backend = _fresh_backend(production_app)
    source = _artifact(native_sections)
    original_source = deepcopy(source)
    contracted = apply_rel31_authoritative_contract(
        source, backend=backend, flags=dict(FLAGS)
    )
    contract = contracted.get("rel31_generation_contract") or {}
    assert contract.get("generation_save_allowed") is True, contract
    source_sections = deepcopy(contracted["sections"])
    source_markdown = contracted["final_markdown"]
    source_canonical = deepcopy(contracted["rel3_artifact"]["canonical_sections"])
    original_writer = backend["build_docx_bytes"]
    writer_results = []
    trace = {"tamper": tamper, "source_sections": source_sections, "writer_results": writer_results}

    @wraps(original_writer)
    def altered_real_docx(*args, **kwargs):
        # Generate genuine production bytes first. Only the returned file is
        # changed; no canonical artifact, expected source, or evidence is forged.
        original_bytes = original_writer(*args, **kwargs)
        document = Document(BytesIO(original_bytes))
        before = [
            [tuple(_cell_text(cell.text) for cell in row.cells) for row in table.rows]
            for table in document.tables
        ]
        marker = "DTGRACI01" if tamper == "raci_assignment" else "DTGCOMM01"
        matches = [
            (table_index, row_index, row)
            for table_index, table in enumerate(document.tables)
            for row_index, row in enumerate(table.rows)
            if any(_cell_text(cell.text) == marker for cell in row.cells)
        ]
        assert len(matches) == 1, (tamper, matches)
        table_index, row_index, row = matches[0]
        if tamper == "raci_assignment":
            column_index = 2
            assert _cell_text(row.cells[column_index].text) == "A"
            row.cells[column_index].text = "I"
        else:
            column_index = 0
            assert _cell_text(row.cells[column_index].text) == "DTGCOMM01"
            row.cells[column_index].text = ""
        stream = BytesIO()
        document.save(stream)
        altered_bytes = stream.getvalue()
        reopened = Document(BytesIO(altered_bytes))
        after = [
            [tuple(_cell_text(cell.text) for cell in row.cells) for row in table.rows]
            for table in reopened.tables
        ]
        changes = [
            (ti, ri, ci, old_value, after[ti][ri][ci])
            for ti, table in enumerate(before)
            for ri, cells in enumerate(table)
            for ci, old_value in enumerate(cells)
            if old_value != after[ti][ri][ci]
        ]
        assert len(changes) == 1
        assert changes[0][:3] == (table_index, row_index, column_index)
        (evidence_dir / "original-production.docx").write_bytes(original_bytes)
        (evidence_dir / "tampered-production.docx").write_bytes(altered_bytes)
        writer_results.append({
            "changes": changes,
            "original_sha256": sha256(original_bytes).hexdigest(),
            "altered_sha256": sha256(altered_bytes).hexdigest(),
        })
        return altered_bytes

    backend["build_docx_bytes"] = altered_real_docx
    try:
        result, evidence = rel3_export_authoritative(
            "docx", contracted, backend=backend, flags=dict(FLAGS),
            export_kwargs=dict(EXPORT_KWARGS),
        )
        trace["result"] = _summarize_export(result, evidence)
        assert len(writer_results) == 1, writer_results
        errors = list(result.blocking_errors or []) + list(evidence.blocking_errors or [])
        assert evidence.export_return_allowed is False, errors
        assert any("rel33_governance_export_mismatch:docx:" in str(error) for error in errors), errors
        altered_digest = writer_results[0]["altered_sha256"]
        # The returned-file/evidence hashes are internally consistent. The
        # refusal must therefore come from comparison with the native source.
        assert result.returned_bytes_sha256 == altered_digest
        assert result.evidence_bytes_sha256 == altered_digest
        assert evidence.returned_bytes_sha256 == altered_digest
        assert sha256(result.docx_bytes).hexdigest() == altered_digest
        assert source == original_source
        assert contracted["sections"] == source_sections
        assert contracted["final_markdown"] == source_markdown
        assert contracted["rel3_artifact"]["canonical_sections"] == source_canonical
    finally:
        _save_json(evidence_dir / "observations.json", trace)


def test_native_pdf_mismatch_diagnostic_survives_strategy_words(
        production_app, native_sections, evidence_dir):
    """Source text mentioning strategy terms must not erase a native refusal."""
    from release_engine_v3.evidence.pdf_text_extractor import extract_pdf_visible_text
    from release_engine_v3.rel31_authority import (
        apply_rel31_authoritative_contract, rel3_export_authoritative,
    )
    from release_engine_v3.validators import validate_export_text

    backend = _fresh_backend(production_app)
    source = _artifact(native_sections)
    fixture_before = deepcopy(native_sections)
    trace = {"source": source}
    try:
        contracted = apply_rel31_authoritative_contract(
            source, backend=backend, flags=dict(FLAGS)
        )
        contract = contracted.get("rel31_generation_contract") or {}
        assert contract.get("generation_save_allowed") is True, contract
        result, evidence = rel3_export_authoritative(
            "pdf", contracted, backend=backend, flags=dict(FLAGS),
            export_kwargs=dict(EXPORT_KWARGS),
        )
        trace["accepted_export"] = _summarize_export(result, evidence)
        assert evidence.export_return_allowed is True, evidence.blocking_errors
        native_pdf = result.pdf_bytes
        assert native_pdf.startswith(b"%PDF")
        original_pdf_digest = sha256(native_pdf).hexdigest()
        pdf_path = evidence_dir / "original-production.pdf"
        pdf_path.write_bytes(native_pdf)
        native_text = extract_pdf_visible_text(native_pdf)
        (evidence_dir / "pdf-visible.txt").write_text(native_text, encoding="utf-8")

        original_sections = deepcopy(contracted["sections"])
        altered_sections = deepcopy(original_sections)
        assert altered_sections["raci"].count("اعتماد إطلاق الخدمة") == 1
        altered_sections["raci"] = altered_sections["raci"].replace(
            "اعتماد إطلاق الخدمة", "objectives kpi_missing", 1
        )
        altered_before_validation = deepcopy(altered_sections)
        trace["original_sections"] = original_sections
        trace["altered_expected_sections"] = altered_sections
        trace["pdf_sha256"] = original_pdf_digest
        # The bytes are the real accepted PDF. A deliberately changed expected
        # RACI activity creates a genuine painted-content mismatch. Both words
        # are ordinary source data here, not strategy-only blocker identities.
        gate = validate_export_text(
            "pdf", pdf_text=native_text, pdf_bytes=native_pdf,
            pdf_bytes_had=True, canonical_sections=altered_sections,
            domain="dt", document_type="governance_model", lang="ar",
        )
        trace["mismatch_gate"] = gate
        assert gate.get("export_return_allowed") is False, gate
        assert gate.get("export_evidence_passed") is False, gate
        native_errors = [
            str(error) for error in gate.get("blocking_errors", [])
            if "rel33_governance_export_mismatch:pdf:" in str(error)
        ]
        assert native_errors, gate
        assert any("objectives" in error and "kpi_missing" in error for error in native_errors), native_errors
        assert native_sections == fixture_before
        assert contracted["sections"] == original_sections
        assert altered_sections == altered_before_validation
        assert sha256(native_pdf).hexdigest() == original_pdf_digest
        assert sha256(pdf_path.read_bytes()).hexdigest() == original_pdf_digest
    finally:
        _save_json(evidence_dir / "observations.json", trace)


@pytest.mark.parametrize("fmt", ["preview", "docx"])
def test_native_heading_association(production_app, native_sections, evidence_dir, fmt):
    from dataclasses import replace
    from docx import Document
    from release_engine_v3.canonical_document import get_frozen_artifact
    from release_engine_v3.evidence.evidence_validator import validate_returned_export_bytes
    from release_engine_v3.rel31_authority import rel3_export_authoritative
    from release_engine_v3.rel33_governance_evidence import evaluate_governance_export_evidence

    source = _artifact(native_sections)
    result, evidence = rel3_export_authoritative(
        fmt, source, backend=_fresh_backend(production_app),
        flags=FLAGS, export_kwargs=EXPORT_KWARGS)
    assert evidence.export_return_allowed, evidence.blocking_errors
    first, second = EXPECTED_SECTION_HEADINGS[:2]
    if fmt == "preview":
        original = result.preview_html
        captions = [f"<h2>{label}</h2>" for label in (first, second)]
        assert all(original.count(label) == 1 for label in captions)
        altered = original.replace(captions[0], "<swap/>").replace(
            captions[1], captions[0]).replace("<swap/>", captions[1])
        field = "preview_html"
    else:
        original = result.docx_bytes
        doc = Document(BytesIO(original))
        headings = [p for p in doc.paragraphs if p.text in (first, second)]
        assert [p.text for p in headings] == [first, second]
        headings[0].text, headings[1].text = second, first
        buf = BytesIO()
        doc.save(buf)
        altered = buf.getvalue()
        field = "docx_bytes"
    frozen = get_frozen_artifact(result.artifact_id)
    observations = {}
    for label, data in (("original", original), ("exchanged_headings", altered)):
        observations[label] = evaluate_governance_export_evidence(
            route=fmt, sections=native_sections, **{field: data})
        raw = data.encode("utf-8") if fmt == "preview" else data
        digest = sha256(raw).hexdigest()
        candidate = replace(result, preview_text="", bytes_data=raw, returned_bytes_sha256=digest,
                            evidence_bytes_sha256=digest, **{field: data})
        decision = validate_returned_export_bytes(candidate, frozen, route=fmt)
        observations[label].update(sha256=digest, return_allowed=decision.export_return_allowed,
                                   delivery_errors=decision.blocking_errors)
    _save_json(evidence_dir / "observations.json", observations)
    assert observations["original"]["passed"] and observations["original"]["checked_cells"] == 45
    assert observations["original"]["return_allowed"]
    assert not observations["exchanged_headings"]["return_allowed"]
    assert not observations["exchanged_headings"]["passed"]
    assert any("roles:section_table_association" in err
               for err in observations["exchanged_headings"]["blocking_errors"])


def _check_governance_front_matter(doc, status_label):
    import re
    from docx.oxml.ns import qn

    def check(paragraph, rtl, alignment):
        props = paragraph._p.pPr
        assert props.find(qn("w:bidi")).get(qn("w:val")) == str(int(rtl))
        assert props.jc.get(qn("w:val")) == alignment

    paragraphs = {p.text: p for p in doc.paragraphs}
    for text in ("جهة الاختبار", "الحوكمة • المخاطر • الامتثال"):
        check(paragraphs[text], True, "center")
    for text in ("نموذج الحوكمة", "التحول الرقمي", "هذه الوثيقة سرية ومعدة حصراً للاستخدام الداخلي."):
        check(paragraphs[text], True, "start")
    rows = doc.tables[0].rows
    assert [row.cells[0].text for row in rows] == [
        "نوع الوثيقة", "القطاع", "التصنيف", "الإصدار", "الحالة", "تاريخ الإعداد", "أعد بواسطة"]
    values = [row.cells[1].text for row in rows]
    assert values[:5] == ["نموذج الحوكمة", "بلدي", "سري", "1.0", status_label]
    assert re.fullmatch(r"[0-9]{1,2} [ء-ي]+ [0-9]{4}", values[5])
    assert values[6] == "منصة ميزان GRC"
    for row in rows:
        label, value = (cell.paragraphs[0] for cell in row.cells)
        check(label, True, "start")
        # the date is in Arabic words, so it reads right to left
        ltr = (label.text in ("الإصدار",)
               or (label.text == "الحالة" and status_label.isascii()))
        check(value, not ltr, "right" if ltr else "start")
        if ltr:
            assert all(run.font.rtl is False for run in value.runs if run.text)


def test_governance_final_prose_keeps_normal_spacing(production_app, native_sections):
    from docx import Document
    from release_engine_v3.rel31_authority import rel3_export_authoritative

    closing = "خاتمة حوكمة التحول الرقمي."
    native_sections["raci"] += "\n\n" + closing
    result, evidence = rel3_export_authoritative(
        "docx", _artifact(native_sections), backend=_fresh_backend(production_app),
        flags=FLAGS, export_kwargs=EXPORT_KWARGS)
    assert evidence.export_return_allowed, evidence.blocking_errors
    doc = Document(BytesIO(result.docx_bytes))
    assert doc.paragraphs[-1].text == closing
    assert not doc.element.body.xpath('./w:p/w:pPr/w:spacing[@w:line="1"]')


def _check_downloaded_governance_docx(raw, headings, sections, status_label):
    """Independently read actual TOC paragraphs and each heading's following table."""
    from docx import Document
    from docx.table import Table
    from docx.text.paragraph import Paragraph
    from docx.oxml.ns import qn

    doc = Document(BytesIO(raw))
    _check_governance_front_matter(doc, status_label)
    # Only the writer's structural paragraph after the final table is compact.
    final_mark = doc.paragraphs[-1]
    assert final_mark.text == ""
    assert final_mark._p.getprevious().tag == qn("w:tbl")
    assert final_mark._p.getnext().tag == qn("w:sectPr")
    compact = doc.element.body.xpath(
        './w:p[w:pPr/w:spacing[@w:before="0" and @w:after="0" and @w:line="1" and @w:lineRule="exact"]]')
    assert compact == [final_mark._p]
    entries = [p for p in doc.paragraphs if p._p.xpath(
        './w:pPr/w:pBdr/w:bottom[@w:val="dotted"]')]
    numbered = [p.text for p in entries]
    assert numbered == [f"{i}  {title}" for i, title in enumerate(headings, 1)]
    for entry in entries:
        assert entry._p.xpath('./w:pPr/w:bidi[@w:val="1"]')
        assert entry._p.xpath('./w:pPr/w:jc[@w:val="start"]')
        assert all(run.font.rtl for run in entry.runs)
    # Read fixture pipe rows independently of both the writer and the production validator.
    tables = {}
    current = None
    for child in doc.element.body:
        if child.tag == qn("w:p"):
            para = Paragraph(child, doc)
            if para.text in headings and para.style.style_id.startswith("Heading"):
                current = para.text
                assert current not in tables
                tables[current] = []
        elif child.tag == qn("w:tbl") and current is not None:
            tables[current].append([[cell.text.strip() for cell in row.cells]
                                    for row in Table(child, doc).rows])
    assert tuple(tables) == tuple(headings)
    cells = 0
    for key, title in zip(SECTION_KEYS, headings):
        rows = [[v.strip() for v in line.strip().strip("|").split("|")]
                for line in sections[key].splitlines() if line.startswith("|")]
        expected = [rows[0], *rows[2:]]  # omit the Markdown separator
        assert tables[title] == [expected], title
        cells += sum(len(row) for row in expected)
    assert cells == 45
    return {"entries": numbered, "checked_cells": cells, "sha256": sha256(raw).hexdigest()}


def _check_corrupted_download_contents(raw, frozen):
    from docx import Document
    from release_engine_v3.contracts import ExportResult
    from release_engine_v3.evidence.evidence_validator import validate_returned_export_bytes

    outcomes = {}
    for variant in ("missing", "strategy_entry", "duplicate", "order"):
        doc = Document(BytesIO(raw))
        entries = [p for p in doc.paragraphs if p._p.xpath(
            './w:pPr/w:pBdr/w:bottom[@w:val="dotted"]')]
        assert len(entries) == 4
        boundary = next(p._p for p in doc.paragraphs
                        if p.text == EXPECTED_SECTION_HEADINGS[0] and p.style.style_id == "Heading1")
        body_before = [node.xml for node in (boundary, *boundary.itersiblings())]
        if variant == "missing":
            entries[0]._p.getparent().remove(entries[0]._p)
        elif variant == "strategy_entry":
            entries[0].runs[-1].text = "الرؤية والأهداف الاستراتيجية"
        elif variant == "duplicate":
            entries[1].runs[-1].text = entries[0].runs[-1].text
        else:
            entries[0].runs[-1].text, entries[1].runs[-1].text = (
                entries[1].runs[-1].text, entries[0].runs[-1].text)
        stream = BytesIO()
        doc.save(stream)
        mutated = stream.getvalue()
        reopened = Document(BytesIO(mutated))
        first = next(p._p for p in reopened.paragraphs if p.text == EXPECTED_SECTION_HEADINGS[0]
                     and p.style.style_id == "Heading1")
        assert [node.xml for node in (first, *first.itersiblings())] == body_before
        digest = sha256(mutated).hexdigest()
        export = ExportResult(route_name="docx", artifact_id=frozen.artifact_id,
                              render_tree_hash=frozen.render_tree_hash, canonical_hash=frozen.canonical_hash,
                              docx_bytes=mutated, bytes_data=mutated, returned_bytes_sha256=digest,
                              evidence_bytes_sha256=digest, returned_equals_evidence_bytes=True)
        decision = validate_returned_export_bytes(export, frozen, route="docx")
        assert decision.exact_bytes_checked and decision.returned_equals_evidence_bytes
        assert not decision.export_return_allowed and any(
            "rel33_governance_export_mismatch:docx:contents:" in err for err in decision.blocking_errors)
        outcomes[variant] = {"sha256": digest, "return_allowed": decision.export_return_allowed,
                             "errors": decision.blocking_errors}
    return outcomes


def _check_governance_pdf_status(raw, label):
    import pymupdf
    from release_engine_v3.exporters.saved_pdf_verification import match_field, painted_rows

    with pymupdf.open(stream=raw, filetype="pdf") as doc:
        cover = painted_rows(doc[0])
        match_field("الحالة", cover[3][1][2])
        match_field(label, cover[4][1][2])


@pytest.mark.parametrize(("fmt", "variation", "stored_status", "label"), [
    pytest.param("docx", False, "draft", "مسودة", id="docx"),
    pytest.param("pdf", False, "draft", "مسودة", id="pdf"),
    pytest.param("docx", True, "draft", "مسودة", id="docx-varied-headings"),
    pytest.param("docx", False, "final", "نهائية", id="docx-final"),
    pytest.param("pdf", False, "final", "نهائية", id="pdf-final"),
    pytest.param("docx", False, None, "مسودة", id="docx-missing"),
    pytest.param("pdf", False, None, "مسودة", id="pdf-missing"),
    pytest.param("docx", False, "legacy_hold", "Legacy Hold", id="docx-legacy"),
    pytest.param("pdf", False, "legacy_hold", "Legacy Hold", id="pdf-legacy"),
])
def test_owned_saved_governance_delivery_and_reuse(
        production_app, native_sections, evidence_dir, tmp_path, monkeypatch, fmt, variation, stored_status, label):
    from contextlib import closing
    from mizan_correction_support import client_for, post, wait_terminal
    from release_engine_v3 import canonical_document
    from release_engine_v3.rel33_governance_evidence import evaluate_governance_export_evidence

    app = production_app
    db = str(tmp_path / "governance.db")
    monkeypatch.setattr(app.config, "DB_PATH", db)
    monkeypatch.setenv("DATABASE_PATH", db)
    app.init_db()
    owner, record = (97, 9701) if fmt == "docx" else (98, 9801)
    headings = EXPECTED_SECTION_HEADINGS
    if variation:
        owner, record = 99, 9901
        headings = ("تكليف الأدوار التشغيلية", "اختصاصات لجان التحول",
                    "إجراءات رفع القرارات", "مصفوفة توزيع المسؤوليات RACI")
        for key, title, replacement in zip(SECTION_KEYS, EXPECTED_SECTION_HEADINGS, headings):
            native_sections[key] = native_sections[key].replace("## " + title, "## " + replacement, 1)
        native_sections["roles"] += "\n### تفصيل داخلي للأدوار\n\nوصف إضافي للمسؤوليات.\n"
    key = f"saved-governance:{owner}:{record}"
    monkeypatch.delitem(canonical_document._ARTIFACT_REGISTRY, key, raising=False)

    def save_sections(sections):
        text = "\n\n".join(sections[k].strip() for k in SECTION_KEYS)
        with closing(app.get_db_direct()) as conn, conn:
            conn.execute("UPDATE strategies SET content=?, sections_json=? WHERE id=? AND user_id=?",
                         (text, json.dumps(dict(sections, _document_type="governance_model")), record, owner))

    with closing(app.get_db_direct()) as conn, conn:
        conn.execute("INSERT INTO users (id, username, email, password_hash) VALUES (?,?,?,?)",
                     (owner, "governance-owner", "governance@example.invalid", "synthetic"))
        conn.execute("INSERT INTO strategies (id,user_id,domain,language,generation_mode,artifact_status,"
                     "org_name,sector,content_json) VALUES (?,?,?,?,?,?,?,?,?)",
                     (record, owner, "dt", "ar", "drafting", stored_status, "جهة الاختبار", "بلدي",
                      None if fmt == "docx" else json.dumps({"document_type": "governance_model"})))
    save_sections(native_sections)
    client = client_for(app, owner)
    endpoint = f"/api/document/strategy/{record}"
    saved = client.get(endpoint).json
    with client.session_transaction() as session:
        csrf = session["csrf_token"]
    assert client.put(endpoint, json={"content": saved["content"]},
                      headers={"X-CSRFToken": csrf}).json["success"]
    with closing(app.get_db_direct()) as conn:
        row = conn.execute("SELECT artifact_status FROM strategies WHERE id=? AND user_id=?",
                           (record, owner)).fetchone()
        assert row["artifact_status"] == stored_status
    payload = dict(strategy_id=record, artifact_id=record, artifact_type="strategy", artifact_status="rejected",
                   doc_type="نموذج الحوكمة", language="ar", domain="dt",
                   content="CLIENT DISPLAY COPY", filename="governance")
    route = "/api/generate-" + fmt
    observations = {}
    try:
        refused = post(client_for(app, owner+10), route+"-async", payload)
        assert refused.status_code == 403 and "task_id" not in refused.json
        submitted = post(client, route+"-async", payload)
        observations["create_status"] = submitted.status_code
        assert submitted.status_code == 200, submitted.get_json(silent=True)
        task = submitted.json["task_id"]
        terminal = wait_terminal(client, task)
        observations.update(task_id=task, terminal=terminal.json)
        assert terminal.json["status"] == "done", terminal.json
        row = app._read_export_task(task)
        assert (row["record_id"], row["user_id"], row["fmt"]) == (record, owner, fmt)
        denied = client_for(app, owner+10).get("/api/export-download/" + task, buffered=True)
        assert denied.status_code == 403
        downloaded = client.get("/api/export-download/" + task, buffered=True)
        assert downloaded.status_code == 200, downloaded.get_json(silent=True)
        assert downloaded.headers["Content-Disposition"].startswith("attachment;")
        field = fmt + "_bytes"
        actual = evaluate_governance_export_evidence(
            route=fmt, sections=native_sections, **{field: downloaded.data})
        observations.update(download_status=downloaded.status_code, mime=downloaded.mimetype,
                            sha256=sha256(downloaded.data).hexdigest(), content=actual,
                            nonowner_create=refused.status_code, nonowner_download=denied.status_code)
        (evidence_dir / ("delivered." + fmt)).write_bytes(downloaded.data)
        assert actual["passed"] and actual["checked_cells"] == 45, actual
        assert downloaded.mimetype == (
            "application/pdf" if fmt == "pdf" else
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        downloaded.close()
        assert client.get("/api/export-download/" + task).status_code == 404
        original = canonical_document._ARTIFACT_REGISTRY[key]
        assert original.frozen and original.document_type == "governance_model"
        assert original.legacy_sections == native_sections
        assert original.final_markdown_view == "\n\n".join(native_sections.values())
        if fmt == "docx":
            observations["fresh_docx"] = _check_downloaded_governance_docx(
                downloaded.data, headings, native_sections, label)
            if not variation and stored_status == "draft":
                observations["contents_corruption"] = _check_corrupted_download_contents(downloaded.data, original)
        else:
            _check_governance_pdf_status(downloaded.data, label)
        # A later export reuses the same frozen content but reads current cover metadata.
        reuse_label = label
        if stored_status == "final":
            with closing(app.get_db_direct()) as conn, conn:
                conn.execute("UPDATE strategies SET artifact_status='reviewed' WHERE id=? AND user_id=?",
                             (record, owner))
            reuse_label = "مُراجَعة"
        save_sections(dict(reversed(list(native_sections.items()))))
        reuse = post(client, route, payload)
        observations["reuse_status"] = reuse.status_code
        assert reuse.status_code == 200, reuse.get_json(silent=True)
        assert canonical_document._ARTIFACT_REGISTRY[key] is original
        assert evaluate_governance_export_evidence(
            route=fmt, sections=native_sections, **{field: reuse.data})["passed"]
        if fmt == "docx":
            (evidence_dir / "reused.docx").write_bytes(reuse.data)
            observations["reuse_docx"] = _check_downloaded_governance_docx(reuse.data, headings, native_sections, reuse_label)
        else:
            _check_governance_pdf_status(reuse.data, reuse_label)
        changed = dict(native_sections, roles=native_sections["roles"].replace("DTGROLE01", "DTGROLE09"))
        save_sections(changed)
        stale = post(client, route, payload)
        observations["changed_source"] = [stale.status_code, stale.get_json(silent=True)]
        assert stale.status_code == 422 and "saved_governance_frozen_source_mismatch" in stale.get_data(as_text=True)
        assert canonical_document._ARTIFACT_REGISTRY[key] is original
    finally:
        canonical_document._ARTIFACT_REGISTRY.pop(key, None)
        _save_json(evidence_dir / "observations.json", observations)


def _history_popup_request(page_html, document_response, record, fmt, *, no_token=False):
    """Execute rendered page/popup scripts in separate windows, capturing transport only.

    Node supplies the JS engine without npm dependencies. The popup must compose
    its own headers: the parent window's real base.html fetch wrapper is executed
    but is deliberately not inherited by the popup. Browser layout, networking,
    and polling are outside this harness; the captured POST is exercised against
    the protected Flask application below.
    """
    class Scripts(HTMLParser):
        def __init__(self):
            super().__init__()
            self.scripts, self.meta_token, self.current = [], "", None

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "script" and "src" not in attrs:
                self.current = []
            elif tag == "meta" and attrs.get("name") == "csrf-token":
                self.meta_token = attrs.get("content", "")

        def handle_data(self, data):
            if self.current is not None:
                self.current.append(data)

        def handle_endtag(self, tag):
            if tag == "script" and self.current is not None:
                self.scripts.append("".join(self.current))
                self.current = None

    parsed = Scripts()
    parsed.feed(page_html)
    parsed.close()
    node = shutil.which("node")
    assert node, "Node.js is required to exercise the actual history popup JavaScript"
    runner = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const requests = [], alerts = [], errors = [], reads = [];
let popup, popupHtml = '';
const consoleStub = {log() {}, error(...args) { errors.push(args.map(String).join(' ')); }};
const parent = {
    Headers, console: consoleStub,
    localStorage: {getItem() { return null; }},
    XMLHttpRequest: function() {},
    document: {
        documentElement: {setAttribute() {}},
        querySelectorAll() { return []; },
        querySelector(selector) {
            if (selector !== 'meta[name="csrf-token"]') throw Error('Unexpected selector: ' + selector);
            return {getAttribute() { return input.metaToken; }};
        }
    },
    fetch: async function(url, options = {}) {
        reads.push({url, method: options.method || 'GET'});
        if (url !== '/api/document/strategy/' + input.record) throw Error('Unexpected document read: ' + url);
        return {headers: new Headers(input.responseHeaders), json: async () => input.document};
    },
    open() {
        popup = {
            Headers, console: consoleStub, location: {href: ''},
            alert(message) { alerts.push(String(message)); },
            setTimeout() {},
            fetch: async function(url, options) {
                requests.push({url, ...options, headers: Object.fromEntries(new Headers(options.headers))});
                return {status: 200, json: async () => ({task_id: 'captured-transport'})};
            },
            document: {
                write(text) { popupHtml += text; },
                close() {
                    const scripts = /<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi;
                    for (const match of popupHtml.matchAll(scripts)) {
                        vm.runInContext(match[1], popup, {timeout: 2000});
                    }
                }
            }
        };
        popup.window = popup;
        vm.createContext(popup);
        return popup;
    }
};
parent.window = parent;
parent.XMLHttpRequest.prototype.open = function() {};
parent.XMLHttpRequest.prototype.send = function() {};
vm.createContext(parent);
(async () => {
    for (const script of input.scripts) vm.runInContext(script, parent, {timeout: 2000});
    parent.viewDocument('strategy', input.record);
    await new Promise(setImmediate);
    if (!popup || typeof popup.downloadDoc !== 'function') throw Error('History did not create an export popup: ' + errors);
    popup.downloadDoc(input.format);
    await new Promise(setImmediate);
    process.stdout.write(JSON.stringify({requests, alerts, errors, reads}));
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
    result = subprocess.run(
        [node, "-e", runner],
        input=json.dumps({
            "scripts": parsed.scripts,
            "metaToken": "" if no_token else parsed.meta_token,
            "responseHeaders": {} if no_token else dict(document_response.headers),
            "document": document_response.get_json(), "record": record, "format": fmt,
        }),
        text=True, encoding="utf-8", capture_output=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr
    result = json.loads(result.stdout)
    assert not result["errors"], result
    assert result["reads"] == [{"url": f"/api/document/strategy/{record}", "method": "GET"}]
    return result


@pytest.mark.parametrize("fmt", ["docx", "pdf"])
def test_history_popup_governance_export_with_csrf(
        production_app, native_sections, evidence_dir, tmp_path, monkeypatch, fmt):
    """Use popup-composed requests with the real CSRF hook and native exports."""
    from contextlib import closing
    from mizan_correction_support import client_for, wait_terminal
    from release_engine_v3 import canonical_document
    from release_engine_v3.rel33_governance_evidence import evaluate_governance_export_evidence

    app = production_app
    db = str(tmp_path / "history-governance.db")
    monkeypatch.setattr(app.config, "DB_PATH", db)
    monkeypatch.setenv("DATABASE_PATH", db)
    app.init_db()
    owner, record = 101, 10101
    key = f"saved-governance:{owner}:{record}"
    monkeypatch.delitem(canonical_document._ARTIFACT_REGISTRY, key, raising=False)
    text = "\n\n".join(native_sections[k].strip() for k in SECTION_KEYS)
    with closing(app.get_db_direct()) as conn, conn:
        conn.execute("INSERT INTO users (id,username,email,password_hash) VALUES (?,?,?,?)",
                     (owner, "history-governance", "history-governance@example.invalid", "synthetic"))
        conn.execute("INSERT INTO strategies (id,user_id,domain,language,generation_mode,artifact_status,"
                     "org_name,sector,content,sections_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (record, owner, "dt", "ar", "drafting", "draft", "جهة الاختبار", "بلدي", text,
                      json.dumps(dict(native_sections, _document_type="governance_model"))))
    client = client_for(app, owner)  # Authentication only; do not use the header-injecting post() helper.
    observations = {}
    try:
        page = client.get("/history?lang=ar")
        assert page.status_code == 200
        # Keep the already-rendered page's meta token stale. The owned GET must
        # provide the current token rather than copying the old page snapshot.
        current_token = "history-current-session-csrf"
        with client.session_transaction() as session:
            session["csrf_token"] = current_token
        document = client.get(f"/api/document/strategy/{record}")
        assert document.status_code == 200 and document.json["success"]
        assert document.headers["X-CSRFToken"] == current_token
        captured = _history_popup_request(page.get_data(as_text=True), document, record, fmt)
        assert not captured["alerts"] and len(captured["requests"]) == 1, captured
        request = captured["requests"][0]
        assert request["url"] == f"/api/generate-{fmt}-async"
        assert request["headers"].get("x-csrftoken") == current_token, request["headers"]
        assert request["method"] == "POST" and request["credentials"] == "same-origin"
        payload = json.loads(request["body"])
        assert (payload["artifact_type"], payload["artifact_id"], payload["content"]) == (
            "strategy", record, document.json["content"])

        empty = _history_popup_request(page.get_data(as_text=True), document, record, fmt, no_token=True)
        assert not empty["requests"] and len(empty["alerts"]) == 1, empty
        # Keep the real session/cookie and request body; only alter the captured
        # header. Missing and invalid tokens must fail before a task is created.
        with closing(app.get_db_direct()) as conn:
            initial_tasks = conn.execute("SELECT COUNT(*) FROM export_tasks").fetchone()[0]
        observations["csrf_rejections"] = {}
        for label, token in (("missing", None), ("invalid", "wrong-history-csrf")):
            headers = dict(request["headers"])
            headers.pop("x-csrftoken")
            if token is not None:
                headers["X-CSRFToken"] = token
            rejected = client.post(request["url"], data=request["body"], headers=headers, buffered=True)
            assert rejected.status_code == 403 and rejected.json["reason"] == "csrf_invalid", rejected.json
            assert "task_id" not in rejected.json
            with closing(app.get_db_direct()) as conn:
                assert conn.execute("SELECT COUNT(*) FROM export_tasks").fetchone()[0] == initial_tasks
            observations["csrf_rejections"][label] = rejected.status_code

        submitted = client.post(request["url"], data=request["body"],
                                headers=request["headers"], buffered=True)
        assert submitted.status_code == 200, submitted.get_json(silent=True)
        task = submitted.json["task_id"]
        terminal = wait_terminal(client, task)
        assert terminal.json["status"] == "done", terminal.json
        row = app._read_export_task(task)
        assert (row["record_id"], row["user_id"], row["fmt"]) == (record, owner, fmt)
        downloaded = client.get("/api/export-download/" + task, buffered=True)
        try:
            assert downloaded.status_code == 200
            assert downloaded.headers["Content-Disposition"].startswith("attachment;")
            assert downloaded.mimetype == (
                "application/pdf" if fmt == "pdf" else
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
            actual = evaluate_governance_export_evidence(
                route=fmt, sections=native_sections, **{fmt + "_bytes": downloaded.data})
            assert actual["passed"] and actual["checked_cells"] == 45, actual
            (evidence_dir / ("history-delivered." + fmt)).write_bytes(downloaded.data)
            observations.update(create_status=submitted.status_code, task_id=task,
                                terminal=terminal.json, content=actual,
                                sha256=sha256(downloaded.data).hexdigest(),
                                current_response_token_used=True, missing_token_sent_no_request=True)
        finally:
            downloaded.close()
    finally:
        canonical_document._ARTIFACT_REGISTRY.pop(key, None)
        _save_json(evidence_dir / "history-popup-observations.json", observations)
