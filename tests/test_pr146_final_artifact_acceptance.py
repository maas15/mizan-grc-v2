"""PR146: selected cloud controls survive the real saved-artifact lifecycle.

Only the provider and database connection boundary are isolated. Compilation,
freezing, JSON persistence, the database loader, and all three renderers are the
application implementations, so a late catalog rewrite cannot pass this suite.
"""

from __future__ import annotations

import copy
import hashlib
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
from arabic_reshaper import reshape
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


def _pdf_logical_cell(value, *, preserve_percent=False):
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
            runs = r'(?:<=|>=|[<>≤≥])\s*[+\-]?\d+(?:[.,]\d+)*(?:\s*%)?'
            if preserve_percent:
                runs += r'|(?<![0-9])\d+(?:[.,]\d+)*[%٪]'
            line = re.sub(runs, lambda match: '\u202a' + match[0] + '\u202c', line)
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


def _actual_pdf_provider_tables(pdf_bytes, schemas, source_headers=None, *, preserve_percent=False):
    header_schemas = {
        tuple(_pdf_cell_key(value) for value in schema_header_labels(schema, 'ar')): schema
        for schema in schemas
    }
    for schema, header in (source_headers or {}).items():
        header_schemas[tuple(_pdf_cell_key(value) for value in header)] = schema
    extracted = {schema: [] for schema in header_schemas.values()}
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
                    extracted[schema].extend(
                        [_pdf_logical_cell(value, preserve_percent=preserve_percent) for value in row]
                        for row in rows[1:])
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


def _assert_actual_provider_tables(routes, sections, source_headers=None, source_rows=None):
    source_headers = source_headers or {}
    expected_tables = _expected_provider_tables(sections)
    expected_tables.update(source_rows or {})
    document = Document(BytesIO(routes['docx'].docx_bytes))
    for schema, wanted in expected_tables.items():
        header = source_headers.get(schema) or schema_header_labels(schema, 'ar')
        actual = [[cell.text for cell in row.cells]
                  for table in document.tables
                  if [cell.text for cell in table.rows[0].cells] == header
                  for row in table.rows[1:]]
        assert actual == wanted, schema
    pdf_tables = _actual_pdf_provider_tables(routes['pdf'].pdf_bytes,
                                             [s for s in expected_tables if s not in source_headers],
                                             source_headers)
    for schema, wanted in expected_tables.items():
        actual = pdf_tables[schema]
        assert len(actual) == len(wanted), (schema, len(actual), len(wanted))
        for row_number, (actual_row, wanted_row) in enumerate(zip(actual, wanted), 1):
            assert len(actual_row) == len(wanted_row), (schema, row_number)
            for column, (value, source) in enumerate(zip(actual_row, wanted_row), 1):
                # Mixed math and bidi punctuation can reorder within a PDF
                # extraction, but no source character may disappear or move
                # into another cell. Roadmap below additionally checks order.
                if schema in source_headers:
                    # The inverse bidi pass used by text extractors is lossy
                    # for hyphenated numbers next to Arabic. A source step
                    # such as "1-2" paints as "2-1" in that directional run.
                    visual = get_display(reshape(source), base_dir='R')
                    assert _pdf_cell_key(value) in (
                        _pdf_cell_key(source), _pdf_cell_key(_pdf_logical_cell(visual)),
                    ), (schema, row_number, column, value, source)
                assert Counter(_pdf_cell_key(value)) == Counter(_pdf_cell_key(source)), {
                    'schema': schema, 'row': row_number, 'column': column,
                    'actual': value, 'expected': source,
                }
    _assert_actual_roadmap_cells(routes, sections['roadmap'], pdf_tables['roadmap'])


def _build(sections, *, read_only=False, metadata=None, provider_evidence_sources=None):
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
        read_only=read_only, generation_mode="consulting", provider_evidence_sources=provider_evidence_sources,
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


@pytest.mark.parametrize('noncatalog_source,localized_kpi_headings,missing_maturity', [
    (False, False, False), (True, False, False), (True, True, False), (True, False, True),
], ids=('catalog', 'accepted-source-name', 'localized-kpi-headings', 'repair-missing-maturity'))
def test_provider_ccc_rows_survive_final_builder_database_reopen_and_exports(
        monkeypatch, tmp_path, noncatalog_source, localized_kpi_headings, missing_maturity):
    sections = provider_sections("ar")
    if localized_kpi_headings:
        # Run the language audit/repair boundary before freeze and export.
        original_pillars = sections['pillars']
        _, issues = application._audit_doc_quality(sections, 'technical', 'ar', 'consulting')
        application._targeted_section_repair(
            sections, [flag for flag in issues if flag == 'consulting_register_missing'],
            'technical', 'ar', 'cyber', 'NCA ECC', 'الجهة', '', '', 'consulting')
        assert sections['pillars'] == original_pillars
    source_headers, source_rows = {}, {}
    evidence = {}
    if noncatalog_source:
        from tests.test_pr146_arabic_source_preservation import (
            _structural_sections, _structural_confidence_fixture, _environment_additions)
        from release_engine_v3.canonical_document import parse_saved_markdown_structure
        sections['kpis'] = _structural_sections()['kpis']
        if localized_kpi_headings:
            # The accepted name describes compliance with encryption. The
            # immutable formula measures encrypted datasets / all datasets.
            original_name = next(row['indicator'] for _, row in _canonicalize_provider_tables(
                sections['kpis'], 'kpi_main', lang='ar')[1] if 'نسبة تشفير البيانات الحساسة' in row['indicator'])
            sections['kpis'] = sections['kpis'].replace(original_name, 'نسبة امتثال تشفير مجموعات البيانات الحساسة')
            sections['kpis'] = sections['kpis'].replace(
                '#### دليل تقييم المؤشر رقم 1:', '#### دليل تقييم المؤشر رقم \u200f٠١\u200f：', 1,
            ).replace(
                '#### دليل تقييم المؤشر رقم 2:', '#### KPI #2 Assessment Guide:', 1,
            )
        sections['confidence'] = _structural_confidence_fixture()
        if missing_maturity:
            from tests.test_pr146_arabic_source_preservation import (
                _bounded_maturity_reply, _contract_context,
            )
            source = _structural_confidence_fixture(trajectory=False).replace(
                'مستوى النضج الحالي تطويري ويتطلب إثبات التنفيذ الفعلي للضوابط.',
                'يتطلب إثبات التنفيذ الفعلي للضوابط مراجعة سجل المخرجات.')
            sections['confidence'] = source

            def provider(prompt, **options):
                assert options.get('structured_maturity') is True
                assert 'مستوى النضج الحالي: المستوى 2.' in prompt
                return _bounded_maturity_reply(intent='progress')

            with monkeypatch.context() as repair:
                repair.setattr(application, 'generate_ai_content', provider)
                assert application._pr146_repair_structural_provider_section(
                    sections, 'confidence', 'ar', _contract_context())
            assert sections['confidence'].startswith(source + '\n\n')
            assert not application._pr146_confidence_contract_defects(
                sections['confidence'], 'ar', 'consulting')
        if missing_maturity:
            threat, business, matrix = _environment_additions().split('\n\n')
            original = '\n\n'.join((sections['environment'], threat, business))
            # Exercise the exact save-blocking stage without a provider call.
            # The model supplied all cells but omitted the optional edge
            # pipes and blank-lined the Markdown rows.
            provider_matrix = '\n\n'.join(line.strip('|').strip() for line in matrix.splitlines())
            expected = matrix.replace('|---|---|---|---|---|', '| --- | --- | --- | --- | --- |')
            with monkeypatch.context() as provider:
                provider.setattr(application, 'generate_ai_content', lambda *a, **kw: provider_matrix)
                sections['environment'] = application._pr146_recover_provider_environment(
                    original, 'ملف الجهة', SELECTED_FRAMEWORKS)
            assert sections['environment'] == original + '\n\n' + expected
        elif not localized_kpi_headings:
            threat, business, matrix = _environment_additions().split('\n\n')
            original = sections['environment'] + '\n\n' + threat + '\n\n' + matrix
            replies = iter(('استجابة قصيرة.', business))
            with monkeypatch.context() as provider:
                provider.setattr(application, 'generate_ai_content', lambda *a, **kw: next(replies))
                sections['environment'] = application._pr146_recover_provider_environment(
                    original, 'ملف الجهة', SELECTED_FRAMEWORKS)
            assert sections['environment'] == original + '\n\n' + business
        else:
            sections['environment'] += '\n\n' + _environment_additions()
        if localized_kpi_headings:
            # A full source observation legitimately occupies five native 8pt lines.
            sections['environment'] = sections['environment'].replace(
                'سجل الخدمة 3', 'لم تتوفر معلومة موثقة في بيانات التقييم؛ خطوة التحقق المقترحة: '
                'مراجعة سجل التفويض وتوثيق نتيجة التحقق مع مالك العملية')
        evidence = {k: sections[k] for k in ('kpis', 'confidence', 'environment')}
        for section, expected_schemas in (
                ('environment', ['provider_environment']),
                ('confidence', ['provider_success_factors', 'provider_risks']),
                ('kpis', ['provider_guide'] * 12)):
            raw = evidence[section]
            if section == 'kpis':
                raw = raw.split('### أدلة تقييم مؤشرات الأداء', 1)[1]
            flow, error = parse_saved_markdown_structure(raw)
            assert not error
            tables = [item for item in flow if item['kind'] == 'table']
            assert len(tables) == len(expected_schemas)
            for schema, table in zip(expected_schemas, tables):
                source_headers[schema] = table['header']
                source_rows.setdefault(schema, []).extend(table['rows'])
        third_title = 'إدارة الهوية والوصول وحماية البيانات'
        sections['pillars'] = sections['pillars'].replace(
            '### الهوية وحماية البيانات', '### الركيزة 3: ' + third_title)
        if localized_kpi_headings:
            # A real source need not limit its preface to two paragraphs or
            # leave a blank line before the table. Retain its follow-up too.
            start = sections['pillars'].index('### الركيزة 3: ')
            table = sections['pillars'].index('|', start)
            notes = ('يراجع فريق الهوية حدود صلاحيات PAM قبل اعتماد العينة.\n\n'
                     'يسجل مسؤول التدقيق قرار مراجعة هوية الخدمة في النظام.\n')
            sections['pillars'] = sections['pillars'][:table] + notes + sections['pillars'][table:]
            next_heading = sections['pillars'].index('\n### ', table)
            sections['pillars'] = (sections['pillars'][:next_heading] +
                                    '\nيتابع فريق المراجعة معالجة الاستثناءات بعد الاختبار.\n' +
                                    sections['pillars'][next_heading:])
        catalog_name = 'غياب وظيفة CISO وهيكل حوكمة الأمن السيبراني'
        accepted_name = 'غياب سياسة الأمن السيبراني الموحدة للجهة'
        assert catalog_name in sections['gaps'] and catalog_name in sections['traceability']
        for key in ('gaps', 'traceability'):
            sections[key] = sections[key].replace(catalog_name, accepted_name)
    expected_source = copy.deepcopy(sections)
    legacy = dict(sections)
    legacy_counts, legacy_evidence = application._audit_strategy_row_traceability(
        legacy, {}, provider_owned=False)
    assert sum(legacy_counts.values()) > 0
    assert '<!-- trace:' in legacy['vision'] and '<!-- trace:' in legacy['kpis']
    if noncatalog_source:
        # Replaying a previously annotated section must also preserve the
        # row's facts while moving its recognized annotation out of view.
        sections['vision'] = legacy['vision']
    _, row_evidence = application._audit_strategy_row_traceability(
        sections, {}, provider_owned=True)
    assert row_evidence == legacy_evidence
    assert '<!-- trace:' not in ''.join(sections.values())
    assert _expected_provider_tables(sections) == _expected_provider_tables(expected_source)
    if not noncatalog_source:
        assert sections == expected_source
    artifact = _build(sections, provider_evidence_sources=evidence)
    assert artifact.get("sealed"), artifact.get("blocking_errors")
    assert not artifact.get("blocking_errors"), artifact.get("blocking_errors")
    assert artifact["contract_meta"]["requested_frameworks"] == CANONICAL_FRAMEWORKS
    for section in OPERATIONAL_SECTIONS:
        assert _cloud_rows(artifact["sections"][section]), section
        assert any(PROVIDER_MARKER in row for row in _cloud_rows(artifact["sections"][section])), section

    persisted = build_persist_blob_from_generation_art(artifact)
    assert persisted and persisted["frozen_artifact_complete"]
    assert '<!-- trace:' not in json.dumps(persisted['artifact']['legacy_sections'])

    assert persisted["artifact"]["final_markdown_view"] == artifact["final_markdown"]
    if noncatalog_source:
        assert set(persisted['artifact']['quality_results']['provider_evidence_sections']) == {'kpi_guides', 'confidence', 'environment'}
        from release_engine_v3.pr146_source_traceability import REFERENCE_KEY
        saved_reference = persisted['artifact']['quality_results'][REFERENCE_KEY]
        assert saved_reference['stage'] == 'bound'
        assert any(row['gap_name'] == accepted_name
                   and row['capability'] == 'حوكمة CISO والمسؤولية المشتركة في السحابة'
                   for row in saved_reference['expected_rows'])
        (tmp_path / 'source-trace-reference-persisted.json').write_text(
            json.dumps(persisted, ensure_ascii=False), encoding='utf-8')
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
    if missing_maturity:
        from release_engine_v3.pr146_maturity import projection_facts

        assert projection_facts(reopened["sections"]["confidence"]).complete
        assert 'مستوى النضج الحالي: المستوى 2.' in reopened["sections"]["confidence"]
        assert 'المستوى 3 خلال 18 شهراً' in reopened["sections"]["confidence"]
    if noncatalog_source:
        from release_engine_v3.pr146_source_traceability import source_traceability_from_artifact
        frozen = reopened.get('rel3_artifact')
        assert frozen is not None
        assert source_traceability_from_artifact(frozen) == saved_reference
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
        export_kwargs = {"filename": "pr146-provider-strategy.docx", "lang": "ar", "domain": "cyber",
                         "selected_frameworks": list(SELECTED_FRAMEWORKS)}
        if noncatalog_source and route == 'pdf':
            if localized_kpi_headings:
                export_kwargs.pop('selected_frameworks')
            else:
                export_kwargs['selected_frameworks'] = ['NCA ECC', 'NCA DCC']
        export, evidence = rel3_export_authoritative(
            route, reopened, backend=backend,
            flags={"rel3": True, "rel31": True, "rel32": True}, export_kwargs=export_kwargs,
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
    if localized_kpi_headings:
        assert not any('Consulting Insight:' in text or 'no accountable owner' in text
                       for text in visible.values())
        assert 'قرارات المالك والمزود' in visible['docx']
        assert 'الأثر على العمليات' in visible['docx']
        from release_engine_v3.pr146_pdf_environment_layout import verified_environment_cells
        table = {'header': source_headers['provider_environment'], 'rows': source_rows['provider_environment']}
        target = {(2, 2)}
        pdf = routes['pdf'].pdf_bytes
        assert verified_environment_cells(pdf, table, target, 5) == target
        assert not verified_environment_cells(pdf, table, target, 4)
        # A duplicate or a change to any row invalidates the full-table association.
        changed = copy.deepcopy(table)
        changed['rows'][1][1] = 'اسم حالة مختلفة'
        assert not verified_environment_cells(pdf, changed, target, 5)
        repeated = dict(table, rows=table['rows'] + table['rows'])
        assert not verified_environment_cells(pdf, repeated, target, 5)

    assert all('trace:section=' not in text and 'src=bank_fallback' not in text
               for text in visible.values())
    _assert_actual_provider_tables(routes, expected_source, source_headers, source_rows)
    if noncatalog_source:
        for route, text in visible.items():
            maturity_phrase = 'مستوى النضج المستهدف' if missing_maturity else 'مسار تطور النضج'
            for phrase in ('تزيد التهديدات', 'تعتمد استمرارية الأعمال', '78%',
                           'تعكس مبررات التقييم', 'مستوى النضج الحالي', maturity_phrase):
                assert phrase in text, (route, phrase)
        _assert_native_pdf_third_pillar_heading(routes['pdf'].pdf_bytes, third_title)
        _assert_native_pillar_narratives(routes, expected_source['pillars'])
        _assert_saved_framework_scope(routes['docx'].docx_bytes, routes['pdf'].pdf_bytes)
        _assert_native_trace_pair_tampering_blocked(routes, reopened, accepted_name)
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


def test_frozen_pillar_narrative_keeps_authored_subheadings_without_markdown_residue():
    from professional_strategy_render import _frozen_pillar_blocks

    header = schema_header_labels('pillar_initiatives', 'ar')
    grid = '\n'.join(['| ' + ' | '.join(row) + ' |'
                      for row in (header, ['---'] * len(header), ['x'] * len(header))])
    markdown = ('### عنوان الركيزة\n\n**أثر الإجراء** مع PAM وservice_ID. <!-- trace:unit=test -->'
                '\n---\n\n#### جدول المبادرات\n\n*السجل* مع _المالك_.\n' + grid +
                '\n\n#### متابعة الدليل\n\nيراجع الفريق عمل المصادقة.')
    table = {'preserved_frozen_provider': True}
    block, = _frozen_pillar_blocks(markdown, [('جدول المبادرات', table)])
    assert block == {'title': 'عنوان الركيزة', 'table': table,
                     'paragraphs': ['أثر الإجراء مع PAM وservice_ID.', 'جدول المبادرات', 'السجل مع المالك.'],
                     'trailing_paragraphs': ['متابعة الدليل', 'يراجع الفريق عمل المصادقة.']}


def _assert_native_pillar_narratives(routes, source):
    """Every source paragraph must be drawn once after its own heading and before its table."""
    from docx.table import Table
    from docx.text.paragraph import Paragraph
    from release_engine_v3.canonical_document import parse_saved_markdown_structure

    parts, error = parse_saved_markdown_structure(source)
    assert not error
    pillars = {}
    owner, side = None, 'before'
    for part in parts:
        if part['kind'] == 'heading':
            owner = part['text'] if part['level'] == 3 else None
            if owner:
                pillars[owner] = {'before': [], 'after': []}
                side = 'before'
        elif part['kind'] == 'prose' and owner:
            pillars[owner][side].append(part['text'])
        elif part['kind'] == 'table':
            side = 'after'
    assert len(pillars) == 4 and all(item['before'] for item in pillars.values())

    word = [event for event in Document(BytesIO(routes['docx'].docx_bytes)).iter_inner_content()
            if isinstance(event, Table) or event.text.strip()]
    table_headers = schema_header_labels('pillar_initiatives','ar')
    for heading, item in pillars.items():
        paragraphs = item['before']
        index, = [n for n,event in enumerate(word) if isinstance(event,Paragraph) and event.text == heading]
        assert [p.text for p in word[index+1:index+1+len(paragraphs)]] == paragraphs
        table = word[index+1+len(paragraphs)]
        assert isinstance(table, Table) and [c.text for c in table.rows[0].cells] == table_headers
        after_table = index + 2 + len(paragraphs)
        assert [p.text for p in word[after_table:after_table+len(item['after'])]] == item['after']

    def locations(source):
        words = source.split()
        spellings = {}
        def visual(start, stop):
            if (start, stop) not in spellings:
                phrase = reshape(' '.join(words[start:stop]))
                spellings[start, stop] = {_pdf_cell_key(get_display(phrase, base_dir=d)) for d in ('R', 'L')}
            return spellings[start, stop]
        found = []
        for index, (position, _) in enumerate(lines):
            start = 0
            for _, value in lines[index:index+len(words)]:
                for stop in range(start+1, len(words)+1):
                    if value in visual(start, stop):
                        start = stop
                        break
                else:
                    break
                if start == len(words):
                    found.append(position)
                    break
        return found

    lines, tables = [], []
    with fitz.open(stream=routes['pdf'].pdf_bytes, filetype='pdf') as doc:
        for page in doc:
            traces = page.get_texttrace()
            for block in page.get_text('dict')['blocks']:
                for line in block.get('lines', []):
                    rect = fitz.Rect(line['bbox']) + (-.1, -.1, .1, .1)
                    glyphs = [(x, chr(code)) for span in traces for code, glyph, (x,y), _ in span['chars']
                              if glyph and rect.contains(fitz.Point(x, y))]
                    visual = ''.join(char for _, char in sorted(glyphs))
                    lines.append(((page.number, line['bbox'][1]), _pdf_cell_key(visual)))
            for table in page.find_tables(strategy='lines').tables:
                rows = table.extract()
                if rows and [_pdf_cell_key(_pdf_logical_cell(c)) for c in rows[0]] == [
                        _pdf_cell_key(h) for h in table_headers]:
                    tables.append((page.number,table.bbox[1]))
    lines.sort(key=lambda entry: entry[0])
    for heading, item in pillars.items():
        start, = locations(heading)
        stop = min(position for position in tables if position > start)
        for paragraph in item['before']:
            position, = locations(paragraph)
            assert start < position < stop, (heading, 'paragraph outside its own initiative block')
            start = position
        for paragraph in item['after']:
            position, = locations(paragraph)
            assert position > stop, (heading, 'follow-up precedes its initiative table')
            stop = position


def _assert_saved_framework_scope(word_bytes, pdf_bytes):
    """Each selected label and its complete description precede Methodology in both files."""
    from collections import defaultdict
    titles = ('النطاق والأطر المرجعية المعتمدة', 'المنهجية')
    word = [p.text.strip() for p in Document(BytesIO(word_bytes)).paragraphs if p.text.strip()]
    paragraphs = word[word.index(titles[0]) + 1:word.index(titles[1])]
    selected = [paragraph.split()[1] for paragraph in paragraphs if paragraph.startswith('NCA ')]
    assert Counter(selected) == Counter({'ECC': 1, 'CCC': 1, 'DCC': 1})

    anchors, painted = {}, defaultdict(list)
    with fitz.open(stream=pdf_bytes, filetype='pdf') as document:
        for page in document:
            for block in page.get_text('dict')['blocks']:
                for line in block.get('lines', []):
                    label = _pdf_cell_key(''.join(span['text'] for span in line['spans']))
                    for title in titles:
                        if label == _pdf_cell_key(title):
                            anchors[title] = (page.number, line['bbox'][1], line['bbox'][3])
            for span in page.get_texttrace():
                for code, _, (x, y), _ in span['chars']:
                    if 60 < y < page.rect.height - 50:
                        painted[page.number, round(y, 1)].append((x, chr(code)))
    start, end = anchors[titles[0]], anchors[titles[1]]
    lines = [''.join(char for _, char in sorted(glyphs)) for position, glyphs in sorted(painted.items())
             if (start[0], start[2]) < position < (end[0], end[1])]
    cursor = 0
    for paragraph in paragraphs:
        words = paragraph.split()
        while words:
            assert cursor < len(lines), paragraph
            actual = _pdf_cell_key(lines[cursor])
            for count in range(1, len(words) + 1):
                phrase = ' '.join(words[:count])
                if actual in {_pdf_cell_key(get_display(reshape(phrase), base_dir=base)) for base in ('R', 'L')}:
                    break
            else:
                pytest.fail(f'Framework scope differs at paragraph {paragraph!r}, physical line {cursor}')
            words = words[count:]
            cursor += 1
    assert cursor == len(lines), 'unexpected extra native scope paragraph'


def _assert_native_pdf_third_pillar_heading(payload, title):
    from release_engine.rel27_export_checks import check_missing_pillars
    from release_engine.rel28_route_evidence import check_pillars_after_strategic_heading

    checks = (check_missing_pillars, check_pillars_after_strategic_heading)
    text = extract_pdf_visible_text(payload)
    assert all(not check(text, domain='cyber') for check in checks)
    with fitz.open(stream=payload, filetype='pdf') as doc:
        matches = [(page.number, line) for page in doc
                   for block in page.get_text('dict')['blocks'] if block['type'] == 0
                   for line in block['lines']
                   if title in unicodedata.normalize(
                       'NFKC', ''.join(span['text'] for span in line['spans']))]
        assert len(matches) == 1
        number, line = matches[0]
        page = doc[number]
        assert page.rect.contains(fitz.Rect(line['bbox']))
        assert all('Bold' in span['font'] for span in line['spans'])
        # Remove just the visible heading from real returned bytes. Other
        # initiatives and source mentions cannot supply the missing title.
        page.add_redact_annot(fitz.Rect(line['bbox']))
        page.apply_redactions()
        without_heading = extract_pdf_visible_text(doc.tobytes())
    assert check_missing_pillars(without_heading, domain='cyber') == ['missing_pillars']
    assert check_pillars_after_strategic_heading(without_heading, domain='cyber') == [
        'missing_pillars_after_heading']


def _assert_native_trace_pair_tampering_blocked(routes, reopened, accepted_name):
    from release_engine_v3.evidence.evidence_validator import validate_returned_export_bytes
    from release_engine_v3.rel32_frozen_artifact_persist import final_document_artifact_from_dict
    frozen = final_document_artifact_from_dict(reopened['rel3_artifact'])

    def rejected(route, raw):
        result = copy.deepcopy(routes[route])
        result.bytes_data = raw
        setattr(result, route + '_bytes', raw)
        result.returned_bytes_sha256 = result.evidence_bytes_sha256 = hashlib.sha256(raw).hexdigest()
        result.returned_equals_evidence_bytes = True
        evidence = validate_returned_export_bytes(result, frozen, route=route)
        assert not evidence.export_return_allowed
        assert any('provider_source_traceability:' in error for error in evidence.blocking_errors), evidence.blocking_errors

    # Keep every name in the Word document, but exchange its actual gap-cell
    # association. A whole-document occurrence check would incorrectly pass.
    word = Document(BytesIO(routes['docx'].docx_bytes))
    trace = next(table for table in word.tables
                 if [cell.text for cell in table.rows[0].cells] == schema_header_labels('trace_fw_gap', 'ar'))
    governance = next(row for row in trace.rows[1:] if row.cells[2].text == accepted_name)
    other = trace.rows[1]
    governance.cells[2].text, other.cells[2].text = other.cells[2].text, governance.cells[2].text
    altered = BytesIO()
    word.save(altered)
    rejected('docx', altered.getvalue())

    # Remove only the actual PDF trace gap cell. The accepted source gap and
    # its guide still contain the name, so they cannot satisfy this evidence.
    finder_options = {'strategy': 'lines'}
    if 'use_layout' in inspect.signature(fitz.table.find_tables).parameters:
        finder_options['use_layout'] = False
    changed = False
    with fitz.open(stream=routes['pdf'].pdf_bytes, filetype='pdf') as pdf:
        for page in pdf:
            for table in page.find_tables(**finder_options).tables:
                rows = table.extract()
                if not rows or [_pdf_cell_key(_pdf_logical_cell(cell)) for cell in rows[0]] != [
                        _pdf_cell_key(cell) for cell in schema_header_labels('trace_fw_gap', 'ar')]:
                    continue
                for index, row in enumerate(rows[1:], 1):
                    if _pdf_cell_key(_pdf_logical_cell(row[2])) == _pdf_cell_key(accepted_name):
                        rectangle = fitz.Rect(table.rows[index].cells[2])
                        rectangle.x0 += 1
                        rectangle.y0 += 1
                        rectangle.x1 -= 1
                        rectangle.y1 -= 1
                        page.add_redact_annot(rectangle, fill=(1, 1, 1))
                        changed = True
            if changed:
                page.apply_redactions(images=0, graphics=0)
                break
        assert changed
        rejected('pdf', pdf.tobytes())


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


# Source-specific traceability uses the same required CI module as the saved
# artifact lifecycle checks. These compact facts reproduce the live naming
# conflict without embedding the user's strategy or inventing registry rows.
def _source_trace_case():
    from release_engine_v3.pr146_source_traceability import create_source_traceability_reference
    facts = [
        ('غياب سياسة الأمن السيبراني الموحدة', 'سياسة أمن سيبراني غير معتمدة وفق NCA ECC', 'حوكمة الأمن السيبراني', 'NCA ECC'),
        ('قصور في التحكم في الوصول المميز', 'مراجعات الصلاحيات والوصول المميز غير مكتملة وفق NCA ECC', 'التحكم في الوصول وإدارة الهوية', 'NCA ECC'),
        ('ضعف آليات تصنيف البيانات', 'تصنيف البيانات الحساسة غير مكتمل وفق NCA DCC', 'تصنيف البيانات', 'NCA DCC'),
        ('قصور ضوابط أمن الحوسبة السحابية', 'تقييم مزودي الخدمات السحابية غير مكتمل وفق NCA CCC', 'ضوابط أمن الحوسبة السحابية', 'NCA CCC'),
        ('غياب برنامج إدارة الثغرات الأمنية', 'معالجة الثغرات والتحديثات الأمنية غير منظمة وفق NCA ECC', 'إدارة الثغرات الأمنية', 'NCA ECC'),
        ('ضعف منع فقدان البيانات', 'أدوات منع تسرب البيانات غير مكتملة وفق NCA DCC', 'منع فقدان البيانات', 'NCA DCC'),
        ('قصور في سجلات المراقبة والتدقيق', 'سجلات الأحداث الأمنية والمراقبة المركزية غير مكتملة وفق NCA ECC', 'المراقبة والتدقيق', 'NCA ECC'),
        ('ضعف ضوابط أمن البيانات في البيئة السحابية', 'غياب آليات التشفير وإدارة المفاتيح وفق NCA CCC وNCA DCC', 'التشفير وإدارة المفاتيح', 'NCA CCC'),
        ('غياب برنامج التوعية الأمنية', 'برنامج التوعية والتدريب الأمني غير مكتمل وفق NCA ECC', 'التوعية والتدريب الأمني', 'NCA ECC'),
        ('قصور في خطة الاستجابة للحوادث', 'خطة الاستجابة للحوادث غير مختبرة وفق NCA ECC', 'الاستجابة للحوادث', 'NCA ECC'),
    ]
    sections = provider_sections()
    gaps = ['## تحليل الفجوات', '', '| # | الفجوة | الوصف | الأولوية | الحالة |', '|---|---|---|---|---|']
    gaps += [f'| {i} | {name} | {description} | عالية | مفتوحة |'
             for i, (name, description, _, _) in enumerate(facts, 1)]
    for i, (name, _, _, _) in enumerate(facts, 1):
        gaps += ['', f'#### دليل تنفيذ الفجوة رقم {i}: {name}', '',
                 '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |',
                 '|---|---|---|---|---|']
        gaps += [f'| {step} | مراجعة أدلة المعالجة الخاصة بالفجوة واعتماد نتائج الاختبار {i}.{step} | مالك الضابط | الشهر {step} | محضر تحقق مستقل {i}.{step} |'
                 for step in range(1, 5)]
    sections['gaps'] = '\n'.join(gaps) + '\n'
    _, initiatives, errors = _canonicalize_provider_tables(
        sections['traceability'], 'trace_fw_init', lang='ar')
    assert not errors
    trace = ['## مصفوفة تتبع الأطر المرجعية', '',
             '| الإطار | المبادرة | المؤشر | المخاطر |', '|---|---|---|---|']
    trace += ['| ' + ' | '.join(row[key] for key in ('framework', 'initiative', 'metric', 'risk')) + ' |'
              for _, row in initiatives]
    trace += ['', '| الإطار المرجعي | مجال القدرة | الفجوة |', '|---|---|---|']
    trace += [f'| {framework} | {capability} | {name} (فجوة #{i}) |'
              for i, (name, _, capability, framework) in enumerate(facts, 1)]
    sections['traceability'] = '\n'.join(trace) + '\n'
    reference = create_source_traceability_reference(
        sections['gaps'], domain='cyber', lang='ar', document_type='strategy',
        doc_subtype='technical', generation_mode='consulting',
        requested_frameworks=SELECTED_FRAMEWORKS)
    return sections, reference


def _source_trace_artifact(sections, reference):
    from release_engine_v3.canonical_document import build_final_document_artifact, freeze_artifact
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY
    return freeze_artifact(build_final_document_artifact({
        'sections': copy.deepcopy(sections), 'domain': 'cyber', 'language': 'ar',
        'contract_meta': {'domain': 'cyber', 'lang': 'ar', 'document_type': 'strategy',
                          'doc_subtype': 'technical', 'selected_frameworks': SELECTED_FRAMEWORKS,
                          REFERENCE_KEY: copy.deepcopy(reference)},
        '_rel32_backend': {'domain': 'cyber', 'selected_frameworks': SELECTED_FRAMEWORKS,
                           'provider_strategy_sections': copy.deepcopy(sections),
                           REFERENCE_KEY: copy.deepcopy(reference)},
    }, strategy_id='pr146-source-trace-reference'))


def test_source_trace_reference_accepts_original_names_without_catalog_rewrite():
    from release_engine_v3.pr146_source_traceability import (
        bind_source_traceability_reference, validate_source_traceability,
    )
    from release_engine.rel31_content_substance_checks import check_traceability_bad_mappings
    sections, reference = _source_trace_case()
    before = copy.deepcopy(sections)
    assert check_traceability_bad_mappings(sections['traceability'], domain='cyber')
    assert validate_source_traceability(reference, sections['traceability']) == []
    bound = bind_source_traceability_reference(reference, sections)
    assert len(bound['expected_rows']) == 10
    assert sections == before
    # Accepted legacy cells need no new ID annotation; their exact unique name
    # is bound internally to the immutable source identity.
    without_ids = re.sub(r' \(فجوة #\d+\)', '', sections['traceability'])
    assert validate_source_traceability(reference, without_ids) == []


@pytest.mark.parametrize('before,after,code', [
    ('غياب سياسة الأمن السيبراني الموحدة (فجوة #1)', 'ضعف آليات تصنيف البيانات (فجوة #3)', 'family_mismatch'),
    ('ضعف آليات تصنيف البيانات (فجوة #3)', 'قصور في التحكم في الوصول المميز (فجوة #2)', 'family_mismatch'),
    ('قصور في خطة الاستجابة للحوادث (فجوة #10)', 'قصور في سجلات المراقبة والتدقيق (فجوة #7)', 'family_mismatch'),
    ('ضعف آليات تصنيف البيانات (فجوة #3)', 'ضعف آليات تصنيف البيانات (فجوة #2)', 'gap_identity_mismatch'),
    ('قصور في خطة الاستجابة للحوادث (فجوة #10)', 'ضعف IAM السحابي وإقامة البيانات عبر البيئات السحابية', 'gap_identity_mismatch'),
    ('| NCA DCC | تصنيف البيانات |', '| NCA CCC | تصنيف البيانات |', 'framework_mismatch'),
    ('| تصنيف البيانات |', '| معالجة البيانات الحساسة |', 'family_mismatch'),
    ('| تصنيف البيانات |', '| تصنيف البيانات والتشفير |', 'capability_ambiguous'),
])
def test_source_trace_reference_keeps_real_identity_family_framework_errors(before, after, code):
    from release_engine_v3.pr146_source_traceability import validate_source_traceability
    sections, reference = _source_trace_case()
    assert before in sections['traceability']
    bad = sections['traceability'].replace(before, after, 1)
    assert any(code in error for error in validate_source_traceability(reference, bad))


def test_source_trace_reference_rejects_duplicate_pairs_and_changed_source():
    from release_engine_v3.pr146_source_traceability import (
        SourceTraceabilityError, bind_source_traceability_reference,
        validate_source_traceability, validate_source_reference,
    )
    sections, reference = _source_trace_case()
    row = next(line for line in sections['traceability'].splitlines() if '(فجوة #1)' in line)
    assert any('duplicate_or_conflicting_pair' in error for error in
               validate_source_traceability(reference, sections['traceability'] + row + '\n'))
    changed = {**sections, 'gaps': sections['gaps'].replace('عالية', 'منخفضة', 1)}
    assert 'provider_source_traceability:accepted_source_changed' in validate_source_reference(reference, changed)
    with pytest.raises(SourceTraceabilityError):
        bind_source_traceability_reference(reference, changed)
    corrupted = copy.deepcopy(reference)
    corrupted['accepted_rows'][0]['name'] = 'اسم مخترع'
    assert validate_source_reference(corrupted) == ['provider_source_traceability:reference_digest_mismatch']


def test_source_trace_reference_requires_every_accepted_gap_without_merged_ids():
    from release_engine_v3.pr146_source_traceability import validate_source_traceability
    sections, reference = _source_trace_case()
    dropped = '\n'.join(line for line in sections['traceability'].splitlines()
                        if '(فجوة #10)' not in line)
    assert any('accepted_gap_links_missing:10' in error
               for error in validate_source_traceability(reference, dropped))
    joined = sections['traceability'].replace('ضعف منع فقدان البيانات (فجوة #6)',
        'ضعف منع فقدان البيانات وضعف ضوابط أمن البيانات في البيئة السحابية (فجوة #6 + #8)')
    assert any('gap_identity_mismatch' in error for error in validate_source_traceability(reference, joined))


def test_source_trace_reference_accepts_audit_log_phrase_with_independent_source_evidence():
    from release_engine_v3.pr146_source_traceability import validate_source_traceability
    sections, reference = _source_trace_case()
    trace = sections['traceability'].replace('| المراقبة والتدقيق |', '| المراقبة وسجلات التدقيق |')
    assert validate_source_traceability(reference, trace) == []
    assert any('family_mismatch' in error for error in validate_source_traceability(
        reference, trace.replace('قصور في سجلات المراقبة والتدقيق (فجوة #7)',
                                 'غياب سياسة الأمن السيبراني الموحدة (فجوة #1)')))
    assert any('capability_ambiguous' in error for error in validate_source_traceability(
        reference, trace.replace('| المراقبة وسجلات التدقيق |', '| المراقبة |')))


def test_source_trace_reference_requires_independent_cloud_sovereignty_evidence():
    from release_engine_v3.pr146_source_traceability import create_source_traceability_reference, validate_source_traceability
    sections, _ = _source_trace_case()
    original = 'سياسة أمن سيبراني غير معتمدة وفق NCA ECC'
    generic = 'لم تعتمد الجهة سياسة واضحة للأمن المؤسسي مع متابعة متطلبات NCA CCC العامة.'
    sections['gaps'] = sections['gaps'].replace(original, generic)
    def reference():
        return create_source_traceability_reference(
            sections['gaps'], domain='cyber', lang='ar', document_type='strategy',
            doc_subtype='technical', generation_mode='consulting', requested_frameworks=SELECTED_FRAMEWORKS)
    trace = sections['traceability'].replace('| NCA ECC | حوكمة الأمن السيبراني |',
                                              '| NCA CCC | حوكمة السحابة وتوطين البيانات |')
    assert any('capability_qualifier_unsupported' in error
               for error in validate_source_traceability(reference(), trace))
    ordinary = trace.replace('حوكمة السحابة وتوطين البيانات', 'حوكمة الأمن السيبراني')
    assert validate_source_traceability(reference(), ordinary) == []
    sections['gaps'] = sections['gaps'].replace(generic,
        'لم تعتمد الجهة سياسة حوكمة السحابة وتوطين البيانات وإقامة النسخ داخل المنطقة المعتمدة وفق NCA CCC.')
    assert validate_source_traceability(reference(), trace) == []


def test_source_trace_reference_rejects_mixed_nonselected_framework_claims():
    from release_engine_v3.pr146_source_traceability import validate_source_traceability
    sections, reference = _source_trace_case()
    for label in ('ISO 27001', 'NCA ECC / ISO 27001', 'NCA ECC / NIST CSF', 'NCA ECC / UNKNOWN STANDARD'):
        trace = sections['traceability'].replace('| NCA ECC | حوكمة الأمن السيبراني |',
                                                 f'| {label} | حوكمة الأمن السيبراني |')
        assert any('framework_mismatch' in error for error in validate_source_traceability(reference, trace))
    for label in ('NCA ECC (Essential Cybersecurity Controls)', 'NCA ECC (الضوابط الأساسية للأمن السيبراني)'):
        trace = sections['traceability'].replace('| NCA ECC | حوكمة الأمن السيبراني |',
                                                 f'| {label} | حوكمة الأمن السيبراني |')
        assert validate_source_traceability(reference, trace) == []


def test_source_trace_reference_resealed_incomplete_or_false_bound_rows_do_not_gain_authority():
    from release_engine_v3.pr146_source_traceability import (
        _seal, _sha, bind_source_traceability_reference, validate_source_reference,
        evaluate_rendered_source_traceability,
    )
    sections, reference = _source_trace_case()
    bound = bind_source_traceability_reference(reference, sections)
    incomplete = copy.deepcopy(bound)
    incomplete['expected_rows'] = incomplete['expected_rows'][:1]
    only_one = '\n'.join(line for line in sections['traceability'].splitlines()
                         if '(فجوة #' not in line or '(فجوة #1)' in line)
    incomplete['frozen_trace_source_sha256'] = _sha(only_one)
    incomplete = _seal(incomplete)
    assert validate_source_reference(incomplete, {**sections, 'traceability': only_one}, require_bound=True)
    assert evaluate_rendered_source_traceability(incomplete, only_one)
    wrong = copy.deepcopy(bound)
    wrong['expected_rows'][0]['gap_id'] = '3'
    wrong['expected_rows'][0]['gap_name'] = reference['accepted_rows'][2]['name']
    assert validate_source_reference(_seal(wrong), sections, require_bound=True)
    # A re-sealed, semantically plausible capability rename still cannot
    # override the separately retained frozen source tuple.
    stale = copy.deepcopy(bound)
    stale['expected_rows'][0]['capability'] = 'حوكمة السياسات'
    assert any('frozen_trace_tuple_mismatch' in error
               for error in validate_source_reference(_seal(stale), sections, require_bound=True))


@pytest.mark.parametrize('field,value', [('lang', 'en'), ('domain', 'data'),
                                      ('generation_mode', 'drafting'), ('doc_subtype', 'executive'),
                                      ('requested_frameworks', ['NCA ECC', 'NCA DCC'])])
def test_source_trace_reference_has_no_scope_defaults(field, value):
    from release_engine_v3.pr146_source_traceability import (
        SourceTraceabilityError, create_source_traceability_reference,
    )
    sections, _ = _source_trace_case()
    kwargs = dict(domain='cyber', lang='ar', document_type='strategy', doc_subtype='technical',
                  generation_mode='consulting', requested_frameworks=SELECTED_FRAMEWORKS)
    kwargs[field] = value
    with pytest.raises(SourceTraceabilityError, match='scope_invalid'):
        create_source_traceability_reference(sections['gaps'], **kwargs)


def test_source_trace_reference_reaches_real_compiler_and_canonical_dqs():
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY, bind_source_traceability_reference
    from release_engine_v3.rel32_compiler import compile_canonical_strategy_document
    from release_engine_v3.document_quality_spec import evaluate_document_quality
    sections, reference = _source_trace_case()
    result = compile_canonical_strategy_document(sections, request_context={
        'domain': 'cyber', 'lang': 'ar', 'backend': {
            'selected_frameworks': SELECTED_FRAMEWORKS,
            'provider_strategy_sections': copy.deepcopy(sections), REFERENCE_KEY: reference}})
    assert not [error for error in result.blocking_errors if 'trace' in error], result.blocking_errors
    bound = bind_source_traceability_reference(reference, sections)
    report = evaluate_document_quality(canonical_artifact={
        'sections': sections, 'quality_results': {REFERENCE_KEY: bound}}, domain='cyber')
    assert report['section_results']['traceability']['passed'], report['blocking_errors']
    assert sections['gaps'] == _source_trace_case()[0]['gaps']


def test_source_trace_reference_survives_real_saved_artifact_round_trip():
    from release_engine_v3.pr146_source_traceability import (
        REFERENCE_KEY, source_traceability_from_artifact, validate_source_reference,
    )
    from release_engine_v3.rel32_frozen_artifact_persist import final_document_artifact_from_dict
    sections, reference = _source_trace_case()
    artifact = _source_trace_artifact(sections, reference)
    assert artifact.frozen, artifact.blocking_errors
    stored = json.loads(json.dumps(artifact.to_dict(), ensure_ascii=False))
    assert stored['quality_results'][REFERENCE_KEY]['stage'] == 'bound'
    restored = final_document_artifact_from_dict(stored)
    bound = source_traceability_from_artifact(restored)
    assert bound == source_traceability_from_artifact(artifact)
    assert validate_source_reference(bound, restored.legacy_sections, require_bound=True) == []


def test_source_trace_reference_owned_rehydrate_rejects_stripped_authority():
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY, SourceTraceabilityError
    from release_engine_v3.rel32_frozen_artifact_persist import (
        rehydrate_artifact_dict_from_persisted, rehydrate_frozen_from_persisted_dict,
    )
    sections, reference = _source_trace_case()
    artifact = _source_trace_artifact(sections, reference)
    stored = json.loads(json.dumps(artifact.to_dict(), ensure_ascii=False))
    owned_metadata = {REFERENCE_KEY: copy.deepcopy(reference)}
    blob = {'artifact': stored}
    reopened = rehydrate_artifact_dict_from_persisted(blob, contract_meta=owned_metadata)
    assert rehydrate_frozen_from_persisted_dict(reopened).frozen
    for kind in ('reference_only', 'whole_quality', 'authority_substitution'):
        tampered = copy.deepcopy(blob)
        if kind == 'reference_only':
            tampered['artifact']['quality_results'].pop(REFERENCE_KEY)
        elif kind == 'whole_quality':
            tampered['artifact']['quality_results'] = {}
        else:
            tampered['artifact']['legacy_sections']['gaps'] = sections['gaps'].replace('عالية', 'منخفضة', 1)
        with pytest.raises(SourceTraceabilityError):
            rehydrate_artifact_dict_from_persisted(tampered, contract_meta=owned_metadata)
        direct = {**reopened, 'rel3_artifact': tampered['artifact']}
        with pytest.raises(SourceTraceabilityError):
            rehydrate_frozen_from_persisted_dict(direct)
    # An old artifact with neither source reference nor its owned declaration
    # retains its existing saved-artifact behavior.
    legacy = copy.deepcopy(blob)
    legacy['artifact']['quality_results'] = {}
    assert rehydrate_artifact_dict_from_persisted(legacy)['sealed']


def test_source_trace_reference_rendered_scope_and_blank_presentation_lines():
    from release_engine_v3.pr146_source_traceability import (
        bind_source_traceability_reference, evaluate_rendered_source_traceability,
        source_trace_link_is_valid,
    )
    sections, reference = _source_trace_case()
    bound = bind_source_traceability_reference(reference, sections)
    trace = sections['traceability']
    assert evaluate_rendered_source_traceability(bound, trace.replace('\n', '\n\n')) == []
    unrelated = trace.replace('## مصفوفة تتبع الأطر المرجعية', '## جدول آخر')
    assert evaluate_rendered_source_traceability(bound, unrelated)
    assert evaluate_rendered_source_traceability(bound,
        '## مصفوفة تتبع الأطر المرجعية\nلا يوجد جدول\n## الملاحق\n' + unrelated)
    link = {'framework': 'NCA ECC', 'capability': 'حوكمة الأمن السيبراني',
            'gap': 'غياب سياسة الأمن السيبراني الموحدة (فجوة #1)'}
    assert source_trace_link_is_valid(reference, link)
    assert not source_trace_link_is_valid({}, link)
    assert not source_trace_link_is_valid(reference, {**link, 'gap': 'فجوة مخترعة'})


def test_source_trace_reference_preserves_nonconsecutive_ids_through_compiler_formatting():
    from release_engine_v3.pr146_source_traceability import (
        create_source_traceability_reference, source_traceability_from_artifact,
    )
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    sections, _ = _source_trace_case()
    main, guides = sections['gaps'].split('####', 1)
    main = re.sub(r'(?m)^\| (\d+) \|', lambda m: f'| {int(m[1]) * 7} |', main)
    guides = re.sub(r'دليل تنفيذ الفجوة رقم (\d+):',
                    lambda m: f'دليل تنفيذ الفجوة رقم {int(m[1]) * 7}:', '####' + guides)
    sections['gaps'] = (main + guides).replace('|---|---|---|---|---|', '| --- | --- | --- | --- | --- |')
    sections['traceability'] = re.sub(r'فجوة #(\d+)', lambda m: f'فجوة #{int(m[1]) * 7}', sections['traceability'])
    reference = create_source_traceability_reference(
        sections['gaps'], domain='cyber', lang='ar', document_type='strategy',
        doc_subtype='technical', generation_mode='consulting', requested_frameworks=SELECTED_FRAMEWORKS)
    artifact = _source_trace_artifact(sections, reference)
    assert artifact.frozen, artifact.blocking_errors
    assert inspect_gap_guides(artifact.legacy_sections['gaps']).gap_ids == tuple(str(i * 7) for i in range(1, 11))
    assert {row['gap_id'] for row in source_traceability_from_artifact(artifact)['expected_rows']} == {
        str(i * 7) for i in range(1, 11)}


def test_source_trace_reference_missing_or_stale_reference_blocks_before_export_cache(monkeypatch):
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY, REFERENCE_REQUIRED_KEY
    from release_engine_v3.orchestrator import rel3_export_with_evidence
    import release_engine_v3.orchestrator as orchestrator
    sections, reference = _source_trace_case()
    artifact = _source_trace_artifact(sections, reference)
    assert artifact.frozen, artifact.blocking_errors
    assert artifact.quality_results[REFERENCE_REQUIRED_KEY]
    def unexpected_render(*args, **kwargs):
        raise AssertionError('A stale or missing source reference must stop before render/cache')
    monkeypatch.setattr(orchestrator, 'rel3_build_render_tree', unexpected_render)
    for kind in ('missing', 'stale_source', 'stale_trace', 'tampered'):
        invalid = copy.deepcopy(artifact)
        if kind == 'missing':
            invalid.quality_results.pop(REFERENCE_KEY)
        elif kind == 'stale_source':
            invalid.legacy_sections['gaps'] = invalid.legacy_sections['gaps'].replace('عالية', 'منخفضة', 1)
        elif kind == 'stale_trace':
            invalid.legacy_sections['traceability'] += '\nتغيير لاحق'
        else:
            invalid.quality_results[REFERENCE_KEY]['expected_rows'][0]['gap_id'] = '999'
        _, evidence = rel3_export_with_evidence('preview', invalid, backend={})
        assert not evidence.export_return_allowed
        assert any('provider_source_traceability:' in error for error in evidence.blocking_errors)


@pytest.mark.parametrize('route', ['preview', 'docx', 'pdf'])
def test_source_trace_reference_checks_actual_returned_route_boundary(route, monkeypatch):
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY, bind_source_traceability_reference
    from release_engine_v3.contracts import ExportResult, FinalDocumentArtifact, ExportManifest
    from release_engine_v3.evidence.evidence_validator import validate_returned_export_bytes
    import release_engine_v3.evidence.evidence_validator as evidence_validator
    sections, reference = _source_trace_case()
    bound = bind_source_traceability_reference(reference, sections)
    artifact = FinalDocumentArtifact(
        artifact_id='trace-route-proof', strategy_id='trace-route-proof', domain='cyber', language='ar',
        document_type='strategy', strategy_type='technical', selected_frameworks=SELECTED_FRAMEWORKS,
        canonical_sections={}, quality_repairs=[], quality_results={REFERENCE_KEY: bound}, frozen=True,
        canonical_hash='source-bound-test', render_tree_hash='', export_manifest=ExportManifest(),
        blocking_errors=[], release_ready_final_passed=True, legacy_sections=sections)
    # Exercise the documented UTF-8 fallback explicitly. Third-party readers
    # may interpret these synthetic bytes differently across versions; the
    # saved-artifact lifecycle above covers actual native file extraction.
    if route in ('docx', 'pdf'):
        monkeypatch.setattr(evidence_validator, f'extract_{route}_visible_text', lambda raw: '')

    # Keep the actual route gates and immutable-source plumbing unchanged.
    def evidence(text):
        full = '\n\n'.join(text if key == 'traceability' else value for key, value in sections.items())
        export = ExportResult(route_name=route, artifact_id=artifact.artifact_id,
                              render_tree_hash='', canonical_hash=artifact.canonical_hash,
                              preview_text=full if route == 'preview' else '',
                              bytes_data=full.encode('utf-8') if route != 'preview' else b'',
                              returned_equals_evidence_bytes=True)
        return validate_returned_export_bytes(export, artifact, route=route)
    good = evidence(sections['traceability'])
    assert not [error for error in good.blocking_errors if 'trace' in error], good.blocking_errors
    changed = sections['traceability'].replace('غياب سياسة الأمن السيبراني الموحدة (فجوة #1)',
                                               'ضعف آليات تصنيف البيانات (فجوة #3)')
    bad = evidence(changed)
    assert any('provider_source_traceability:' in error for error in bad.blocking_errors), (
        bad.blocking_errors, bad.gate.get('source_traceability_evidence'))
    assert not bad.export_return_allowed

@pytest.mark.parametrize('layout,passes', [
    ('full-width-lines', True), ('six-lines', False), ('short-stack', False),
    ('small-type', False), ('crosses-border', False), ('overlapping-lines', False),
])
def test_rendered_environment_line_geometry(layout, passes):
    from release_engine_v3.pr146_pdf_environment_layout import _cell_lines_fit

    with fitz.open() as document:
        page = document.new_page()
        rect = fitz.Rect(50, 50, 162, 143)
        page.draw_rect(rect)
        width_word = 'complete physical line'
        line_count = 6 if layout == 'six-lines' else 5
        text = 'X' if layout == 'short-stack' else width_word
        size = 6 if layout == 'small-type' else 8
        x = 110 if layout == 'crosses-border' else 57
        leading = 8 if layout == 'overlapping-lines' else 14
        for index in range(line_count):
            page.insert_text((x, 64 + index * leading), text, fontsize=size)
        lines = [line for block in page.get_text('dict')['blocks'] for line in block.get('lines', ())]
        assert _cell_lines_fit(rect, lines, 5) == passes


def test_model_fields_cannot_approve_an_unmeasured_environment_pdf_cell():
    from professional_strategy_render import evaluate_vertical_stack_gate

    table = {'schema': 'env', 'header': list('abcde'), 'rows': [['1', 'b', 'source ' * 24, 'd', 'e']]}
    model = {'_verified_pdf_environment_cells': {(0, 2)},
             'blocks': {'environment_context': {'tables': [table]}}}
    assert not evaluate_vertical_stack_gate(model)['pdf_table_vertical_stack_warnings']


def test_environment_source_that_loses_matrix_must_not_seal_or_export():
    from tests.test_pr146_arabic_source_preservation import (
        _partial_environment_with_source_matrix, _structural_sections,
    )

    sections = _structural_sections()
    original, business = _partial_environment_with_source_matrix()
    accepted = original + '\n\n' + business
    sections['environment'] = accepted
    stale = _build(sections, provider_evidence_sources={'environment': original})
    assert any('rel32_provider_schema:environment:unbound_source' in error
               for error in stale['blocking_errors'])
    assert not stale.get('sealed')
    complete = _build(sections, provider_evidence_sources={'environment': accepted})
    assert complete.get('sealed') and not complete['blocking_errors']
    assert complete['sections']['environment'].strip() == accepted
