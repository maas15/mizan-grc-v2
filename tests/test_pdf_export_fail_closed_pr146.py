"""A frozen provider strategy must never return a partial PDF after a writer error.

These cases exercise the real compiler, common exporter, Flask PDF route and
ReportLab writer. Only the failing output operation is replaced; generation
providers are disabled and the application database is isolated per case.
"""

from __future__ import annotations

from copy import deepcopy
import inspect
import os
from pathlib import Path
import sys
import tempfile

import pytest
from reportlab.platypus import SimpleDocTemplate, Table
from reportlab.platypus.doctemplate import LayoutError


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_DB_DIR = tempfile.TemporaryDirectory(prefix='mizan-pr146-pdf-refusal-')
os.environ.setdefault('PYTHON_DOTENV_DISABLED', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + str(Path(_DB_DIR.name) / 'app.db'))
for _provider_key in ('OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GOOGLE_API_KEY'):
    os.environ.setdefault(_provider_key, '')
os.environ.setdefault('REL2_SKIP_EXPORT_EVIDENCE', '1')

import app as application  # noqa: E402
import professional_strategy_render as renderer  # noqa: E402
from release_engine_v3.canonical_document import (  # noqa: E402
    build_final_document_artifact, clear_artifact_registry,
)
from release_engine_v3.orchestrator import (  # noqa: E402
    clear_rel3_caches, rel3_export_with_evidence,
)
from release_engine_v3.rel31_authority import (  # noqa: E402
    clear_rel3_route_artifact_hashes, rel31_export_adapter_context,
)
from release_engine_v3.rel32_frozen_export_lock import clear_rel32_frozen_export_lock  # noqa: E402
from tests.fixtures.pr146_provider_strategy import (  # noqa: E402
    SELECTED_FRAMEWORKS, provider_sections,
)


def _clear_caches():
    clear_rel3_caches()
    clear_rel3_route_artifact_hashes()
    clear_rel32_frozen_export_lock()
    clear_artifact_registry()


@pytest.fixture(autouse=True)
def isolated_runtime(monkeypatch, tmp_path):
    monkeypatch.setattr(application.config, 'DB_PATH', str(tmp_path / 'app.db'))

    def no_live_provider(*args, **kwargs):
        raise AssertionError('PDF refusal tests must not call a generation provider')

    monkeypatch.setattr(application, 'generate_ai_content', no_live_provider)
    _clear_caches()
    yield
    _clear_caches()
    assert not renderer.frozen_provider_fidelity_rendering()


@pytest.fixture(scope='module')
def accepted_artifact():
    sections = provider_sections('ar')
    artifact = build_final_document_artifact({
        'domain': 'cyber', 'language': 'ar', 'sections': sections,
        'contract_meta': {
            'domain': 'cyber', 'lang': 'ar', 'document_type': 'strategy',
            'selected_frameworks': list(SELECTED_FRAMEWORKS),
        },
        '_rel32_backend': {
            'domain': 'cyber', 'selected_frameworks': list(SELECTED_FRAMEWORKS),
            'provider_strategy_sections': deepcopy(sections),
        },
    }, freeze=True)
    assert artifact.frozen and not artifact.blocking_errors, artifact.blocking_errors
    return artifact


def _export(artifact):
    with rel31_export_adapter_context():
        return rel3_export_with_evidence(
            'pdf', deepcopy(artifact), backend=application._rel31_backend_callables(),
            export_kwargs={
                'lang': 'ar', 'domain': 'cyber',
                'selected_frameworks': list(SELECTED_FRAMEWORKS),
            },
        )


def _assert_withheld(export, evidence):
    assert not export.pdf_bytes and not export.bytes_data
    assert not evidence.export_return_allowed
    assert not evidence.evidence_passed
    assert any('pdf' in error and 'http_500' in error
               for error in export.blocking_errors), export.blocking_errors
    assert not renderer.frozen_provider_fidelity_rendering()


@pytest.mark.parametrize('failed_schema', ['kpi_main', 'governance', 'trace_fw_init', 'gap_action'])
def test_required_table_failure_cannot_return_partial_pdf(monkeypatch, accepted_artifact, failed_schema):
    original = Table.__init__
    rendered_schemas = []
    faults = []

    def fail_required_table(self, *args, **kwargs):
        frame = inspect.currentframe().f_back
        if frame.f_code.co_name == '_pro_render_schema_table':
            schema = frame.f_locals['schema']
            rendered_schemas.append(schema)
            if schema == failed_schema:
                assert renderer.frozen_provider_fidelity_rendering()
                faults.append(schema)
                raise LayoutError('fault injected while building required ' + schema)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Table, '__init__', fail_required_table)
    export, evidence = _export(accepted_artifact)
    assert faults == [failed_schema], 'The actual required-table writer must be reached once'
    assert 'roadmap' in rendered_schemas, 'Earlier accepted tables were already rendered'
    _assert_withheld(export, evidence)


@pytest.mark.parametrize('stage', ['model_build', 'model_prepare', 'pre_body', 'fragment_check'])
def test_required_setup_and_final_completeness_errors_withhold_pdf(monkeypatch, accepted_artifact, stage):
    faults = []

    def fail():
        assert renderer.frozen_provider_fidelity_rendering()
        faults.append(stage)
        raise RuntimeError('fault injected in required PDF ' + stage)

    if stage == 'model_build':
        original = application._build_professional_strategy_document_model

        def failing_model(*args, **kwargs):
            if inspect.currentframe().f_back.f_code.co_name == 'api_generate_pdf':
                fail()
            return original(*args, **kwargs)

        monkeypatch.setattr(application, '_build_professional_strategy_document_model', failing_model)
    elif stage == 'model_prepare':
        original = renderer.prepare_pdf_render_model

        def failing_preparation(*args, **kwargs):
            if inspect.currentframe().f_back.f_code.co_name == 'api_generate_pdf':
                fail()
            return original(*args, **kwargs)

        monkeypatch.setattr(renderer, 'prepare_pdf_render_model', failing_preparation)
    elif stage == 'pre_body':
        original = Table.__init__

        def failing_summary(self, *args, **kwargs):
            if inspect.currentframe().f_back.f_code.co_name == '_pro_render_executive_summary_prcy41':
                fail()
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Table, '__init__', failing_summary)
    else:
        original = application._is_strategy_export_fragment

        def failing_final_check(*args, **kwargs):
            caller = inspect.currentframe().f_back
            if (caller.f_code.co_name == 'api_generate_pdf'
                    and caller.f_locals.get('_is_strategy_pdf') is True):
                fail()
            return original(*args, **kwargs)

        monkeypatch.setattr(application, '_is_strategy_export_fragment', failing_final_check)

    export, evidence = _export(accepted_artifact)
    assert faults == [stage], 'The real PDF route must reach the selected failure boundary'
    _assert_withheld(export, evidence)


def test_partial_build_bytes_never_enter_legacy_retry_or_bullet_fallback(monkeypatch, accepted_artifact):
    original = SimpleDocTemplate.build
    attempts = []
    partial_bytes = b'%PDF-1.4\npartial frozen strategy\n'

    def fail_first_build(self, flowables, *args, **kwargs):
        attempts.append(len(flowables))
        if len(attempts) == 1:
            assert renderer.frozen_provider_fidelity_rendering()
            self.filename.write(partial_bytes)
            raise LayoutError('fault injected after partial PDF bytes were written')
        # A legacy retry could produce a file, so the test also proves that
        # the source-preserving route never asks it to rebuild altered data.
        return original(self, flowables, *args, **kwargs)

    monkeypatch.setattr(SimpleDocTemplate, 'build', fail_first_build)
    export, evidence = _export(accepted_artifact)
    assert len(attempts) == 1
    _assert_withheld(export, evidence)


def test_completed_pdf_is_withheld_when_required_quality_proof_raises(monkeypatch, accepted_artifact):
    original_build = SimpleDocTemplate.build
    built_bytes = []
    faults = []

    def capture_build(self, *args, **kwargs):
        result = original_build(self, *args, **kwargs)
        built_bytes.append(self.filename.getvalue())
        return result

    def fail_quality_proof(*args, **kwargs):
        assert renderer.frozen_provider_fidelity_rendering()
        faults.append(True)
        raise RuntimeError('fault injected in final PDF quality proof')

    monkeypatch.setattr(SimpleDocTemplate, 'build', capture_build)
    monkeypatch.setattr(renderer, 'run_pdf_quality_gate', fail_quality_proof)
    export, evidence = _export(accepted_artifact)
    assert faults == [True]
    assert len(built_bytes) == 1 and built_bytes[0].startswith(b'%PDF')
    assert len(built_bytes[0]) > 1000, 'The real PDF build completed before the proof failure'
    _assert_withheld(export, evidence)


def test_legacy_pdf_build_retains_existing_retry_behavior(monkeypatch, accepted_artifact):
    original = SimpleDocTemplate.build
    attempts = []

    def fail_first_build(self, flowables, *args, **kwargs):
        assert not renderer.frozen_provider_fidelity_rendering()
        attempts.append(len(flowables))
        if len(attempts) == 1:
            raise LayoutError('legacy retry fixture')
        return original(self, flowables, *args, **kwargs)

    monkeypatch.setattr(SimpleDocTemplate, 'build', fail_first_build)
    # The ordinary writer is still usable without the provider-fidelity
    # context. Its complete input passes the existing content gates, then
    # the first ReportLab failure is recovered by the established retry.
    pdf_bytes = application._rel31_backend_callables()['build_pdf_bytes'](
        accepted_artifact.final_markdown_view, 'ar',
        sections=accepted_artifact.legacy_sections,
        selected_frameworks=['NCA ECC', 'NCA DCC'], domain='cyber',
    )
    assert pdf_bytes.startswith(b'%PDF')
    assert len(attempts) == 2
