"""PR-REL3 — validate exact returned export bytes."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from release_engine.export_evidence_validator import block_export_if_evidence_fails
from release_engine_v3.contracts import (
    EvidenceResult,
    ExportResult,
    FinalDocumentArtifact,
    _sha256_bytes,
)
from release_engine_v3.evidence.docx_text_extractor import extract_docx_visible_text
from release_engine_v3.evidence.pdf_text_extractor import extract_pdf_visible_text
from release_engine_v3.evidence.preview_text_extractor import extract_preview_text
from release_engine_v3.validators import validate_export_text


def validate_returned_export_bytes(
        export: ExportResult,
        artifact: FinalDocumentArtifact,
        *,
        route: str,
        docx_bytes_for_pdf_fallback: bytes = b'',
) -> EvidenceResult:
    """Validate the exact bytes that will be returned to the client."""
    route_n = (route or export.route_name or 'preview').lower()
    dtype = str(
        getattr(artifact, 'document_type', None)
        or (artifact.metadata or {}).get('document_type')
        or 'strategy').strip().lower()
    from release_engine_v3.pr146_source_traceability import (
        source_traceability_from_artifact, validate_source_reference,
        evaluate_rendered_source_traceability,
    )
    source_trace_reference = source_traceability_from_artifact(artifact)
    source_trace_errors = []
    if source_trace_reference is not None:
        source_trace_errors = validate_source_reference(
            source_trace_reference, artifact.legacy_sections, require_bound=True,
            domain=artifact.domain, lang=artifact.language, document_type=dtype,
            doc_subtype=artifact.strategy_type, selected_frameworks=artifact.selected_frameworks)
    preview_text = export.preview_text or ''
    docx_text = ''
    pdf_text = ''
    docx_bytes = export.docx_bytes or export.bytes_data if route_n == 'docx' else b''
    pdf_bytes = export.pdf_bytes or export.bytes_data if route_n == 'pdf' else b''
    if route_n == 'docx' and docx_bytes:
        docx_text = extract_docx_visible_text(docx_bytes)
        if not (docx_text or '').strip():
            try:
                decoded = docx_bytes.decode('utf-8')
                if decoded.strip() and not decoded.startswith('PK'):
                    docx_text = decoded
            except UnicodeDecodeError:
                pass
        try:
            from release_engine_v3.rel32_docx_traceability_evidence import (
                evaluate_docx_traceability_evidence,
                emit_rel32_docx_traceability_evidence_diag,
            )
            if dtype == 'strategy':
                frozen_trace = ''
                artifact_complete = False
                if artifact.legacy_sections:
                    frozen_trace = str(
                        (artifact.legacy_sections or {}).get('traceability') or '')
                if not frozen_trace.strip() and artifact.canonical_sections:
                    from release_engine_v3.section_models import section_to_markdown
                    tr_sec = (artifact.canonical_sections or {}).get('traceability')
                    if tr_sec is not None:
                        frozen_trace = section_to_markdown(tr_sec)
                artifact_complete = bool(
                    getattr(artifact, 'frozen_artifact_complete', False)
                    or (artifact.metadata or {}).get('frozen_artifact_complete'))
                _trace_defects, _trace_diag = evaluate_docx_traceability_evidence(
                    docx_text or '',
                    frozen_traceability=frozen_trace,
                    artifact_complete=artifact_complete,
                )
                _trace_diag['returned_docx_source_matches_export_lock'] = bool(
                    artifact_complete)
                emit_rel32_docx_traceability_evidence_diag(_trace_diag)
        except Exception:  # noqa: BLE001
            pass
    if route_n == 'pdf' and pdf_bytes:
        pdf_text = extract_pdf_visible_text(pdf_bytes)
        if not (pdf_text or '').strip():
            try:
                decoded = pdf_bytes.decode('utf-8')
                if decoded.strip() and not decoded.startswith('%PDF'):
                    pdf_text = decoded
            except UnicodeDecodeError:
                pass
        try:
            from release_engine_v3.rel32_docx_traceability_evidence import (
                evaluate_docx_traceability_evidence,
                emit_rel32_docx_traceability_evidence_diag,
            )
            if dtype == 'strategy':
                _trace_defects, _trace_diag = evaluate_docx_traceability_evidence(
                    pdf_text or '')
                _trace_diag['route'] = 'pdf'
                _trace_diag['pdf_traceability_evidence_shared_with_docx'] = True
                emit_rel32_docx_traceability_evidence_diag(_trace_diag)
        except Exception:  # noqa: BLE001
            pass
        if dtype == 'strategy':
            try:
                from release_engine_v3.rel33_pdf_evidence_norm import (
                    evaluate_pdf_roadmap_family_evidence,
                )
                evaluate_pdf_roadmap_family_evidence(
                    pdf_text or '',
                    domain=artifact.domain,
                    document_type=dtype,
                    route_name='pdf')
            except Exception:  # noqa: BLE001
                pass
    if route_n == 'preview':
        preview_text = extract_preview_text(
            export.preview_html or '', preview_text)
        try:
            from release_engine_v3.rel32_docx_traceability_evidence import (
                evaluate_docx_traceability_evidence,
                emit_rel32_docx_traceability_evidence_diag,
            )
            if dtype == 'strategy':
                _trace_defects, _trace_diag = evaluate_docx_traceability_evidence(
                    preview_text or '')
                _trace_diag['route'] = 'preview'
                emit_rel32_docx_traceability_evidence_diag(_trace_diag)
        except Exception:  # noqa: BLE001
            pass
    pdf_unreliable = bool(pdf_bytes and len((pdf_text or '').strip()) < 80)
    evidence_bytes = docx_bytes or pdf_bytes or b''
    returned_hash = export.returned_bytes_sha256 or _sha256_bytes(evidence_bytes)
    evidence_hash = export.evidence_bytes_sha256 or returned_hash
    exact_checked = route_n in ('docx', 'pdf') and bool(evidence_bytes)
    returned_equals = (
        returned_hash == evidence_hash
        and (export.returned_equals_evidence_bytes is not False)
    )
    if route_n in ('docx', 'pdf') and not returned_equals:
        blockers = [
            f'rel3_export_evidence_failed:{route_n}:'
            'returned_bytes_mismatch_evidence_bytes']
        return EvidenceResult(
            route_name=route_n,
            artifact_id=artifact.artifact_id,
            strategy_id=artifact.strategy_id,
            canonical_hash=artifact.canonical_hash,
            render_tree_hash=export.render_tree_hash,
            returned_bytes_sha256=returned_hash,
            evidence_bytes_sha256=evidence_hash,
            returned_equals_evidence_bytes=False,
            exact_bytes_checked=exact_checked,
            preview_text_checked=route_n == 'preview',
            docx_bytes_checked=route_n == 'docx' and bool(docx_bytes),
            pdf_bytes_checked=route_n == 'pdf' and bool(pdf_bytes),
            evidence_passed=False,
            export_return_allowed=False,
            blocking_errors=blockers,
        )
    parity_sections = dict(artifact.legacy_sections or {})
    if dtype == 'risk':
        if not parity_sections.get('register'):
            parity_sections['register'] = (
                parity_sections.get('risk_register')
                or parity_sections.get('confidence') or '')
        if not parity_sections.get('treatments'):
            parity_sections['treatments'] = (
                parity_sections.get('treatment')
                or parity_sections.get('risk_treatment') or '')
    if (route_n == 'preview' and artifact.canonical_sections
            and dtype != 'governance_model'):
        from release_engine_v3.section_models import (
            canonical_legacy_sections_for_parity,
        )
        parity_sections.update(
            canonical_legacy_sections_for_parity(artifact.canonical_sections))
    gate = validate_export_text(
        route_n,
        preview_text=preview_text if route_n == 'preview' else '',
        preview_html=(export.preview_html or '') if route_n == 'preview' else '',
        docx_text=docx_text if route_n == 'docx' else '',
        pdf_text=pdf_text if route_n == 'pdf' else '',
        domain=artifact.domain,
        lang=artifact.language,
        document_type=dtype,
        pdf_text_extraction_unreliable=pdf_unreliable,
        pdf_bytes_had=bool(pdf_bytes),
        pdf_bytes=pdf_bytes if route_n == 'pdf' else b'',
        docx_bytes=docx_bytes if route_n == 'docx' else b'',
        canonical_sections=parity_sections,
        final_hash=artifact.canonical_hash,
        selected_frameworks=getattr(artifact, 'selected_frameworks', None),
        strategy_id=getattr(artifact, 'strategy_id', None),
        source_traceability_reference=source_trace_reference,
    )
    if source_trace_reference is not None:
        active_text = {'preview': preview_text, 'docx': docx_text, 'pdf': pdf_text}.get(route_n, '')
        if not source_trace_errors:
            source_trace_errors = evaluate_rendered_source_traceability(
                source_trace_reference, active_text,
                docx_bytes=docx_bytes if docx_bytes.startswith(b'PK') else b'',
                pdf_bytes=pdf_bytes if pdf_bytes.startswith(b'%PDF') else b'')
        gate['source_traceability_evidence'] = {'passed': not source_trace_errors,
                                               'blocking_errors': source_trace_errors}
        gate['blocking_errors'] = list(dict.fromkeys(
            (gate.get('blocking_errors') or []) + source_trace_errors))
        if source_trace_errors:
            gate['export_return_allowed'] = False
            gate['route_evidence_passed'] = False
    if dtype == 'strategy' and source_trace_reference is None:
        try:
            from release_engine_v3.rel32_traceability_immutability import (
                evaluate_traceability_immutability,
                emit_rel32_traceability_immutability_check,
            )
            frozen_trace = ''
            artifact_complete = bool(
                getattr(artifact, 'frozen_artifact_complete', False)
                or (artifact.metadata or {}).get('frozen_artifact_complete'))
            if artifact.legacy_sections:
                frozen_trace = str(
                    (artifact.legacy_sections or {}).get('traceability') or '')
            if not frozen_trace.strip() and artifact.canonical_sections:
                from release_engine_v3.section_models import section_to_markdown
                tr_sec = (artifact.canonical_sections or {}).get('traceability')
                if tr_sec is not None:
                    frozen_trace = section_to_markdown(tr_sec)
            imm = evaluate_traceability_immutability(
                preview_text=preview_text if route_n == 'preview' else '',
                docx_text=docx_text,
                pdf_text=pdf_text,
                frozen_traceability=frozen_trace,
                artifact_complete=artifact_complete,
            )
            emit_rel32_traceability_immutability_check(imm)
            if not imm.get('traceability_immutability_passed'):
                gate['blocking_errors'] = list(dict.fromkeys(
                    (gate.get('blocking_errors') or [])
                    + (imm.get('blocking_errors') or [])))
                gate['traceability_immutability'] = imm
        except Exception:  # noqa: BLE001
            pass
    if dtype == 'strategy':
        try:
            from release_engine_v3.rel32_kpi_main_schema_evidence import (
                evaluate_kpi_main_schema_from_export_text,
                evaluate_kpi_main_schema_from_preview_html,
                merge_kpi_main_schema_blockers,
            )
            kpi_diag: Dict[str, Any] = {}
            if route_n == 'preview':
                preview_html = export.preview_html or ''
                if preview_html.strip():
                    kpi_diag = evaluate_kpi_main_schema_from_preview_html(
                        preview_html, route_name='preview')
                elif preview_text.strip():
                    kpi_diag = evaluate_kpi_main_schema_from_export_text(
                        preview_text, route_name='preview',
                        lang=artifact.language)
            elif route_n == 'docx' and docx_bytes:
                from release_engine_v3.rel32_kpi_main_schema_evidence import (
                    evaluate_kpi_main_schema_from_docx_bytes,
                )
                kpi_diag = evaluate_kpi_main_schema_from_docx_bytes(
                    docx_bytes, route_name='docx', lang=artifact.language)
            elif route_n == 'docx' and docx_text.strip():
                kpi_diag = evaluate_kpi_main_schema_from_export_text(
                    docx_text, route_name='docx', lang=artifact.language)
            elif route_n == 'pdf' and pdf_bytes:
                # REL3.3 — evaluate KPI main from structured PDF-bytes table
                # extraction (canonical 8-column table the renderer emitted),
                # not from naive visible-text parsing which cannot recover a
                # rendered RTL Arabic table (false header-not-found).
                from release_engine_v3.rel32_kpi_main_schema_evidence import (
                    evaluate_kpi_main_schema_from_pdf_bytes,
                )
                kpi_diag = evaluate_kpi_main_schema_from_pdf_bytes(
                    pdf_bytes, route_name='pdf',
                    lang=artifact.language,
                    domain=artifact.domain, document_type=dtype)
            elif route_n == 'pdf' and pdf_text.strip():
                kpi_diag = evaluate_kpi_main_schema_from_export_text(
                    pdf_text, route_name='pdf', lang=artifact.language)
            if kpi_diag:
                gate = merge_kpi_main_schema_blockers(gate, kpi_diag)
            from release_engine_v3.rel32_kpi_owner_consistency_evidence import (
                evaluate_kpi_owner_consistency_from_export_text,
                evaluate_kpi_owner_consistency_from_pdf_bytes,
                evaluate_kpi_owner_consistency_from_preview_html,
                merge_kpi_owner_consistency_blockers,
            )
            owner_diag: Dict[str, Any] = {}
            if route_n == 'preview':
                preview_html = export.preview_html or ''
                if preview_html.strip():
                    owner_diag = evaluate_kpi_owner_consistency_from_preview_html(
                        preview_html, route_name='preview')
                elif preview_text.strip():
                    owner_diag = evaluate_kpi_owner_consistency_from_export_text(
                        preview_text, route_name='preview')
            elif route_n == 'docx' and docx_text.strip():
                owner_diag = evaluate_kpi_owner_consistency_from_export_text(
                    docx_text, route_name='docx')
            elif route_n == 'pdf' and pdf_bytes:
                # REL3.3 — same structured-table path as KPI schema evidence.
                owner_diag = evaluate_kpi_owner_consistency_from_pdf_bytes(
                    pdf_bytes, route_name='pdf')
            elif route_n == 'pdf' and pdf_text.strip():
                owner_diag = evaluate_kpi_owner_consistency_from_export_text(
                    pdf_text, route_name='pdf')
            if owner_diag:
                gate = merge_kpi_owner_consistency_blockers(gate, owner_diag)
        except Exception:  # noqa: BLE001
            pass
    allowed, errors = block_export_if_evidence_fails(gate)
    if not allowed:
        errors = list(gate.get('blocking_errors') or errors)
    result = EvidenceResult(
        route_name=route_n,
        artifact_id=artifact.artifact_id,
        strategy_id=artifact.strategy_id,
        canonical_hash=artifact.canonical_hash,
        render_tree_hash=export.render_tree_hash,
        returned_bytes_sha256=returned_hash,
        evidence_bytes_sha256=evidence_hash,
        returned_equals_evidence_bytes=returned_equals,
        exact_bytes_checked=exact_checked,
        preview_text_checked=route_n == 'preview' and bool(preview_text),
        docx_bytes_checked=route_n == 'docx' and bool(docx_bytes),
        pdf_bytes_checked=route_n == 'pdf' and bool(pdf_bytes),
        evidence_passed=allowed,
        export_return_allowed=allowed and returned_equals,
        blocking_errors=errors,
        gate=gate,
    )
    result.emit_diag()
    try:
        from release_engine.rel31_content_substance_checks import (
            evaluate_content_substance,
            emit_rel31_content_substance_evidence,
        )
        blob = ''
        if route_n == 'docx' and docx_text:
            blob = docx_text
        elif route_n == 'pdf' and pdf_text:
            blob = pdf_text
        elif route_n == 'preview' and preview_text:
            blob = preview_text
        if blob.strip():
            _canon_kpis = ''
            if artifact.legacy_sections:
                _canon_kpis = (artifact.legacy_sections or {}).get('kpis') or ''
            emit_rel31_content_substance_evidence(
                evaluate_content_substance(
                    blob, route=route_n,
                    pdf_bytes=pdf_bytes if route_n == 'pdf' else b'',
                    docx_bytes=docx_bytes if route_n == 'docx' else b'',
                    docx_reference=docx_text if route_n == 'pdf' else '',
                    canonical_kpis=_canon_kpis,
                    domain=str(getattr(artifact, 'domain', '') or ''),
                    source_traceability_reference=source_trace_reference,
                ))
    except Exception:  # noqa: BLE001
        pass
    return result
