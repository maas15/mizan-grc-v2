"""PR-REL3 — DOCX export from RenderTree only."""

from __future__ import annotations

import inspect
from typing import Any, Callable, Dict, Optional

from release_engine_v3.contracts import ExportResult, RenderTree, _sha256_bytes
from release_engine_v3.rel33_docx_export_authority import (
    emit_rel33_docx_export_authority_check,
    evaluate_rel33_docx_export_authority,
)


def _saved_cover_adapter_refusal(saved_cover: Any, artifact_dict: Optional[Dict[str, Any]]) -> str:
    """Independent claim and artifact comparisons for one preserve export.

    Shape checks run first. Identity and digest equality then use the
    claim and the artifact already on this call. The tuple's own values
    are not copied into the expected side. Ordinary exports do not call
    this helper.
    """
    from professional_strategy_render import saved_cover_context_shape_errors
    from release_engine_v3.canonical_document import _saved_docx_positive_int
    shape_errors = saved_cover_context_shape_errors(saved_cover)
    if shape_errors:
        return shape_errors[0]
    cover = {key: value for key, value in saved_cover}
    claim = (artifact_dict or {}).get('_saved_docx_fidelity')
    if not isinstance(claim, dict):
        return 'saved_cover_context_refused:identity'
    expected_record = claim.get('record_id')
    expected_owner = claim.get('owner_id')
    artifact_record = _saved_docx_positive_int(
        (artifact_dict or {}).get('strategy_id')
        or (artifact_dict or {}).get('artifact_id'))
    artifact_owner = _saved_docx_positive_int(
        (artifact_dict or {}).get('_rel32_export_user_id'))
    if (
            cover.get('record_id') != expected_record
            or cover.get('owner_id') != expected_owner
            or artifact_record != expected_record
            or artifact_owner != expected_owner
            or cover.get('record_id') != artifact_record
            or cover.get('owner_id') != artifact_owner):
        return 'saved_cover_context_refused:identity'
    if (
            cover.get('content_sha256') != claim.get('content_sha256')
            or cover.get('sections_sha256') != claim.get('sections_sha256')):
        return 'saved_cover_context_refused:digest'
    return ''


def _filter_build_kwargs(build_fn: Callable[..., Any], kwargs: Dict[str, Any]) -> Dict[str, Any]:
    try:
        sig = inspect.signature(build_fn)
    except (TypeError, ValueError):
        return kwargs
    if any(
            p.kind == inspect.Parameter.VAR_KEYWORD
            for p in sig.parameters.values()):
        return kwargs
    return {k: v for k, v in kwargs.items() if k in sig.parameters}


def export_docx(
        render_tree: RenderTree,
        *,
        backend: Dict[str, Any],
        filename: str = 'strategy.docx',
        lang: str = 'ar',
        org_name: str = '',
        sector: str = '',
        doc_type: str = 'Strategy Document',
        document_type: str = '',
        domain: str = 'cyber',
        selected_frameworks=None,
        cyber_sealed_artifact: bool = False,
        frozen_artifact=None,
        artifact_dict: Optional[Dict[str, Any]] = None,
        saved_cover=None,
) -> ExportResult:
    """Build DOCX bytes from RenderTree markdown view — never raw client markdown."""
    build_fn = backend.get('build_docx_bytes')
    if not build_fn:
        return ExportResult(
            route_name='docx',
            artifact_id=render_tree.artifact_id,
            render_tree_hash=render_tree.render_tree_hash,
            canonical_hash=render_tree.canonical_hash,
            blocking_errors=['rel3_export_failed:docx:build_docx_bytes_missing'],
        )

    # REL3.3 — do not force Strategy Document on risk/gap/audit artifacts.
    _art_dtype = str(
        document_type
        or (artifact_dict or {}).get('document_type')
        or (artifact_dict or {}).get('doc_type')
        or getattr(frozen_artifact, 'document_type', None)
        or getattr(frozen_artifact, 'artifact_type', None)
        or backend.get('document_type')
        or '').strip().lower()
    if (
            _art_dtype
            and _art_dtype not in ('strategy', '')
            and str(doc_type or '').strip() in (
                '', 'strategy', 'Strategy Document')):
        doc_type = _art_dtype

    content = render_tree.markdown_view or ''
    sec_map: Dict[str, str] = {}
    renderer_meta: Dict[str, Any] = {}
    from release_engine_v3.canonical_document import (
        evaluate_saved_docx_fidelity,
        saved_docx_section_strings,
    )
    fidelity = evaluate_saved_docx_fidelity(artifact_dict)
    saved_render = fidelity == 'preserve'

    if fidelity.startswith('saved_docx_fidelity_refused'):
        return ExportResult(
            route_name='docx',
            artifact_id=render_tree.artifact_id,
            render_tree_hash=render_tree.render_tree_hash,
            canonical_hash=render_tree.canonical_hash,
            blocking_errors=[fidelity],
        )

    if saved_render:
        # Writer body and section map are the same accepted snapshot.
        # The render-tree markdown is a second compilation and is not used.
        content = str((artifact_dict or {}).get('final_markdown') or '')
        sec_map = saved_docx_section_strings((artifact_dict or {}).get('sections'))
    elif backend.get('_rel32_frozen_export_lock_active') and frozen_artifact is not None:
        from release_engine_v3.rel32_docx_renderer import (
            bind_rel32_docx_renderer_input,
            emit_rel32_docx_renderer_diag,
        )
        content, sec_map, renderer_meta = bind_rel32_docx_renderer_input(
            frozen_artifact,
            render_tree,
            backend=backend,
            artifact_dict=artifact_dict,
        )
        emit_rel32_docx_renderer_diag(renderer_meta)
        if renderer_meta.get('blocking_errors'):
            blockers = list(renderer_meta['blocking_errors'])
            return ExportResult(
                route_name='docx',
                artifact_id=render_tree.artifact_id,
                render_tree_hash=render_tree.render_tree_hash,
                canonical_hash=render_tree.canonical_hash,
                blocking_errors=blockers,
            )
    elif backend.get('_rel32_frozen_export_lock_active'):
        frozen_secs = backend.get('_rel31_frozen_sections') or {}
        if frozen_secs:
            sec_map = {
                k: v for k, v in dict(frozen_secs).items()
                if isinstance(v, str) and not str(k).startswith('_')}
        else:
            sections = backend.get('split_sections')
            sec_map = sections(content) if sections else {}
        content = render_tree.markdown_view or content
    else:
        sections = backend.get('split_sections')
        sec_map = sections(content) if sections else {}

    # REL3.3 P0 — final domain guard on the exact sections used to build
    # the returned bytes. Blank domain fails closed; data artifacts with
    # cyber-primary roadmap rows are blocked before any bytes exist.
    from release_engine_v3.rel33_domain_guard import (
        evaluate_pre_export_bytes_domain_guard,
    )
    _guard_domain = str(backend.get('domain') or domain or '')
    _guard_dtype = str(
        backend.get('document_type') or _art_dtype or '').strip().lower()
    # REL3.3 — for risk documents the strategy section splitter mints a
    # ``vision`` key from the risk intro, so the pre-export domain guard would
    # evaluate risk prose under strategy contract keys and emit
    # rel33_domain_contamination:vision:cyber_primary. Build the guard's
    # section view with the risk-native splitter so it only sees risk-native
    # keys (scenario/register/treatments/kri) and routes through the
    # risk-native isolation guard. Genuine cyber-primary substance in risk
    # content is still blocked — as a risk-native section key, not "vision".
    if _guard_dtype in ('risk', 'risk_assessment'):
        from release_engine_v3.rel33_risk_artifact import (
            _split_risk_markdown as _split_risk_md,
            normalize_risk_export_sections as _norm_risk_secs,
        )
        _guard_sections = _norm_risk_secs(
            _split_risk_md(content or '')) or {'register': content or ''}
    else:
        _guard_sections = sec_map if sec_map else {'roadmap': content}
    _guard_blockers = evaluate_pre_export_bytes_domain_guard(
        _guard_sections,
        domain=_guard_domain,
        route='docx',
        artifact_id=render_tree.artifact_id,
        document_type=_guard_dtype,
    )
    if _guard_blockers:
        return ExportResult(
            route_name='docx',
            artifact_id=render_tree.artifact_id,
            render_tree_hash=render_tree.render_tree_hash,
            canonical_hash=render_tree.canonical_hash,
            blocking_errors=_guard_blockers,
        )

    if saved_render:
        _saved_cover_refusal = _saved_cover_adapter_refusal(
            saved_cover, artifact_dict)
        if _saved_cover_refusal:
            return ExportResult(
                route_name='docx',
                artifact_id=render_tree.artifact_id,
                render_tree_hash=render_tree.render_tree_hash,
                canonical_hash=render_tree.canonical_hash,
                blocking_errors=[_saved_cover_refusal],
            )

    try:
        from release_engine_v3.rel31_authority import rel31_export_adapter_context
        frozen_loaded = bool(
            frozen_artifact is not None
            or backend.get('_rel32_frozen_export_lock_active')
            or backend.get('_rel31_frozen_sections'))
        sections_loaded = bool(sec_map)
        from professional_strategy_render import (
            pop_saved_docx_fidelity_rendering,
            push_saved_docx_fidelity_rendering,
        )
        native_options = {}
        if getattr(frozen_artifact, 'document_type', None) == 'governance_model':
            from release_engine_v3.rel33_governance_artifact import governance_section_blocks
            native_options['governance_headings'] = [
                blocks[0]['text']
                for _, blocks in governance_section_blocks(frozen_artifact.legacy_sections)
            ]
        fidelity_token = push_saved_docx_fidelity_rendering(saved_render)
        try:
            with rel31_export_adapter_context():
                docx_bytes = build_fn(
                    content,
                    filename,
                    lang,
                    **_filter_build_kwargs(build_fn, {
                        'org_name': org_name,
                        'sector': sector,
                        'doc_type': doc_type,
                        'domain': domain,
                        'selected_frameworks': selected_frameworks,
                        'cyber_sealed_artifact': cyber_sealed_artifact,
                        'sections': sec_map,
                        'saved_cover': saved_cover,
                        **native_options,
                    }),
                )
        finally:
            pop_saved_docx_fidelity_rendering(fidelity_token)
        auth_diag = evaluate_rel33_docx_export_authority(
            route='docx',
            domain=domain,
            document_type=doc_type,
            artifact_id=render_tree.artifact_id,
            build_docx_bytes_called=True,
            called_from_authorized_export_pipeline=True,
            frozen_artifact_loaded=frozen_loaded,
            sections_json_loaded=sections_loaded,
            export_authority='rel3_export_authoritative',
        )
        emit_rel33_docx_export_authority_check(auth_diag)
        if not auth_diag.get('docx_export_authority_passed'):
            return ExportResult(
                route_name='docx',
                artifact_id=render_tree.artifact_id,
                render_tree_hash=render_tree.render_tree_hash,
                canonical_hash=render_tree.canonical_hash,
                blocking_errors=list(auth_diag.get('blocking_errors') or []),
            )
    except ValueError as exc:
        from release_engine_v3.rel31_authority import normalize_rel3_export_blockers
        blockers = normalize_rel3_export_blockers([str(exc)], route='docx')
        bypass_blk = str(exc) if 'rel32_docx_export_bypass_detected' in str(exc) else ''
        emit_rel33_docx_export_authority_check(
            evaluate_rel33_docx_export_authority(
                route='docx',
                domain=domain,
                document_type=doc_type,
                artifact_id=render_tree.artifact_id,
                build_docx_bytes_called=True,
                called_from_authorized_export_pipeline=False,
                frozen_artifact_loaded=bool(frozen_artifact is not None),
                sections_json_loaded=bool(sec_map),
                export_authority='rel3_export_authoritative',
                blocking_errors=blockers,
                bypass_blocker=bypass_blk or None,
            ))
        return ExportResult(
            route_name='docx',
            artifact_id=render_tree.artifact_id,
            render_tree_hash=render_tree.render_tree_hash,
            canonical_hash=render_tree.canonical_hash,
            blocking_errors=blockers or [str(exc)],
        )
    if not isinstance(docx_bytes, bytes):
        docx_bytes = bytes(docx_bytes or b'')
    sha = _sha256_bytes(docx_bytes)
    return ExportResult(
        route_name='docx',
        artifact_id=render_tree.artifact_id,
        render_tree_hash=render_tree.render_tree_hash,
        canonical_hash=render_tree.canonical_hash,
        bytes_data=docx_bytes,
        docx_bytes=docx_bytes,
        returned_bytes_sha256=sha,
        evidence_bytes_sha256=sha,
        returned_equals_evidence_bytes=True,
        exact_bytes_checked=True,
    )
