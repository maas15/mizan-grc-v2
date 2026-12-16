"""PR-REL3 — canonical quality validators (advisory + export blockers)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from release_engine.export_evidence_validator import validate_actual_export_evidence
from release_engine.rel28_route_evidence import (
    check_pillars_after_strategic_heading,
    check_roadmap_visible_drift,
)
from release_engine.rel27_export_checks import (
    check_kpi_canonical,
    check_roadmap_coverage,
    rel27_channel_checks,
)
from release_engine_v3.contracts import CanonicalSection


def validate_canonical_quality(
        sections: Dict[str, CanonicalSection],
        *,
        legacy_sections: Optional[Dict[str, str]] = None,
        domain: str = 'cyber',
        lang: str = 'ar',
        document_type: str = 'strategy',
) -> Dict[str, Any]:
    """Validate canonical model; delegates visible checks to REL2 validators."""
    dtype = str(document_type or 'strategy').strip().lower()
    legacy = legacy_sections or {}
    if dtype != 'strategy':
        blob = '\n\n'.join(
            str(v).strip()
            for v in legacy.values()
            if isinstance(v, str) and v.strip())
        ch = rel27_channel_checks(blob) if blob.strip() else {}
        blockers: List[str] = []
        if dtype == 'governance_model':
            from release_engine_v3.rel33_governance_artifact import (
                governance_model_blockers,
            )
            blockers.extend(governance_model_blockers(legacy))
        blockers.extend(ch.get('arabic_residues') or [])
        return {
            'blocking_errors': list(dict.fromkeys(blockers)),
            'kpi_valid': None,
            'roadmap_row_count': None,
            'pillar_check': True,
            'document_type': dtype,
        }
    blockers: List[str] = []
    blob = '\n\n'.join(
        (legacy.get(k) or '')
        for k in ('vision', 'pillars', 'environment', 'gaps',
                  'roadmap', 'kpis', 'confidence', 'traceability')
    )
    if not blob.strip():
        from release_engine_v3.section_models import strategy_document_to_markdown
        from release_engine_v3.section_models import build_strategy_document
        blob = strategy_document_to_markdown(
            build_strategy_document(legacy))
    # REL3.3 — pillar name evidence is domain-scoped (never cyber-default).
    blockers.extend(
        check_pillars_after_strategic_heading(blob, domain=domain))
    kpi_chk = check_kpi_canonical(blob)
    if not kpi_chk.get('exported_kpi_canonical_valid'):
        blockers.extend(kpi_chk.get('defects') or [])
    road = check_roadmap_coverage(blob)
    if int(road.get('visible_row_count') or 0) < 10:
        blockers.append(
            f'rel3_export_model_drift:roadmap_visible_row_count:'
            f'{road.get("visible_row_count")}')
    ch = rel27_channel_checks(blob)
    for key in ('risk_defects', 'traceability_defects', 'arabic_residues'):
        blockers.extend(ch.get(key) or [])
    return {
        'blocking_errors': list(dict.fromkeys(blockers)),
        'kpi_valid': kpi_chk.get('exported_kpi_canonical_valid'),
        'roadmap_row_count': road.get('visible_row_count'),
        'pillar_check': not check_pillars_after_strategic_heading(
            blob, domain=domain),
        'document_type': dtype,
    }


def validate_export_text(
        route: str,
        *,
        preview_text: str = '',
        preview_html: str = '',
        docx_text: str = '',
        pdf_text: str = '',
        domain: str = 'cyber',
        lang: str = 'ar',
        document_type: str = 'strategy',
        pdf_text_extraction_unreliable: bool = False,
        pdf_bytes_had: bool = False,
        pdf_bytes: bytes = b'',
        docx_bytes: bytes = b'',
        canonical_sections: Optional[Dict[str, str]] = None,
        final_hash: str = '',
        selected_frameworks: Optional[Any] = None,
        strategy_id: Any = None,
        source_traceability_reference=None,
) -> Dict[str, Any]:
    """Route-bound evidence on actual extracted text."""
    gate = validate_actual_export_evidence(
        preview_text,
        docx_text,
        pdf_text,
        domain=domain,
        lang=lang,
        document_type=document_type,
        preview_html=preview_html,
        pdf_text_extraction_unreliable=pdf_text_extraction_unreliable,
        pdf_bytes_had=pdf_bytes_had,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        route_name=route,
        final_hash=final_hash,
        canonical_sections=canonical_sections,
        selected_frameworks=selected_frameworks,
        strategy_id=strategy_id,
        source_traceability_reference=source_traceability_reference,
    )
    # Prefix blockers with rel3 namespace for export routes
    rel3_blockers: List[str] = []
    for err in gate.get('blocking_errors') or []:
        if err.startswith('rel2_') or err.startswith('rel3_'):
            rel3_blockers.append(
                err.replace('rel2_actual_export_evidence_failed',
                            'rel3_export_evidence_failed', 1)
                if 'rel2_actual_export_evidence_failed' in err
                else err)
        else:
            rel3_blockers.append(
                f'rel3_export_evidence_failed:{route}:{err}')
    dtype = str(document_type or 'strategy').strip().lower()
    if dtype not in ('strategy', '') and route in ('docx', 'pdf', 'preview'):
        _strategy_only = (
            'missing_pillars', 'kpi_', 'roadmap_row', 'traceability_',
            'pillars_after', 'exported_kpi', 'rel32_kpi', 'pillar_owner',
            'placeholder_pillar', 'strategic_heading', 'objectives',
        )
        rel3_blockers = [
            b for b in rel3_blockers
            if 'rel33_governance_export_mismatch:' in b
            or not any(tok in b for tok in _strategy_only)]
    gate['blocking_errors'] = rel3_blockers
    gate['rel3_evidence'] = True
    return gate
