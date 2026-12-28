"""Exports of a strategy saved before its frozen copy kept its own indicators.

Earlier versions froze the catalogue indicators next to a document that lists
the organisation's own, so the exported file differed from the screen for as
long as the strategy exists. The document's own table is put into the frozen
copy when it is loaded for export; the database row is not changed.
"""
from __future__ import annotations

from typing import Any, Dict, Tuple


def _names(text: str) -> set:
    from release_engine_v3.generated_kpis import parse_generated_kpi_rows
    return {r['name'] for r in parse_generated_kpi_rows(text)}


def own_kpi_section(content: str, frozen_kpis: str,
                    selected: Any = None) -> Tuple[str, list]:
    """The section built from the document's table, or ('', []) when the
    frozen section already lists the same indicators."""
    from release_engine_v3.display_parity import kpi_section_text
    from release_engine_v3.rel32_compiler import _build_kpis_section
    section = kpi_section_text(content)
    if not section or not _names(section):
        return '', []
    text, rows, _ = _build_kpis_section(
        section, lang='ar', domain='cyber',
        backend={'domain': 'cyber', 'lang': 'ar',
                 'selected_frameworks': list(selected or [])})
    if _names(text) <= _names(frozen_kpis):
        return '', []
    return text, [[r.number, r.name, r.kpi_type, r.target, r.formula,
                   r.source, r.frequency, r.owner] for r in rows]


def _with_own_tree_hash(blob: Dict[str, Any]) -> Dict[str, Any]:
    """The copy with the render tree hash of what it now contains.

    The stored hash describes the catalogue table. A second export in the
    same process compares its file with that hash, so with the old value
    Word followed by PDF was refused."""
    from release_engine_v3.rel32_frozen_artifact_persist import (
        final_document_artifact_from_dict,
    )
    from release_engine_v3.render_tree import build_render_tree
    art = dict(blob['artifact'])
    tree = build_render_tree(
        final_document_artifact_from_dict(art)).render_tree_hash
    art['render_tree_hash'] = tree
    art['export_manifest'] = dict(
        art.get('export_manifest') or {}, render_tree_hash=tree)
    routes = dict(blob.get('route_equivalence') or {})
    routes['generation'] = dict(
        routes.get('generation') or {}, render_tree_hash=tree)
    return dict(blob, artifact=art, rel3_render_tree_hash=tree,
                route_equivalence=routes)


def with_own_kpis(content_json: Dict[str, Any], sections: Dict[str, Any],
                  content: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Copies of the loaded record with the document's own indicators."""
    from release_engine_v3.rel32_frozen_artifact_persist import (
        REL32_FROZEN_DB_KEY,
    )
    blob = content_json.get(REL32_FROZEN_DB_KEY)
    art = blob.get('artifact') if isinstance(blob, dict) else None
    if not isinstance(art, dict):
        return content_json, sections
    legacy = dict(art.get('legacy_sections') or {})
    text, rows = own_kpi_section(
        content, str(legacy.get('kpis') or ''),
        art.get('selected_frameworks'))
    if not text:
        return content_json, sections
    legacy['kpis'] = text
    canon = dict(art.get('canonical_sections') or {})
    if isinstance(canon.get('kpi_kri'), dict):
        canon['kpi_kri'] = dict(
            canon['kpi_kri'], table_rows=rows,
            narrative='\n'.join(ln for ln in text.split('\n')
                                if not ln.lstrip().startswith('|')))
    new_art = dict(art, legacy_sections=legacy, canonical_sections=canon)
    new_blob = _with_own_tree_hash(dict(blob, artifact=new_art))
    new_sections = dict(sections)
    if new_sections.get('kpis'):
        new_sections['kpis'] = text
    return (dict(content_json, **{
        REL32_FROZEN_DB_KEY: new_blob}), new_sections)
