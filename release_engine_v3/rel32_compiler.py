"""PR-REL3.2 — compiler-first canonical strategy document builder."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union

from release_engine_v3.canonical_strategy_document import (
    CanonicalStrategyDocument,
    ConfidenceFactorRow,
    GapRow,
    GapTreatmentRow,
    GovernanceRoleRow,
    KpiFormulaRow,
    KpiRow,
    PillarInitiativeRow,
    PillarRow,
    RiskRegisterRow,
    RoadmapRow,
    StrategicObjectiveRow,
    TraceabilityInitiativeRow,
    TraceabilityGapRow,
)
from release_engine_v3.rel32_registries import (
    ARABIC_CANONICAL_REPAIR_REGISTRY,
    CONFIDENCE_FACTOR_REGISTRY,
    DEFAULT_CONFIDENCE_RATIONALE,
    DEFAULT_CONFIDENCE_SCORE,
    GAP_FAMILY_ORDER,
    GAP_FAMILY_REGISTRY,
    GOVERNANCE_ROLE_REGISTRY,
    KPI_CANONICAL_REGISTRY_FULL,
    PILLAR_INITIATIVE_REGISTRY,
    REL32_CANONICAL_HEADINGS,
    REL32_SECTION_ORDER,
    RISK_TREATMENT_REGISTRY,
    ROADMAP_FAMILY_REGISTRY,
    STRATEGIC_OBJECTIVE_REGISTRY,
    TRACEABILITY_CANONICAL_REGISTRY,
    TRACEABILITY_FAMILY_ORDER,
    resolve_kpi_canonical_registry,
    resolve_strategic_objective_registry,
)
from release_engine_v3.domain_codes import normalize_domain_code

_RAW_AI_MARKDOWN_FORBIDDEN_AS_AUTHORITY = (
    'rel32_forbidden:raw_ai_markdown_structural_authority',
)

_GAP_TABLE_MARKERS = (
    'الفجوة', 'gap', 'الأولوية', 'priority', 'دليل تطبيق', 'implementation guide',
)
_ENV_GAP_GUIDE_MARKERS = (
    'دليل تطبيق الفجوة', 'implementation guide', 'gap guide',
    '#### Gap #', '#### دليل',
)
_GAP_GAP_PREFIXES = ('ضعف ', 'غياب ', 'قصور ', 'عدم ')
_PLACEHOLDER_GAP_PATTERNS = (
    r'فجوة\s*(عامة|مؤقتة|placeholder)',
    r'generic\s*gap',
    r'\[REQUIRES_AI',
    r'TBD|tbd',
)

_MATURITY_ORDER = (
    'initial', 'developing', 'defined', 'managed', 'optimized',
)
_MATURITY_LABEL_AR = {
    'initial': 'ابتدائي',
    'developing': 'تطويري',
    'defined': 'محدد',
    'managed': 'مُدار',
    'optimized': 'محسّن',
}
_MATURITY_LABEL_EN = {
    'initial': 'Initial',
    'developing': 'Developing',
    'defined': 'Defined',
    'managed': 'Managed',
    'optimized': 'Optimized',
}


def _normalize_maturity_level(raw: str) -> str:
    m = (raw or 'initial').strip().lower()
    _map = {
        'أولي': 'initial', 'مبتدئ': 'initial',
        'قيد التطوير': 'developing', 'تطويري': 'developing',
        'intermediate': 'developing',
        'معرّف': 'defined', 'محدد': 'defined',
        'مُدار': 'managed', 'تحت الإدارة': 'managed',
        'مُحسّن': 'optimized', 'محسن': 'optimized',
        'ad-hoc': 'initial', 'ad hoc': 'initial',
    }
    m = _map.get(m, m)
    return m if m in _MATURITY_ORDER else 'initial'


def _target_maturity_level(current: str, *, horizon_months: int = 18) -> str:
    cur = _normalize_maturity_level(current)
    idx = _MATURITY_ORDER.index(cur)
    bump = 2 if horizon_months >= 19 else 1
    return _MATURITY_ORDER[min(idx + bump, len(_MATURITY_ORDER) - 1)]


def _append_maturity_trajectory_block(
        parts: List[str],
        *,
        lang: str,
        maturity_current: str,
        maturity_target: str,
        horizon_months: int,
) -> None:
    """Deterministic consulting-grade maturity trajectory (not AI-dependent)."""
    cur = _normalize_maturity_level(maturity_current)
    tgt = _normalize_maturity_level(maturity_target or _target_maturity_level(
        cur, horizon_months=horizon_months))
    months = max(12, min(24, int(horizon_months or 18)))
    if lang == 'ar':
        cur_l = _MATURITY_LABEL_AR.get(cur, cur)
        tgt_l = _MATURITY_LABEL_AR.get(tgt, tgt)
        parts.append('### مسار النضج المؤسسي')
        parts.append('')
        parts.append(f'مستوى النضج الحالي: {cur_l} ({cur})')
        parts.append(
            f'مستوى النضج المستهدف: {tgt_l} خلال {months} شهراً')
        parts.append('')
        parts.append(
            'يعكس هذا المسار أفق خارطة الطريق وعوامل الثقة التنظيمية '
            f'وقابلية التنفيذ خلال {months} شهراً.')
    else:
        cur_l = _MATURITY_LABEL_EN.get(cur, cur)
        tgt_l = _MATURITY_LABEL_EN.get(tgt, tgt)
        parts.append('### Maturity Trajectory')
        parts.append('')
        parts.append(f'Current maturity level: {cur_l} ({cur})')
        parts.append(
            f'Target maturity level: {tgt_l} within {months} months')
        parts.append('')
        parts.append(
            'This trajectory aligns with the roadmap horizon, confidence '
            f'factors, and domain implementation profile over {months} months.')
    parts.append('')


@dataclass
class CompileResult:
    document: Optional[CanonicalStrategyDocument] = None
    legacy_sections: Dict[str, str] = field(default_factory=dict)
    repairs: List[str] = field(default_factory=list)
    blocking_errors: List[str] = field(default_factory=list)
    passed: bool = False
    diagnostics: Dict[str, Any] = field(default_factory=dict)


def rel32_string_sections(sections: Dict[str, Any]) -> Dict[str, str]:
    """Return only persisted string section bodies (no internal metadata)."""
    return {
        k: v for k, v in (sections or {}).items()
        if isinstance(v, str) and v.strip() and not k.startswith('_')
    }


def _framework_selection_list(value: Any) -> List[str]:
    """Keep whole labels when a legacy caller supplies comma-joined selections.

    Sequence entries are already individual framework labels; preserve them
    exactly, including any punctuation inside a full framework name.
    """
    if isinstance(value, str):
        return [item.strip() for item in re.split(r'[,،]', value) if item.strip()]
    return list(value or [])


def is_rel32_compiler_first(
        *,
        domain: str = 'cyber',
        lang: str = 'ar',
        flags: Optional[Dict[str, Any]] = None,
        document_type: str = 'strategy') -> bool:
    """REL3.2 compiler applies to REL3.3 strategy paths (all domains, Arabic)."""
    from release_engine_v3.rel33_authority import is_rel33_compiler_first
    return is_rel33_compiler_first(
        domain=domain,
        lang=lang,
        flags=flags,
        document_type=document_type,
    )


def _heading_line(section_key: str) -> str:
    return f'## {REL32_CANONICAL_HEADINGS[section_key]}'


def _ensure_section_heading(section_key: str, body: str) -> str:
    """Prepend hardcoded REL3.2 heading; strip AI heading variants."""
    title = REL32_CANONICAL_HEADINGS.get(section_key, section_key)
    blob = (body or '').strip()
    if blob.startswith(f'## {title}'):
        return blob + ('\n' if not blob.endswith('\n') else '')
    lines = blob.splitlines()
    while lines and lines[0].strip().startswith('#'):
        lines.pop(0)
    while lines and not lines[0].strip():
        lines.pop(0)
    core = '\n'.join(lines).strip()
    if core:
        return f'## {title}\n\n{core}\n'
    return f'## {title}\n'


def _strip_markdown_tables(text: str) -> str:
    lines = (text or '').splitlines()
    kept: List[str] = []
    in_table = False
    for ln in lines:
        if ln.strip().startswith('|'):
            in_table = True
            continue
        if in_table and not ln.strip():
            in_table = False
            continue
        if not in_table:
            if ln.strip().startswith('#'):
                continue
            if any(m in ln for m in _ENV_GAP_GUIDE_MARKERS):
                continue
            kept.append(ln)
    return '\n'.join(kept).strip()


def _looks_like_gap_table(text: str) -> bool:
    blob = (text or '').lower()
    if not blob.strip().startswith('|'):
        return False
    hits = sum(1 for m in _GAP_TABLE_MARKERS if m.lower() in blob)
    return hits >= 2


def _extract_narrative_from_blob(blob: str) -> str:
    return _strip_markdown_tables(blob)


def _normalize_raw_input(
        raw_ai_output: Union[str, Dict[str, str], None],
) -> Tuple[Dict[str, str], str]:
    if isinstance(raw_ai_output, dict):
        sections = {
            k: v for k, v in raw_ai_output.items()
            if isinstance(v, str) and not str(k).startswith('_')}
        md = '\n\n'.join(
            f'## {k}\n\n{v}' for k, v in sections.items() if v.strip())
        return sections, md
    text = str(raw_ai_output or '')
    sections: Dict[str, str] = {}
    if not text.strip():
        return sections, text
    chunks = re.split(r'(?m)^##\s+', text)
    for chunk in chunks:
        chunk = chunk.strip()
        if not chunk:
            continue
        lines = chunk.split('\n', 1)
        heading = lines[0].strip()
        body = lines[1].strip() if len(lines) > 1 else ''
        key = _map_heading_to_key(heading)
        if key:
            sections[key] = body
    return sections, text


def _map_heading_to_key(heading: str) -> str:
    h = (heading or '').strip().lower()
    mapping = (
        ('رؤية', 'vision'), ('أهداف', 'vision'), ('vision', 'vision'),
        ('ركائز', 'pillars'), ('pillar', 'pillars'),
        ('بيئة', 'environment'), ('تهديد', 'environment'),
        ('environment', 'environment'),
        ('فجو', 'gaps'), ('gap', 'gaps'),
        ('خارطة', 'roadmap'), ('roadmap', 'roadmap'),
        ('مؤشر', 'kpis'), ('kpi', 'kpis'),
        ('ثقة', 'confidence'), ('مخاطر', 'confidence'),
        ('confidence', 'confidence'), ('risk', 'confidence'),
        ('حوكمة', 'governance'), ('governance', 'governance'),
        ('تتبع', 'traceability'), ('traceability', 'traceability'),
        ('ملحق', 'appendices'), ('append', 'appendices'),
    )
    for needle, key in mapping:
        if needle in h:
            return key
    return ''


def _relocate_misplaced_gaps(sections: Dict[str, str]) -> Tuple[Dict[str, str], List[str]]:
    repairs: List[str] = []
    out = dict(sections)
    env = out.get('environment', '') or ''
    gaps = out.get('gaps', '') or ''
    if _looks_like_gap_table(env) or any(m in env for m in _ENV_GAP_GUIDE_MARKERS):
        out['environment'] = _extract_narrative_from_blob(env)
        repairs.append('rel32:removed_gap_table_from_environment')
        if not gaps.strip() or _looks_like_gap_table(env):
            out['gaps'] = env if _looks_like_gap_table(env) else gaps
            repairs.append('rel32:relocated_gap_content_from_environment')
    return out, repairs


def _build_vision_section(
        narrative: str,
        *,
        lang: str,
        backend: Dict[str, Any],
        domain: str = 'cyber',
) -> Tuple[str, Tuple[StrategicObjectiveRow, ...]]:
    rows: List[StrategicObjectiveRow] = []
    parts = [_heading_line('vision'), '']
    if narrative.strip():
        from release_engine.rendered_evidence_validator import _repair_arabic_blob
        narrative = _apply_arabic_registry_repairs(
            _repair_arabic_blob(narrative.strip()))
        parts = [_heading_line('vision'), '', narrative, '']
    parts.append(
        '| # | الهدف الاستراتيجي | المستهدف القابل للقياس | '
        'المبرر | الإطار الزمني |')
    parts.append('|---|---|---|---|---|')
    so_registry = resolve_strategic_objective_registry(domain)
    for i, fam in enumerate(so_registry, 1):
        cat = so_registry[fam]
        obj, tgt, rationale, tf = cat[0], cat[1], cat[2], cat[3]
        rows.append(StrategicObjectiveRow(
            str(i), obj, tgt, rationale, tf, family=fam))
        parts.append(f'| {i} | {obj} | {tgt} | {rationale} | {tf} |')
    return '\n'.join(parts) + '\n', tuple(rows)


def _build_pillars_section(
        narrative: str,
        *,
        lang: str,
        domain: str = '',
) -> Tuple[str, Tuple[PillarRow, ...], Tuple[PillarInitiativeRow, ...]]:
    from release_engine_v3.rel33_domain_substance import (
        require_rel33_substance_domain,
    )
    dcode = require_rel33_substance_domain(domain, 'pillars_section')
    if dcode != 'cyber':
        return _build_domain_pillars_section(
            narrative, lang=lang, domain=dcode)
    from release_engine.pillar_model import _build_canonical_pillars

    text = _build_canonical_pillars(lang)
    text = re.sub(r'^##\s+[^\n]+', _heading_line('pillars'), text, count=1, flags=re.M)
    from release_engine.pillar_model import _PILLAR_CATALOG_AR

    pillars: List[PillarRow] = []
    initiatives: List[PillarInitiativeRow] = []
    for fam, catalog_rows in PILLAR_INITIATIVE_REGISTRY.items():
        heading = ''
        for h, rows in _PILLAR_CATALOG_AR:
            if rows == catalog_rows:
                heading = h.lstrip('#').strip()
                break
        pillars.append(PillarRow(heading, family=fam))
        owner_map = {
            'فريق CSIRT': 'قائد CSIRT',
            'IAM/PAM/MFA': 'مدير IAM/PAM',
            'تصنيف البيانات': 'مدير حماية البيانات',
            'DLP': 'مدير حماية البيانات',
            'النسخ الاحتياطي': 'مدير IT',
            'التعافي من الكوارث': 'مدير BCP',
            'استمرارية الأعمال': 'مدير BCP',
        }
        for init, desc, output in catalog_rows:
            owner = owner_map.get(init, 'CISO')
            if 'SOC' in init:
                owner = 'مدير SOC'
            initiatives.append(PillarInitiativeRow(
                init, desc, output, owner, pillar_family=fam))
    if narrative.strip():
        text = _heading_line('pillars') + '\n\n' + narrative.strip() + '\n\n' + '\n'.join(
            text.split('\n')[2:])
    return text, tuple(pillars), tuple(initiatives)


def _build_domain_pillars_section(
        narrative: str,
        *,
        lang: str,
        domain: str,
) -> Tuple[str, Tuple[PillarRow, ...], Tuple[PillarInitiativeRow, ...]]:
    """REL3.3 — non-cyber pillars come from the domain substance catalog only."""
    _ = lang
    from release_engine_v3.rel32_registries import resolve_pillar_catalog
    catalog = resolve_pillar_catalog(domain)
    parts = [_heading_line('pillars'), '']
    if narrative.strip():
        from release_engine.rendered_evidence_validator import _repair_arabic_blob
        parts.extend([
            _apply_arabic_registry_repairs(_repair_arabic_blob(narrative.strip())),
            ''])
    pillars: List[PillarRow] = []
    initiatives: List[PillarInitiativeRow] = []
    for i, (heading, pillar_narrative, inits) in enumerate(catalog, 1):
        fam = f'{domain}_pillar_{i}'
        pillars.append(PillarRow(heading, family=fam))
        parts.append(f'### {heading}')
        parts.append('')
        parts.append(pillar_narrative)
        parts.append('')
        parts.append('| المبادرة | الوصف | المخرج المتوقع | المسؤول |')
        parts.append('|---|---|---|---|')
        for init, desc, output, owner in inits:
            initiatives.append(PillarInitiativeRow(
                init, desc, output, owner, pillar_family=fam))
            parts.append(f'| {init} | {desc} | {output} | {owner} |')
        parts.append('')
    text = '\n'.join(parts).rstrip() + '\n'
    return text, tuple(pillars), tuple(initiatives)


def _apply_arabic_registry_repairs(text: str) -> str:
    out = text or ''
    for bad, good in ARABIC_CANONICAL_REPAIR_REGISTRY:
        out = out.replace(bad, good)
    return out


def _build_environment_section(
        narrative: str, *, domain: str = '', lang: str = 'ar') -> str:
    from release_engine.rendered_evidence_validator import _repair_arabic_blob
    from release_engine_v3.rel33_domain_substance import (
        require_rel33_substance_domain,
    )
    dcode = require_rel33_substance_domain(domain, 'environment_section')
    if dcode == 'cyber':
        if str(lang or 'ar').lower().startswith('en'):
            default = (
                'The regulatory environment includes NCA ECC and NCA DCC '
                'requirements and national data-protection controls, with a '
                'threat context of phishing, malware, data leakage, '
                'supply-chain risk, and operational impact on critical systems.')
        else:
            default = (
                'تشمل البيئة التنظيمية متطلبات NCA ECC وNCA DCC '
                'وضوابط حماية البيانات الوطنية، مع سياق تهديدات التصيد '
                'والبرمجيات الخبيثة وتسرب البيانات ومخاطر سلسلة التوريد '
                'والتشغيل على الأنظمة الحرجة.')
    else:
        from release_engine_v3.rel32_registries import resolve_environment_default
        default = resolve_environment_default(dcode)
    body = (narrative or '').strip()
    if body:
        body = _apply_arabic_registry_repairs(_repair_arabic_blob(body))
    if not body or len(body) < 80:
        body = default if not body else f'{body}\n\n{default}'
    return f'{_heading_line("environment")}\n\n{body}\n'


def _build_gaps_section(
        ai_gaps: str,
        *,
        domain: str = '',
) -> Tuple[str, Tuple[GapRow, ...], Tuple[GapTreatmentRow, ...]]:
    from release_engine_v3.rel32_registries import resolve_gap_family_registry
    gap_order, gap_registry = resolve_gap_family_registry(domain)
    gap_rows: List[GapRow] = []
    treatments: List[GapTreatmentRow] = []
    parts = [_heading_line('gaps'), '']
    parts.append('| # | الفجوة | الوصف | الأولوية | الحالة |')
    parts.append('|---|---|---|---|---|')
    for i, fam in enumerate(gap_order, 1):
        spec = gap_registry[fam]
        gap_rows.append(GapRow(
            str(i), spec['gap_label'], spec['description'],
            spec['priority'], spec['status'], family=fam,
            framework=spec['framework']))
        parts.append(
            f'| {i} | {spec["gap_label"]} | {spec["description"]} | '
            f'{spec["priority"]} | {spec["status"]} |')
        treatments.append(GapTreatmentRow(
            spec['gap_label'], '1',
            spec['treatment'], spec['owner'], '6-12 شهراً',
            f'إغلاق فجوة {spec["gap_label"]}'))
    parts.append('')
    for i, gr in enumerate(gap_rows[:5], 1):
        parts.append(f'#### دليل تطبيق الفجوة {i}: {gr.gap_label}')
        tr = treatments[i - 1]
        parts.append(
            '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |')
        parts.append('|---|---|---|---|---|')
        parts.append(
            f'| {tr.step} | {tr.action} | {tr.owner} | '
            f'{tr.timeframe} | {tr.output} |')
        parts.append('')
    return '\n'.join(parts).strip() + '\n', tuple(gap_rows), tuple(treatments)


def _build_roadmap_section(
        ai_roadmap: str,
        *,
        lang: str,
        domain: str,
        backend: Dict[str, Any],
) -> Tuple[str, Tuple[RoadmapRow, ...]]:
    """Build roadmap from domain registry — never cyber fallback for data."""
    _ = ai_roadmap
    from release_engine_v3.rel32_registries import (
        resolve_roadmap_families,
        resolve_roadmap_family_registry,
    )
    families = resolve_roadmap_families(domain)
    registry = resolve_roadmap_family_registry(domain)
    parts = [_heading_line('roadmap'), '']
    parts.append(
        '| المرحلة | الإطار الزمني | المبادرة | المالك | '
        'المخرج | الإطار |')
    parts.append('|---|---|---|---|---|---|')
    for fam in families:
        cat = tuple(registry.get(fam) or ())
        if len(cat) < 6:
            continue
        parts.append(
            f'| {cat[0]} | {cat[1]} | {cat[2]} | {cat[3]} | '
            f'{cat[4]} | {cat[5]} |')
    text = '\n'.join(parts) + '\n'
    from release_engine.roadmap_model import finalize_roadmap
    sections, _ = finalize_roadmap(
        {'roadmap': text},
        lang=lang,
        domain=domain,
        selected_frameworks=backend.get('selected_frameworks') or [],
        backend=backend)
    text = _ensure_section_heading('roadmap', sections.get('roadmap', text))
    return text, tuple(_parse_roadmap_rows(text))


def _parse_roadmap_rows(text: str) -> List[RoadmapRow]:
    rows: List[RoadmapRow] = []
    for ln in (text or '').splitlines():
        if not ln.strip().startswith('|') or '---' in ln:
            continue
        cells = [c.strip() for c in ln.strip('|').split('|')]
        if len(cells) < 6:
            continue
        first = (cells[0] or '').strip()
        if first in ('المرحلة', 'Phase', 'p', '#', 'الفترة', 'Period'):
            continue
        if first.lower() in ('phase', 'period', 'initiative', 'owner'):
            continue
        rows.append(RoadmapRow(
            cells[0], cells[1], cells[2], cells[3], cells[4], cells[5]))
    return rows


def _build_kpis_section(
        ai_kpis: str,
        *,
        lang: str,
        backend: Dict[str, Any],
        domain: str = '',
) -> Tuple[str, Tuple[KpiRow, ...], Tuple[KpiFormulaRow, ...]]:
    from release_engine_v3.rel33_domain_substance import (
        require_rel33_substance_domain,
    )
    dcode = require_rel33_substance_domain(domain, 'kpis_section')
    backend = dict(backend or {})
    backend.setdefault('domain', dcode)
    parts = [_heading_line('kpis'), '']
    parts.append(
        '| # | وصف المؤشر | النوع | القيمة المستهدفة | '
        'صيغة الاحتساب | مصدر | التكرار | المالك |')
    parts.append('|---|---|---|---|---|---|---|---|')
    kpi_rows: List[KpiRow] = []
    formula_rows: List[KpiFormulaRow] = []
    kpi_registry = resolve_kpi_canonical_registry(dcode)
    order = list(kpi_registry.keys())
    if not order:
        if dcode == 'cyber':
            order = list(KPI_CANONICAL_REGISTRY_FULL.keys()) or [
                'soc_mttd', 'incident_response_mttr']
        else:
            raise ValueError(f'rel33_substance_domain_missing:kpi_registry:{dcode}')
    _domain_default_owner = {
        'cyber': 'CISO',
        'data': 'CDO',
        'ai': 'مدير حوكمة AI',
        'dt': 'مدير التحول الرقمي',
        'erm': 'رئيس إدارة المخاطر',
        'global': 'مدير تقييم الفجوات',
    }
    for i, fam in enumerate(order, 1):
        reg = kpi_registry[fam]
        owner = reg.get('owner') or _domain_default_owner.get(dcode, '')
        freq = reg.get('frequency') or 'شهري'
        if owner in ('—', '-', '—', '') or owner == freq:
            owner = reg.get('owner') or _domain_default_owner.get(dcode, '')
        kpi_rows.append(KpiRow(
            str(i), reg['label_ar'], reg.get('kpi_type', 'KPI'),
            reg['target'], reg['formula'], reg['source'],
            freq, owner, family=fam))
        parts.append(
            f'| {i} | {reg["label_ar"]} | {reg.get("kpi_type", "KPI")} | '
            f'{reg["target"]} | {reg["formula"]} | {reg["source"]} | '
            f'{freq} | {owner} |')
        formula_rows.append(KpiFormulaRow(
            str(i), reg['label_ar'], reg['formula'], reg['source']))
    parts.append('')
    parts.append('### صيغة الاحتساب')
    parts.append('')
    parts.append('| # | المؤشر | صيغة الاحتساب | مصدر البيانات |')
    parts.append('|---|---|---|---|')
    for fr in formula_rows:
        parts.append(
            f'| {fr.number} | {fr.name} | {fr.formula} | {fr.source} |')
    text = '\n'.join(parts) + '\n'
    sections = {'kpis': text}
    from release_engine.kpi_model import repair_kpi_canonical_families
    sections, _ = repair_kpi_canonical_families(
        sections, lang=lang, backend=backend)
    from release_engine_v3.rel32_kpi_assessment_guides import (
        build_kpi_assessment_guides_block,
        _kpi_rows_from_section,
    )
    guide_rows = _kpi_rows_from_section(sections['kpis'])
    sections['kpis'] = (
        sections['kpis'].rstrip()
        + build_kpi_assessment_guides_block(guide_rows, lang=lang))
    return sections['kpis'], tuple(kpi_rows), tuple(formula_rows)


def _build_confidence_section(
        ai_confidence: str,
        *,
        lang: str,
        domain: str = '',
        maturity_current: str = 'initial',
        maturity_target: str = '',
        horizon_months: int = 18,
) -> Tuple[str, Tuple[ConfidenceFactorRow, ...], Tuple[RiskRegisterRow, ...], str, str]:
    from release_engine.risk_treatment_model import (
        specific_risk_treatment_for_blob,
    )
    from release_engine_v3.rel33_domain_substance import (
        require_rel33_substance_domain,
    )
    dcode = require_rel33_substance_domain(domain, 'confidence_section')
    score = DEFAULT_CONFIDENCE_SCORE
    rationale = DEFAULT_CONFIDENCE_RATIONALE
    m = re.search(r'(\d{1,3})\s*%', ai_confidence or '')
    if m:
        score = f'{m.group(1)}%'
    score_val = int(re.sub(r'\D', '', score) or '76')
    factor_rows: List[ConfidenceFactorRow] = []
    parts = [_heading_line('confidence'), '']
    parts.append(f'درجة الثقة: {score}')
    parts.append('')
    parts.append('مبررات التقييم:')
    parts.append(rationale)
    parts.append('')
    _append_maturity_trajectory_block(
        parts,
        lang=lang,
        maturity_current=maturity_current,
        maturity_target=maturity_target,
        horizon_months=horizon_months,
    )
    parts.append('### عوامل النجاح الحرجة')
    parts.append('')
    parts.append('| # | العامل | الوصف | الأهمية |')
    parts.append('|---|---|---|---|')
    grade = str(min(5, max(1, round(score_val / 20))))
    if dcode == 'cyber':
        _factor_desc = {
            'اكتمال المدخلات': 'اكتمال مدخلات التقييم والبيانات المرجعية',
            'تغطية الأطر المرجعية': 'تغطية NCA ECC وNCA DCC والمتطلبات التنظيمية',
            'جدوى خارطة الطريق': 'قابلية تنفيذ خارطة الطريق ضمن الأفق الزمني',
            'جاهزية الموارد': 'توفر الموارد البشرية والتقنية والتمويل',
            'نضج الحوكمة': 'نضج هيكل الحوكمة والمساءلة السيبرانية',
            'جاهزية حماية البيانات': 'جاهزية ضوابط حماية البيانات والخصوصية',
        }
    else:
        _factor_desc = {
            'اكتمال المدخلات': 'اكتمال مدخلات التقييم والبيانات المرجعية',
            'تغطية الأطر المرجعية': 'تغطية الأطر المرجعية للمجال والمتطلبات التنظيمية',
            'جدوى خارطة الطريق': 'قابلية تنفيذ خارطة الطريق ضمن الأفق الزمني',
            'جاهزية الموارد': 'توفر الموارد البشرية والتقنية والتمويل',
            'نضج الحوكمة': 'نضج هيكل الحوكمة والمساءلة المؤسسية',
            'جاهزية حماية البيانات': 'جاهزية ضوابط البيانات والخصوصية للمجال',
        }
    for i, (fname, weight) in enumerate(CONFIDENCE_FACTOR_REGISTRY, 1):
        w_pct = int(re.sub(r'\D', '', weight) or '0')
        contrib = f'{round(w_pct * score_val / 100, 1)}%'
        desc = _factor_desc.get(fname, fname)
        importance = 'عالية' if w_pct >= 20 else 'متوسطة'
        factor_rows.append(ConfidenceFactorRow(fname, weight, grade, contrib))
        parts.append(f'| {i} | {fname} | {desc} | {importance} |')
    parts.append('')
    parts.append('### المخاطر الرئيسية')
    parts.append('')
    parts.append(
        '| # | المخاطر | الاحتمالية | التأثير | خطة المعالجة | المالك |')
    parts.append('|---|---|---|---|---|---|')
    risk_rows: List[RiskRegisterRow] = []
    if dcode == 'cyber':
        risk_labels = (
            ('امتثال تنظيمي', 'متوسط', 'عالٍ', 'compliance', 'مدير الامتثال', ''),
            ('قدرات رصد وكشف', 'متوسط', 'عالٍ', 'capabilities', 'مدير SOC', ''),
            ('حماية البيانات', 'متوسط', 'عالٍ', 'data_protection',
             'مدير حماية البيانات', ''),
            ('استجابة للحوادث', 'متوسط', 'عالٍ', 'incident_response',
             'قائد CSIRT', ''),
            ('موارد وتمويل', 'منخفض', 'متوسط', 'resource_capacity', 'CISO', ''),
            ('استمرارية التشغيل', 'منخفض', 'عالٍ', 'operational_continuity',
             'مدير استمرارية الأعمال', ''),
        )
    else:
        from release_engine_v3.rel32_registries import resolve_confidence_risk_rows
        risk_labels = tuple(
            (r, lik, imp, theme, owner, treat)
            for r, lik, imp, theme, owner, treat
            in resolve_confidence_risk_rows(dcode)
        )
    for i, row in enumerate(risk_labels, 1):
        risk, lik, imp, theme, owner = row[0], row[1], row[2], row[3], row[4]
        treatment = row[5] if len(row) > 5 and row[5] else RISK_TREATMENT_REGISTRY.get(
            theme, specific_risk_treatment_for_blob(risk, lang=lang))
        risk_rows.append(RiskRegisterRow(
            str(i), risk, lik, imp, treatment, owner, theme=theme))
        parts.append(f'| {i} | {risk} | {lik} | {imp} | {treatment} | {owner} |')
    return '\n'.join(parts) + '\n', tuple(factor_rows), tuple(risk_rows), score, rationale


def _build_governance_section(
        *,
        domain: str = '',
) -> Tuple[str, Tuple[GovernanceRoleRow, ...]]:
    from release_engine_v3.rel32_registries import resolve_governance_role_registry
    from release_engine_v3.rel33_domain_substance import (
        require_rel33_substance_domain,
    )
    dcode = require_rel33_substance_domain(domain, 'governance_section')
    registry = resolve_governance_role_registry(dcode)
    parts = [_heading_line('governance'), '']
    parts.append(
        '| الدور | نطاق المسؤولية | المساءلة | '
        'التقارير / التصعيد | الإطار المرتبط |')
    parts.append('|---|---|---|---|---|')
    roles: List[GovernanceRoleRow] = []
    for spec in registry.values():
        roles.append(GovernanceRoleRow(
            spec['role'], spec['scope'], spec['accountability'],
            spec['escalation'], spec['framework']))
        parts.append(
            f'| {spec["role"]} | {spec["scope"]} | {spec["accountability"]} | '
            f'{spec["escalation"]} | {spec["framework"]} |')
    return '\n'.join(parts) + '\n', tuple(roles)


def _build_traceability_section(
        *,
        lang: str,
        domain: str = '',
        backend: Optional[Dict[str, Any]] = None,
) -> Tuple[str, Tuple[TraceabilityGapRow, ...], Tuple[TraceabilityInitiativeRow, ...]]:
    from release_engine.traceability_substance_model import (
        build_canonical_traceability_from_registry,
    )
    from release_engine_v3.rel32_registries import resolve_trace_registry
    from release_engine_v3.rel33_domain_substance import (
        require_rel33_substance_domain,
    )
    dcode = require_rel33_substance_domain(domain, 'traceability_section')
    text = build_canonical_traceability_from_registry(
        lang=lang, domain=dcode, backend=backend)
    text = re.sub(
        r'^##\s+[^\n]+', _heading_line('traceability'), text, count=1, flags=re.M)
    gap_matrix: List[TraceabilityGapRow] = []
    init_matrix: List[TraceabilityInitiativeRow] = []
    order, registry = resolve_trace_registry(dcode)
    for fam in order:
        spec = registry[fam]
        gap_matrix.append(TraceabilityGapRow(
            spec['framework'], spec['capability'], spec['expected_gap'], fam))
        init_matrix.append(TraceabilityInitiativeRow(
            spec['framework'], spec['capability'], spec['expected_gap'],
            spec['initiative'], spec['metric'], spec['risk'], fam))
    return text, tuple(gap_matrix), tuple(init_matrix)


def _document_from_sections(
        sections: Dict[str, str],
        *,
        metadata: Dict[str, Any],
        lang: str,
        domain: str,
        backend: Dict[str, Any],
) -> CanonicalStrategyDocument:
    vision_text, objectives = _build_vision_section(
        _extract_narrative_from_blob(sections.get('vision', '')),
        lang=lang, backend=backend, domain=domain)
    pillars_text, pillars, initiatives = _build_pillars_section(
        _extract_narrative_from_blob(sections.get('pillars', '')),
        lang=lang, domain=domain)
    env_text = _build_environment_section(
        _extract_narrative_from_blob(sections.get('environment', '')),
        domain=domain, lang=lang)
    gaps_text, gaps, treatments = _build_gaps_section(
        sections.get('gaps', ''), domain=domain)
    roadmap_text, roadmap = _build_roadmap_section(
        sections.get('roadmap', ''),
        lang=lang, domain=domain, backend=backend)
    kpis_text, kpis, formulas = _build_kpis_section(
        sections.get('kpis', ''), lang=lang, backend=backend, domain=domain)
    _horizon = int(metadata.get('roadmap_horizon_months') or 18)
    _maturity_cur = str(
        metadata.get('maturity_level') or metadata.get('maturity') or 'initial')
    _maturity_tgt = str(metadata.get('maturity_target') or '')
    conf_text, factors, risks, score, rationale = _build_confidence_section(
        sections.get('confidence', ''),
        lang=lang,
        domain=domain,
        maturity_current=_maturity_cur,
        maturity_target=_maturity_tgt,
        horizon_months=_horizon,
    )
    gov_text, gov_roles = _build_governance_section(domain=domain)
    trace_text, trace_gaps, trace_inits = _build_traceability_section(
        lang=lang, domain=domain, backend=backend)
    appendices = sections.get('appendices', '') or ''

    compiled_sections = {
        'vision': vision_text,
        'pillars': pillars_text,
        'environment': env_text,
        'gaps': gaps_text,
        'roadmap': roadmap_text,
        'kpis': kpis_text,
        'confidence': conf_text,
        'governance': gov_text,
        'traceability': trace_text,
        'appendices': appendices,
    }

    doc = CanonicalStrategyDocument(
        metadata=dict(metadata),
        vision=_extract_narrative_from_blob(sections.get('vision', '')),
        strategic_objectives=objectives,
        pillars=pillars,
        pillar_initiatives=initiatives,
        environment_context=_extract_narrative_from_blob(
            sections.get('environment', '')),
        gaps=gaps,
        gap_treatments=treatments,
        roadmap=roadmap,
        kpis=kpis,
        kpi_formulas=formulas,
        risk_register=risks,
        confidence_factors=factors,
        confidence_score=score,
        confidence_rationale=rationale,
        governance_roles=gov_roles,
        traceability_gap_matrix=trace_gaps,
        traceability_initiative_matrix=trace_inits,
        appendices=appendices,
        compiler_version='rel32',
        source_authority='canonical_compiler',
    )
    doc.metadata['_compiled_sections'] = compiled_sections
    return doc


def canonical_document_to_legacy_sections(
        doc: CanonicalStrategyDocument) -> Dict[str, str]:
    cached = (doc.metadata or {}).get('_compiled_sections')
    if isinstance(cached, dict) and cached:
        return dict(cached)
    backend: Dict[str, Any] = doc.metadata or {}
    built = _document_from_sections(
        {}, metadata=doc.metadata,
        lang=backend.get('lang', 'ar'),
        domain=str(backend.get('domain') or ''),
        backend=backend)
    return dict((built.metadata or {}).get('_compiled_sections') or {})


def _run_post_compile_repairs(
        sections: Dict[str, str],
        *,
        lang: str,
        domain: str,
        backend: Dict[str, Any],
) -> Tuple[Dict[str, str], List[str]]:
    repairs: List[str] = []
    out = dict(sections)
    try:
        from release_engine.kpi_model import repair_kpi_canonical_families
        out, kpi_diag = repair_kpi_canonical_families(
            out, lang=lang, backend=backend)
        if kpi_diag.get('action_taken') != 'no_changes':
            repairs.append('rel32:kpi_canonical_dedup')
    except Exception:  # noqa: BLE001
        pass
    try:
        from release_engine.traceability_substance_model import (
            repair_traceability_canonical_families,
        )
        out, trace_diag = repair_traceability_canonical_families(
            out, lang=lang, domain=domain, backend=backend)
        if trace_diag.get('action_taken') != 'no_changes':
            repairs.append('rel32:traceability_canonical_repair')
    except Exception:  # noqa: BLE001
        pass
    try:
        from release_engine.roadmap_model import finalize_roadmap
        out, rm_diag = finalize_roadmap(
            out, lang=lang, domain=domain,
            selected_frameworks=backend.get('selected_frameworks') or [],
            backend=backend)
        if (rm_diag.get('action_taken') or '') not in (
                '', 'no_changes', 'skipped_non_cyber'):
            repairs.append('rel32:roadmap_owners_enforced')
    except Exception:  # noqa: BLE001
        pass
    try:
        from release_engine.arabic_language_gate import (
            repair_arabic_canonical_text_before_freeze,
        )
        out, ar_diag = repair_arabic_canonical_text_before_freeze(
            out, lang=lang, backend=backend)
        if ar_diag.get('sections_repaired'):
            repairs.append('rel32:arabic_canonical_repair')
    except Exception:  # noqa: BLE001
        pass
    try:
        from release_engine_v3.rel32_kpi_assessment_guides import (
            repair_kpi_assessment_guides_for_sections,
        )
        out, kpi_guide_diag = repair_kpi_assessment_guides_for_sections(
            out, lang=lang, backend=backend)
        if kpi_guide_diag.get('inserted'):
            repairs.append('rel32:kpi_assessment_guides_repair')
    except Exception:  # noqa: BLE001
        pass
    for key in REL32_SECTION_ORDER:
        if key in out and key in REL32_CANONICAL_HEADINGS and out.get(key):
            out[key] = _ensure_section_heading(key, out[key])
    return out, repairs


def _has_placeholder_gaps(text: str) -> bool:
    blob = (text or '').lower()
    return any(re.search(p, blob) for p in _PLACEHOLDER_GAP_PATTERNS)


def _provider_table_authority_enabled(domain: str, backend: Dict[str, Any]) -> bool:
    """CCC has no catalog authority: its substance must come from the provider.

    Keep the existing domain-specific fallback contract outside this path. A
    caller may retain the accepted provider snapshot across legacy repair passes;
    the snapshot is parsed and validated again, never treated as compiled output.
    """
    if domain != 'cyber':
        return False
    if isinstance(backend.get('provider_strategy_sections'), dict):
        return True
    frameworks = (backend['requested_frameworks'] if backend.get('requested_frameworks') is not None
                  else backend.get('selected_frameworks')) or []
    if isinstance(frameworks, str):
        frameworks = [frameworks]
    return any(re.search(r'\bCCC\b|cloud cybersecurity controls|الضوابط.*السحاب',
                         str(fw).replace('_', ' '), re.I) for fw in frameworks)


def _provider_table_cells(line: str) -> List[str]:
    return [cell.strip().replace(r'\|', '|') for cell in
            re.split(r'(?<!\\)\|', line.strip().strip('|'))]


def _provider_column_indices(header: List[str], columns: Any) -> Optional[List[int]]:
    """Bind complete named schemas without confusing timeframe with framework."""
    normalized = [re.sub(r'[*`]', '', c).strip().lower() for c in header]
    indices: List[int] = []
    for col in columns:
        labels = [str(col.get(k) or '').lower() for k in ('label_ar', 'label_en')]
        exact = [i for i, cell in enumerate(normalized)
                 if cell and cell in labels and i not in indices]
        candidates = exact or [
            i for i, cell in enumerate(normalized) if i not in indices
            and any(str(word).lower() in cell for word in col.get('keywords', ()))]
        if not candidates:
            return None
        indices.append(candidates[0])
    return indices


def _canonicalize_provider_tables(
        text: str, schema_id: str, *, lang: str, preserve_row_numbers: bool = False,
) -> Tuple[str, List[Tuple[str, Dict[str, str]]], List[str]]:
    """Canonicalize structure while retaining every supplied semantic cell.

    Only tables with all named columns are accepted. Invalid rows remain a
    blocking error, instead of being silently repaired with catalog substance.
    """
    from release_engine_v3.rel32_table_schema_binding import REL32_TABLE_SCHEMAS
    columns = REL32_TABLE_SCHEMAS[schema_id]['columns']
    if schema_id == 'trace_fw_init':
        # The canonical typed model also supports the provider's combined
        # framework/capability/gap/initiative/metric/risk matrix.
        columns = (
            REL32_TABLE_SCHEMAS['trace_fw_gap']['columns'][0],
            REL32_TABLE_SCHEMAS['trace_fw_gap']['columns'][1],
            REL32_TABLE_SCHEMAS['trace_fw_gap']['columns'][2],
            *REL32_TABLE_SCHEMAS['trace_fw_init']['columns'][1:],
        )
    lines = (text or '').splitlines()
    rendered: List[str] = []
    bound: List[Tuple[str, Dict[str, str]]] = []
    errors: List[str] = []
    heading = ''
    cursor = 0
    while cursor < len(lines):
        line = lines[cursor]
        if re.match(r'^#{3,6}\s+', line.strip()):
            heading = re.sub(r'^#+\s*', '', line.strip())
        if not line.strip().startswith('|') or cursor + 1 >= len(lines):
            rendered.append(line)
            cursor += 1
            continue
        header = _provider_table_cells(line)
        separator = _provider_table_cells(lines[cursor + 1])
        if not separator or not all(re.fullmatch(r':?-{3,}:?', c) for c in separator):
            rendered.append(line)
            cursor += 1
            continue
        selected_columns = columns
        indices = _provider_column_indices(header, selected_columns)
        if indices is None and schema_id == 'trace_fw_init':
            selected_columns = REL32_TABLE_SCHEMAS[schema_id]['columns']
            indices = _provider_column_indices(header, selected_columns)
        if indices is None:
            rendered.append(line)
            cursor += 1
            continue
        labels = [str(c.get('label_en' if lang == 'en' else 'label_ar'))
                  for c in selected_columns]
        rendered.extend(['| ' + ' | '.join(labels) + ' |',
                         '|' + '|'.join('---' for _ in labels) + '|'])
        cursor += 2
        while cursor < len(lines) and lines[cursor].strip().startswith('|'):
            cells = _provider_table_cells(lines[cursor])
            cursor += 1
            if len(cells) != len(header):
                errors.append(f'rel32_provider_schema:{schema_id}:column_count')
                continue
            row = {str(col['key']): cells[idx]
                   for col, idx in zip(selected_columns, indices)}
            if any(not value or value in ('—', '-', 'TBD', 'TODO')
                   for value in row.values()):
                errors.append(f'rel32_provider_schema:{schema_id}:missing_value')
                continue
            if 'row_num' in row and not preserve_row_numbers:
                row['row_num'] = str(len(bound) + 1)
            bound.append((heading, row))
            values = [row[str(col['key'])].replace('|', r'\|') for col in selected_columns]
            rendered.append('| ' + ' | '.join(values) + ' |')
    return '\n'.join(rendered).strip() + '\n', bound, list(dict.fromkeys(errors))


PROVIDER_SECTION_SCHEMAS = {
    'vision': 'strategic_objectives', 'pillars': 'pillar_initiatives',
    'gaps': 'gap_main', 'roadmap': 'roadmap', 'kpis': 'kpi_main',
    'governance': 'governance', 'traceability': 'trace_fw_init',
}

PROVIDER_SECTION_MIN_ROWS = {
    'vision': 8, 'pillars': 12, 'gaps': 10, 'roadmap': 12,
    'kpis': 10, 'governance': 6, 'traceability': 8,
}


# The source-scoped Arabic consulting path proves coverage and traceability
# separately; its table structure does not impose a ten-row evidence quota.
SCOPED_PROVIDER_MIN_GAP_ROWS = 2


def validate_provider_strategy_sections(
        sections: Dict[str, str], *, lang: str = 'ar', scoped_gaps: bool = False,
) -> Dict[str, List[str]]:
    """Return source-section defects for one targeted provider repair attempt.

    This is the same schema binding used at compile/freeze. It creates no
    replacement substance and performs no provider or application calls.
    """
    defects: Dict[str, List[str]] = {}
    for key, schema in PROVIDER_SECTION_SCHEMAS.items():
        source = str((sections or {}).get(key) or '')
        _, rows, errors = _canonicalize_provider_tables(source, schema, lang=lang)
        minimum = (SCOPED_PROVIDER_MIN_GAP_ROWS if scoped_gaps and key == 'gaps'
                   else PROVIDER_SECTION_MIN_ROWS[key])
        if not rows:
            errors.append(f'rel32_provider_schema:{key}:missing_table')
        elif len(rows) < minimum:
            errors.append(f'rel32_provider_schema:{key}:insufficient_rows:{len(rows)}')
        if key == 'gaps':
            _, treatments, treatment_errors = _canonicalize_provider_tables(
                source, 'gap_action', lang=lang)
            errors.extend(treatment_errors)
            for _, row in rows:
                if not any(row['gap'] in heading for heading, _ in treatments):
                    errors.append(f'rel32_provider_schema:gap_guide_missing:{row["row_num"]}')
        elif key == 'traceability':
            _, gap_rows, gap_errors = _canonicalize_provider_tables(
                source, 'trace_fw_gap', lang=lang)
            errors.extend(gap_errors)
            # The bound source reference checks every accepted gap identity.
            if len(gap_rows) < (1 if scoped_gaps else PROVIDER_SECTION_MIN_ROWS[key]):
                errors.append('rel32_provider_schema:traceability:missing_gap_matrix')
        if errors:
            defects[key] = list(dict.fromkeys(errors))
    return defects


def _preserve_provider_structured_sections(
        doc: CanonicalStrategyDocument,
        compiled_sections: Dict[str, str],
        provider_sections: Dict[str, str],
        *, lang: str, source_traceability_reference=None, provider_evidence_sources=None,
        scoped_provider_evidence=False,
) -> Tuple[Dict[str, str], List[str], List[str]]:
    """Bind accepted provider facts to the canonical model after legacy repairs.

    There is deliberately no CCC content registry here. Missing or malformed
    source tables fail closed, and a later compile can replay the same accepted
    source snapshot after a lossy legacy migration pass.
    """
    out = dict(compiled_sections)
    evidence = (provider_evidence_sources
                if source_traceability_reference is not None or scoped_provider_evidence
                else {})
    evidence = evidence or {}
    evidence_sections = []
    blockers = [error for errors in validate_provider_strategy_sections(
        provider_sections, lang=lang, scoped_gaps=source_traceability_reference is not None
    ).values() for error in errors]
    preserved: List[str] = []
    for key, schema in PROVIDER_SECTION_SCHEMAS.items():
        source = provider_sections.get(key, '')
        text, grouped, errors = _canonicalize_provider_tables(
            source, schema, lang=lang,
            preserve_row_numbers=(key in ('gaps', 'kpis', 'vision')
                                  and source_traceability_reference is not None))
        blockers.extend(errors)
        if not grouped:
            blockers.append(f'rel32_provider_schema:{key}:missing_table')
            # Empty provider tables must not acquire operational claims from a
            # deterministic registry. The normal schema/quality gates explain
            # the missing section so targeted provider repair can supply it.
            out[key] = _ensure_section_heading(key, source or '')
        else:
            out[key] = _ensure_section_heading(key, text)
            preserved.append(key)
        rows = [row for _, row in grouped]
        if key == 'vision':
            doc.strategic_objectives = tuple(StrategicObjectiveRow(
                r['row_num'], r['objective'], r['target'], r['rationale'], r['timeframe'])
                for r in rows)
        elif key == 'pillars':
            doc.pillars = tuple(PillarRow(h) for h in dict.fromkeys(h for h, _ in grouped))
            doc.pillar_initiatives = tuple(PillarInitiativeRow(
                r['initiative'], r['description'], r['deliverable'], r['owner'], h)
                for h, r in grouped)
        elif key == 'gaps':
            doc.gaps = tuple(GapRow(r['row_num'], r['gap'], r['description'],
                                   r['priority'], r['status']) for r in rows)
            text, treatments, treatment_errors = _canonicalize_provider_tables(
                out[key], 'gap_action', lang=lang)
            out[key] = text
            blockers.extend(treatment_errors)
            doc.gap_treatments = tuple(GapTreatmentRow(
                h, r['step'], r['action'], r['owner'], r['timeframe'], r['output'])
                for h, r in treatments)
            for row in rows:
                matching = [r for h, r in treatments if row['gap'] in h]
                if not matching:
                    blockers.append(f'rel32_provider_schema:gap_guide_missing:{row["row_num"]}')
        elif key == 'roadmap':
            doc.roadmap = tuple(RoadmapRow(r['phase'], r['period'], r['initiative'],
                                          r['owner'], r['deliverable'], r['framework'])
                                for r in rows)
        elif key == 'kpis':
            doc.kpis = tuple(KpiRow(r['row_num'], r['indicator'], r['type'], r['target'],
                                    r['formula'], r['source'], r['frequency'], r['owner'])
                              for r in rows)
            doc.kpi_formulas = tuple(KpiFormulaRow(r.number, r.name, r.formula, r.source)
                                     for r in doc.kpis)
            if rows:
                # Derive the formula appendix and assessment guide from these
                # exact indicators; do not ask family repair to replace them.
                from release_engine_v3.rel32_table_schema_binding import schema_header_labels
                from release_engine_v3.rel32_kpi_assessment_guides import (
                    build_kpi_assessment_guides_block, _kpi_rows_from_section,
                )
                header = schema_header_labels('kpi_main', lang)
                main = [_heading_line('kpis'), '', '| ' + ' | '.join(header) + ' |',
                        '|' + '|'.join('---' for _ in header) + '|']
                for r in doc.kpis:
                    values = (r.number, r.name, r.kpi_type, r.target, r.formula,
                              r.source, r.frequency, r.owner)
                    main.append('| ' + ' | '.join(v.replace('|', r'\|') for v in values) + ' |')
                main.extend(['', '### صيغة الاحتساب', '',
                             '| # | المؤشر | صيغة الاحتساب | مصدر البيانات |',
                             '|---|---|---|---|'])
                for r in doc.kpi_formulas:
                    main.append('| ' + ' | '.join(v.replace('|', r'\|') for v in
                                (r.number, r.name, r.formula, r.source)) + ' |')
                out[key] = '\n'.join(main) + '\n'
                from release_engine_v3.pr146_kpi_guides import SUMMARY, accepted_guide_tables
                guides = accepted_guide_tables(evidence.get('kpis', ''), lang)
                primary = {(r.number, r.name, r.formula) for r in doc.kpis}
                if guides and primary == {(g['number'], g['indicator'], g['formula']) for g in guides}:
                    out[key] += '\n' + SUMMARY + '\n\n' + '\n\n'.join(g['markdown'] for g in guides)
                    doc.metadata['provider_kpi_assessment_guides'] = [
                        {k: v for k, v in guide.items() if k != 'markdown'} for guide in guides]
                    evidence_sections.append('kpi_guides')
                elif guides:
                    blockers.append('rel32_provider_schema:kpi_guide_source_identity_mismatch')
                else:
                    out[key] += build_kpi_assessment_guides_block(
                        _kpi_rows_from_section(out[key]), lang=lang)
        elif key == 'governance':
            doc.governance_roles = tuple(GovernanceRoleRow(
                r['role'], r['responsibilities'], r['accountability'], r['escalation'],
                r['framework']) for r in rows)
        elif key == 'traceability':
            doc.traceability_initiative_matrix = tuple(TraceabilityInitiativeRow(
                r['framework'], r.get('capability', ''), r.get('gap', ''),
                r['initiative'], r['metric'], r['risk']) for r in rows)
            _, gap_rows, trace_errors = _canonicalize_provider_tables(
                source, 'trace_fw_gap', lang=lang)
            blockers.extend(trace_errors)
            doc.traceability_gap_matrix = tuple(TraceabilityGapRow(
                r['framework'], r['capability'], r['gap']) for _, r in gap_rows)
    if evidence.get('confidence'):
        from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence
        bound = bind_provider_confidence(evidence['confidence'], lang, doc)
        if bound:
            out['confidence'] = bound
            evidence_sections.append('confidence')
        elif scoped_provider_evidence:
            blockers.append('rel32_provider_schema:confidence:unbound_source')
    elif scoped_provider_evidence:
        blockers.append('rel32_provider_schema:confidence:source_missing')
    if evidence.get('environment'):
        from release_engine_v3.pr146_environment_evidence import bind_provider_environment
        bound = bind_provider_environment(evidence['environment'], lang, doc)
        if bound:
            out['environment'] = bound
            evidence_sections.append('environment')
        elif lang == 'ar':
            # The source may contain matrix cells that the legacy narrative
            # compiler discards. Never report success after losing that source.
            blockers.append('rel32_provider_schema:environment:unbound_source')
    doc.metadata['provider_evidence_sections'] = evidence_sections
    return out, list(dict.fromkeys(blockers)), preserved


def compile_canonical_strategy_document(
        raw_ai_output: Union[str, Dict[str, str], None],
        request_context: Optional[Dict[str, Any]] = None,
) -> CompileResult:
    """Build CanonicalStrategyDocument from AI raw input + deterministic registries.

    AI output is facts-only input. Structure, headings, tables, and columns
    are always compiler-owned. Returns fail-closed CompileResult on schema/DQS block.
    """
    ctx = dict(request_context or {})
    # REL3.3 P0 fail-closed — the strategy compiler must never run for a risk
    # artifact (that synthesizes strategy sections and contaminates the risk
    # document). The canonical builder routes risk to the risk-native path;
    # this is a defensive guard for any other caller that reaches here with a
    # risk document_type. Do not silently fall back to strategy compilation.
    _ctx_dtype = str(
        ctx.get('document_type')
        or (ctx.get('backend') or {}).get('document_type')
        or 'strategy').strip().lower()
    if _ctx_dtype in ('risk', 'risk_assessment'):
        from release_engine_v3.rel33_domain_guard import (
            emit_rel33_document_type_compiler_authority,
        )
        _risk_sections, _ = _normalize_raw_input(raw_ai_output)
        emit_rel33_document_type_compiler_authority({
            'route': str(ctx.get('route') or ''),
            'domain': str(ctx.get('domain') or ''),
            'artifact_type': _ctx_dtype,
            'document_type': _ctx_dtype,
            'phase': 'compile_canonical_strategy_document',
            'compiler_selected': 'risk_native',
            'compiler_requested': 'strategy',
            'compiler_allowed': False,
            'freeze_authority': 'risk_native',
            'strategy_compiler_attempted': True,
            'strategy_compiler_blocked': True,
            'native_sections_present': sorted(
                str(k) for k in _risk_sections if not str(k).startswith('_')),
            'synthetic_strategy_sections_created': False,
            'blocking_errors': [
                f'rel33_wrong_compiler_for_document_type:{_ctx_dtype}'],
        })
        return CompileResult(
            document=None,
            legacy_sections=dict(_risk_sections),
            repairs=[],
            blocking_errors=[
                f'rel33_wrong_compiler_for_document_type:{_ctx_dtype}'],
            passed=False,
            diagnostics={'compiler': 'rel32', 'blocked_document_type': _ctx_dtype},
        )
    lang = str(ctx.get('lang') or 'ar')
    # REL3.3 P0 — never rebrand a blank domain as cyber. Resolve from ctx
    # then backend metadata; blank fails closed via the domain-aware
    # registries (rel33_export_domain_missing) instead of compiling a
    # Cyber document for a non-cyber route.
    domain = normalize_domain_code(
        str(
            ctx.get('domain')
            or (ctx.get('backend') or {}).get('domain')
            or ''),
        default='')
    backend = dict(ctx.get('backend') or {})
    backend.setdefault('lang', lang)
    backend.setdefault('selected_frameworks', ctx.get('selected_frameworks') or [])
    backend['selected_frameworks'] = _framework_selection_list(
        backend.get('selected_frameworks'))
    if 'requested_frameworks' in ctx and 'requested_frameworks' not in backend:
        backend['requested_frameworks'] = ctx['requested_frameworks']
    if isinstance(backend.get('requested_frameworks'), (str, list, tuple)):
        backend['requested_frameworks'] = _framework_selection_list(
            backend['requested_frameworks'])
        backend['selected_frameworks'] = list(backend['requested_frameworks'])

    repairs: List[str] = ['rel32:compiler_first_authority']
    ai_sections, _raw_md = _normalize_raw_input(raw_ai_output)
    ai_sections, reloc_rep = _relocate_misplaced_gaps(ai_sections)
    repairs.extend(reloc_rep)

    metadata = {
        'lang': lang,
        'domain': domain,
        'selected_frameworks': backend.get('selected_frameworks') or [],
        'compiler': 'rel32',
        'ai_input_keys': list(ai_sections.keys()),
        'maturity_level': _normalize_maturity_level(
            str(ctx.get('maturity_level') or ctx.get('maturity') or 'initial')),
        'maturity_target': _normalize_maturity_level(
            str(ctx.get('maturity_target') or ''))
        if ctx.get('maturity_target') else '',
        'roadmap_horizon_months': int(ctx.get('roadmap_horizon_months') or 18),
    }

    doc = _document_from_sections(
        ai_sections, metadata=metadata,
        lang=lang, domain=domain, backend=backend)
    legacy = canonical_document_to_legacy_sections(doc)
    legacy, post_rep = _run_post_compile_repairs(
        legacy, lang=lang, domain=domain, backend=backend)
    repairs.extend(post_rep)

    provider_blockers: List[str] = []
    provider_preserved: List[str] = []
    from release_engine_v3.pr146_source_traceability import (
        REFERENCE_KEY, SourceTraceabilityError, bind_source_traceability_reference,
        validate_source_reference,
    )
    source_trace_reference = ((backend.get(REFERENCE_KEY) or {})
                              if REFERENCE_KEY in backend else None)
    if _provider_table_authority_enabled(domain, backend):
        provider_source = backend.get('provider_strategy_sections')
        if not isinstance(provider_source, dict):
            provider_source = ai_sections
        provider_source = rel32_string_sections(provider_source)
        if source_trace_reference is not None:
            provider_blockers.extend(validate_source_reference(
                source_trace_reference, provider_source, domain=domain, lang=lang,
                selected_frameworks=backend.get('selected_frameworks')))
        reference_blockers = list(provider_blockers)
        legacy, provider_blockers, provider_preserved = _preserve_provider_structured_sections(
            doc, legacy, provider_source, lang=lang,
            source_traceability_reference=source_trace_reference,
            provider_evidence_sources=backend.get('provider_evidence_sources'),
            scoped_provider_evidence=bool(backend.get('scoped_provider_evidence')))
        provider_blockers.extend(reference_blockers)
        doc.metadata['provider_table_authority'] = True
        doc.metadata['provider_preserved_sections'] = provider_preserved
        repairs.append('rel32:provider_structured_content_preserved')
    scoped_gap_source_bound = False
    if source_trace_reference is not None:
        try:
            source_trace_reference = bind_source_traceability_reference(source_trace_reference, legacy)
            doc.metadata[REFERENCE_KEY] = source_trace_reference
            scoped_gap_source_bound = lang == 'ar'
            if (scoped_gap_source_bound and not provider_blockers
                    and len(source_trace_reference['accepted_rows']) < PROVIDER_SECTION_MIN_ROWS['gaps']):
                # Narrow scope may use separate trace matrices. The legacy
                # single-table renderer discards one and relabels the other.
                # Carry already bound native sections to Preview and export.
                source_sections = doc.metadata.setdefault('provider_evidence_sections', [])
                for key in ('scoped_gap_rows', 'scoped_gap_trace', 'scoped_gap_kpis'):
                    if key not in source_sections:
                        source_sections.append(key)
        except SourceTraceabilityError as exc:
            provider_blockers.extend(exc.errors)

    doc.metadata['_compiled_sections'] = legacy
    doc.roadmap = tuple(_parse_roadmap_rows(legacy.get('roadmap', '')))
    schema_blockers = doc.validate_schema(
        min_gap_rows=SCOPED_PROVIDER_MIN_GAP_ROWS if scoped_gap_source_bound else 5)
    blockers: List[str] = list(schema_blockers) + provider_blockers

    if _has_placeholder_gaps(ai_sections.get('gaps', '')):
        repairs.append('rel32:replaced_placeholder_gaps')

    for key, title in REL32_CANONICAL_HEADINGS.items():
        body = legacy.get(key, '') or ''
        if title not in body:
            blockers.append(f'rel32_heading_missing:{key}')

    try:
        from release_engine_v3.document_quality_spec import (
            evaluate_document_quality,
        )
        dqs = evaluate_document_quality(
            legacy_sections=legacy, domain=domain,
            source_traceability_reference=source_trace_reference)
        if not dqs.get('passed'):
            for err in dqs.get('blocking_errors') or []:
                blockers.append(f'rel32_dqs:{err}')
    except Exception as exc:  # noqa: BLE001
        blockers.append(f'rel32_dqs_eval_failed:{exc!s:.80}')

    blockers = list(dict.fromkeys(blockers))
    passed = not blockers

    try:
        from release_engine_v3.rel32_complete_strategy_compiler import (
            evaluate_rel32_final_strategy_completeness,
        )
        from release_engine_v3.rel32_kpi_assessment_guides import (
            emit_rel32_final_strategy_completeness_diag,
            kpi_assessment_guides_present,
        )
        completeness = evaluate_rel32_final_strategy_completeness(
            legacy, lang=lang, domain=domain)
        if not kpi_assessment_guides_present(legacy.get('kpis', '')):
            blockers.append('rel32_kpi_assessment_guides_missing')
            passed = False
            completeness['blocking_errors'] = list(
                completeness.get('blocking_errors') or [])
            completeness['blocking_errors'].append(
                'rel32_kpi_assessment_guides_missing')
            completeness['saved_content_complete'] = False
            completeness['preview_complete'] = False
            completeness['docx_complete'] = False
            completeness['pdf_complete'] = False
        emit_rel32_final_strategy_completeness_diag(completeness)
        if not completeness.get('saved_content_complete'):
            for err in completeness.get('blocking_errors') or []:
                blockers.append(err)
        blockers = list(dict.fromkeys(blockers))
        passed = not blockers
    except Exception:  # noqa: BLE001
        completeness = {}

    legacy = rel32_string_sections(legacy)

    diag = {
        'repairs': repairs,
        'schema': doc.to_diag(),
        'headings_enforced': list(REL32_CANONICAL_HEADINGS.values()),
        'ai_markdown_authority': False,
        'passed': passed,
        'final_strategy_completeness': completeness,
        'compiled_sections_cache': dict(legacy),
        'provider_preserved_sections': provider_preserved,
        'provider_schema_blockers': provider_blockers,
    }
    try:
        print(
            '[REL32-COMPILER] '
            + json.dumps(diag, ensure_ascii=False, default=str),
            flush=True,
        )
    except Exception:  # noqa: BLE001
        pass

    return CompileResult(
        document=doc if passed else doc,
        legacy_sections=legacy,
        repairs=list(dict.fromkeys(repairs)),
        blocking_errors=blockers,
        passed=passed,
        diagnostics=diag,
    )


def apply_compiler_first_save_gate_sections(
        sections: Dict[str, str],
        *,
        domain: str,
        lang: str,
        flags: Optional[Dict[str, Any]] = None,
        maturity_level: str = 'initial',
        selected_frameworks: Optional[Union[str, List[str], Tuple[str, ...]]] = None,
        roadmap_horizon_months: int = 18,
        backend: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, str], List[str]]:
    """Replace AI sections with compiler-owned structure before save-gate validation."""
    if not is_rel32_compiler_first(
            domain=normalize_domain_code(domain, default='cyber'),
            lang=lang, flags=flags,
            document_type=str(
                (backend or {}).get('document_type') or 'strategy')):
        return dict(sections or {}), []
    from release_engine_v3.rel32_complete_strategy_compiler import (
        compile_complete_cyber_ar_technical_strategy,
    )
    _backend = dict(backend or {})
    _backend.setdefault('flags', dict(flags or {}))
    dcode = normalize_domain_code(domain, default='cyber')
    compiled = compile_complete_cyber_ar_technical_strategy(
        dict(sections or {}),
        request_context={
            'lang': lang,
            'domain': dcode,
            'maturity_level': maturity_level,
            'maturity': maturity_level,
            'roadmap_horizon_months': roadmap_horizon_months,
            'selected_frameworks': _framework_selection_list(selected_frameworks),
            'backend': _backend,
            'flags': dict(flags or {}),
            'generation_mode': _backend.get('generation_mode') or 'drafting',
        },
    )
    repairs = list(compiled.repairs or [])
    if compiled.legacy_sections:
        repairs.insert(0, 'rel32:save_gate_compiler_first')
        out = dict(compiled.legacy_sections)
        cache = (compiled.diagnostics or {}).get('compiled_sections_cache')
        if isinstance(cache, dict) and cache:
            out['_rel32_compiled_sections'] = dict(cache)
        return out, repairs
    return dict(sections or {}), repairs


def rel32_fingerprint_extension(flags: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Alias — REL3.2 fingerprint fields are merged in rel31_fingerprint_extension."""
    from release_engine_v3.rel31_authority import rel31_fingerprint_extension
    return rel31_fingerprint_extension(flags)
