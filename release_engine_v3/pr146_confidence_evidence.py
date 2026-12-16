"""Evidence supplied in a scoped provider-owned confidence and risk section."""

from __future__ import annotations

import re

from release_engine_v3.canonical_strategy_document import ConfidenceFactorRow, RiskRegisterRow
from release_engine_v3.document_quality_spec import MAX_RISKS, MIN_RISKS, check_risk_register_schema

_TRACE_COMMENT = re.compile(r'<!--\s*trace:(?:[^-]|-(?!->))*-->', re.I)
_TS_PLACEHOLDER_TOKENS = (
    '—', '-', 'TBD', 'To be defined', 'To be determined',
    'يُحدد لاحقاً', 'يحدد لاحقا', 'يحدد لاحقاً', 'TBA',
    'placeholder', '[insert', 'add here',
)


def strategy_cell_is_placeholder(cell):
    """True when a table cell value is a placeholder."""
    if cell is None:
        return True
    s = (cell or '').strip().strip('*').strip()
    if not s:
        return True
    s_low = s.lower()
    for t in _TS_PLACEHOLDER_TOKENS:
        if s == t or s_low == t.lower():
            return True
    return False


def bound_confidence_risk_rows(text):
    """Read the owned risk register by the compiler's column names, without rewriting it.

    None selects the legacy ownerless table parser. An empty list is a recognized
    register with no complete, identified risk entries.
    """
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    _, bound, errors = _canonicalize_provider_tables(
        _TRACE_COMMENT.sub('', text or ''), 'risk_register', lang='ar', preserve_row_numbers=True)
    if not bound and not errors:
        return None
    rows = []
    for _, row in bound:
        # Markdown decoration is presentational. A risk code must still carry
        # its own positive integer; never generate one from its row position.
        identifier = row['row_num'].strip()
        if identifier.startswith('**') and identifier.endswith('**'):
            identifier = identifier[2:-2].strip()
        match = re.fullmatch(r'(?:R(?:ISK)?[- ]?)?(\d+)\.?', identifier, re.IGNORECASE)
        if not match or not any(int(digit) for digit in match[1]):
            continue
        facts = tuple(row[key] for key in
                      ('row_num', 'risk', 'likelihood', 'impact', 'treatment', 'owner'))
        if all(not strategy_cell_is_placeholder(value) for value in facts):
            rows.append(facts)
    return rows


_CSF_HEADER = re.compile(
    r'^\|\s*#\s*\|\s*(?:Factor|العامل)\s*\|'
    r'\s*(?:Description|Why it matters|الوصف|لماذا يهم)\s*\|'
    r'\s*(?:Importance|الأهمية)\s*\|\s*$', re.I)
_SCORE = re.compile(r'(?:درجة\s+الثقة|مؤشر\s+الثقة)\s*[*:： \t]*([0-9٠-٩۰-۹]{1,3})\s*%')
_RATIONALE = re.compile(
    r'^\s*(?:#{2,4}\s+)?(?:\*\*)?(?:مبررات\s+(?:التقييم|درجة\s+الثقة|الثقة)|سبب\s+التقييم)'
    r'\s*[*:： \t]*', re.M)
_BLOCK_END = re.compile(r'^(?:#{1,6}\s|\||\*\*[^\n]{1,60}[:：]\*\*)', re.M)


_CURRENT_MATURITY = re.compile(
    r'(?:current\s+maturity|maturity\s+level|current\s+level'
    r'|مستوى\s+النضج\s+الحالي|النضج\s+الحالي|المستوى\s+الحالي'
    r'|initial|developing|defined|managed|optimized'
    r'|ابتدائي|تطويري|محدد|مُدار|محسّن)',
    re.IGNORECASE,
)
_TARGET_MATURITY = re.compile(
    r'(?:target\s+maturity|target\s+level|within\s+1[2-9]\s*months?'
    r'|within\s+2[0-4]\s*months?|by\s+(?:month|year)'
    r'|مستوى\s+النضج\s+المستهدف|المستوى\s+المستهدف'
    r'|خلال\s+1[2-9]\s+شهر|خلال\s+2[0-4]\s+شهر)',
    re.IGNORECASE,
)


def confidence_maturity_presence(text):
    from release_engine_v3.pr146_maturity import projection_facts
    current = bool(_CURRENT_MATURITY.search(text))
    target = bool(_TARGET_MATURITY.search(text))
    if current and target or not re.search(r'[\u0621-\u064a]', text):
        return current, target
    projection = projection_facts(text)
    return current or bool(projection.current), target or projection.complete


def _success_factors(text):
    from release_engine_v3.rel32_compiler import _provider_table_cells
    factors = []
    lines = text.splitlines()
    for index, line in enumerate(lines[:-1]):
        if not _CSF_HEADER.fullmatch(line.strip()):
            continue
        separator = _provider_table_cells(lines[index + 1])
        if len(separator) != 4 or not all(re.fullmatch(r':?-{3,}:?', cell) for cell in separator):
            continue
        for data in lines[index + 2:]:
            if not data.strip().startswith('|'):
                break
            cells = _provider_table_cells(data)
            if (len(cells) != 4 or not cells[0].isdecimal()
                    or not any(int(digit) for digit in cells[0])
                    or any(strategy_cell_is_placeholder(cell) for cell in cells)):
                return []
            factors.append(dict(zip(('number', 'factor', 'description', 'importance'), cells)))
    return factors


def bind_provider_confidence(source, lang, document):
    """Bind complete owned evidence atomically; return its original Markdown.

    Legacy partial or ownerless sections cannot replace the compiled model.
    The text keeps the original rationale, maturity narrative, factors, risk IDs
    and any additional evidence. Weighted confidence factors have a distinct
    schema from critical success factors and are never derived from them.
    """
    if lang != 'ar' or not isinstance(source, str) or not source.strip():
        return None
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    text = _TRACE_COMMENT.sub('', source)
    _, parsed, errors = _canonicalize_provider_tables(
        text, 'risk_register', lang=lang, preserve_row_numbers=True)
    rows = bound_confidence_risk_rows(text) or []
    risk_defects, treatments = check_risk_register_schema(text)
    if (errors or risk_defects or not MIN_RISKS <= len(rows) <= MAX_RISKS
            or len(rows) != len(parsed)):
        return None

    factors = _success_factors(text)
    score_values = _SCORE.findall(text)
    scores = {int(value) for value in score_values}
    rationale_at = _RATIONALE.search(text)
    if len(factors) < 5 or len(scores) != 1 or max(scores) > 100 or rationale_at is None:
        return None
    rationale = _BLOCK_END.split(text[rationale_at.end():].lstrip(), maxsplit=1)[0].strip()
    if not rationale or strategy_cell_is_placeholder(rationale):
        return None

    # This is the scoped provider-owned model used by saved artifacts and
    # exporters. Recheck the same qualified projection used before admission.
    from release_engine_v3.pr146_maturity import projection_facts
    if not projection_facts(text).complete:
        return None

    _, weighted, errors = _canonicalize_provider_tables(text, 'conf_factor', lang=lang)
    if errors:
        return None
    # Carry DQS's control family only for the same source risk and treatment.
    themes = {(item['risk'], item['treatment'], item['owner']): item['linked_control_family']
              for item in treatments}
    document.risk_register = tuple(
        RiskRegisterRow(*row, theme=themes.get((row[1], row[4], row[5]), '')) for row in rows)
    document.confidence_score = f'{score_values[0]}%'
    document.confidence_rationale = rationale
    document.confidence_factors = tuple(ConfidenceFactorRow(
        row['factor'], row['weight'], row['score'], row['contribution'])
        for _, row in weighted)
    document.metadata['provider_critical_success_factors'] = factors
    return source
