"""Complete only missing provider-authored KPI assessment guides, in bounded, identity-bound batches."""
from __future__ import annotations

import json
import re

from release_engine_v3.pr146_gap_guides import _cells, _lines, _tables
from release_engine_v3.rel32_compiler import _canonicalize_provider_tables

from release_engine_v3.pr146_confidence_evidence import strategy_cell_is_placeholder

# Broad regex for KPI guides-block heading family. Matches every variant
# the AI has historically produced, including BiDi-mark variants and
# Arabic synonyms (دليل/أدلة/إرشادات + المؤشرات/مؤشرات الأداء/المؤشرات الرئيسية)
# and English variants (KPI/Indicator + Assessment Guide(s)/Guidelines).
GUIDES_HEADING = re.compile(
    r'^###[\s\u200e\u200f\u202a-\u202e\u00a0]*'
    r'(?:'
        # English variants
        r'(?:Per[\-\s]?)?KPI[\s\u00a0]+Assessment[\s\u00a0]+Guidelines?'
        r'|Indicator[\s\u00a0]+Assessment[\s\u00a0]+Guidelines?'
        r'|KPI[\s\u00a0]+Guides?'
        # Arabic variants — أدلة / دليل / إرشادات + تقييم +
        # (المؤشرات | مؤشرات الأداء | المؤشرات الرئيسية)
        r'|(?:أدلة|دليل|إرشادات)'
        r'[\s\u00a0\u200e\u200f]+'
        r'تقييم'
        r'[\s\u00a0\u200e\u200f]+'
        r'(?:ال)?مؤشرات'
        r'(?:[\s\u00a0\u200e\u200f]+(?:الأداء|الرئيسية|الرئيسة))?'
    r')'
    r'[^\n]*$',
    re.MULTILINE | re.IGNORECASE,
)

# Broad per-KPI guide subsection heading: `#### KPI #N Assessment Guide:`
# or `#### دليل تقييم المؤشر رقم N:` and synonyms.
GUIDE_HEADING = re.compile(
    r'^####[\s\u00a0\u200e\u200f]*'
    r'(?:'
        # English
        r'KPI[\s\u00a0]*#?(?P<num_en>\d+)[\s\u00a0]+Assessment[\s\u00a0]+Guides?'
        # Arabic — multiple phrasings of "دليل تقييم المؤشر رقم N"
        r'|(?:دليل|أدلة|إرشادات)'
        r'[\s\u00a0\u200e\u200f]+'
        r'تقييم'
        r'[\s\u00a0\u200e\u200f]+'
        r'(?:ال)?مؤشر'
        r'(?:[\s\u00a0\u200e\u200f]+(?:رقم|#))?'
        r'[ \t\u00a0\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]*(?P<num_ar>\d+)'
    r')'
    r'(?P<label>[^\r\n]*)\r?$',
    re.MULTILINE | re.IGNORECASE,
)

FORMULA = re.compile(
    r'^[ \t]*(?:\*\*)?(?:الصيغة|Formula)(?:\*\*)?[ \t]*:[ \t]*(?:\*\*)?[ \t]*([^\r\n]*)',
    re.M | re.I)
SUMMARY = '### أدلة تقييم مؤشرات الأداء'
ACTION_HEADER = re.compile(
    r'^\|\s*(?:الخطوة|Step)\s*\|\s*(?:الإجراء|Action)\s*\|'
    r'\s*(?:الأداة\s*/\s*النظام|النظام\s*/\s*الأداة|الأداة|Tool\s*/\s*System|Tool)\s*\|'
    r'\s*(?:المسؤول|Owner)\s*\|\s*(?:الناتج|المخرج|المخرجات|Output)\s*\|\s*$',
    re.I)


def indicator_label(value):
    """Compare the rendered label, retaining technical symbols and substantive wording."""
    value = re.sub(r'[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]', '', value)
    value = ' '.join(value.split())
    for marker in ('**', '__', '`'):
        if len(value) > 2 * len(marker) and value.startswith(marker) and value.endswith(marker):
            return value[len(marker):-len(marker)].strip()
    return value


def _numeric_id(value):
    """Compare decimal presentations without rewriting the source row ID."""
    if value and value.isdecimal():
        return ''.join(str(int(digit)) for digit in value).lstrip('0') or None
    return None


def unique_kpi_rows(rows):
    """Index only unique positive IDs, including across digit presentations."""
    unique = {}
    duplicates = set()
    for row in rows:
        key = _numeric_id(row['row_num'])
        if key is None or key in duplicates:
            continue
        if key in unique:
            unique.pop(key)
            duplicates.add(key)
        else:
            unique[key] = row
    return unique


def heading_row(heading, rows_by_id):
    key = _numeric_id(heading.group('num_ar') or heading.group('num_en'))
    return rows_by_id.get(key)


def _heading_label(raw_label):
    # Keep the provider's label intact after the structural separator.
    return re.sub(r'^[ \t\u00a0\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]*'
                  r'(?::|：|[-–—](?=\s))?[ \t\u00a0]*', '', raw_label).rstrip()


def bound_heading_label(heading, indicator):
    """Prefer the original title, then allow one whitespace-separated ATX closing sequence."""
    raw_label = heading.group('label')
    label = _heading_label(raw_label)
    expected = indicator_label(indicator)
    if indicator_label(label) == expected:
        return label
    closing = re.search(r'[ \t]+#+[ \t]*\Z', raw_label)
    if closing and expected:
        label = _heading_label(raw_label[:closing.start()])
        if indicator_label(label) == expected:
            return label
    return None


_ARABIC_STEP_HEADER = ('الخطوة', 'الإجراء', 'الأداة / النظام', 'المسؤول', 'الناتج')
_STEP_LABELS = (
    {'الخطوة', 'رقم الخطوة'},
    {'الإجراء', 'الإجراء التنفيذي'},
    {'الأداة / النظام', 'النظام / الأداة', 'الأداة أو النظام', 'النظام أو الأداة', 'الأداة'},
    {'المسؤول', 'المسؤول عن التنفيذ'},
    {'الناتج', 'المخرج', 'المخرجات', 'الناتج المتوقع', 'المخرج المتوقع', 'المخرجات المتوقعة'},
)


def _normalize_numbered_step_headers(text, rows_by_id=None):
    """Normalize structural headings only in numbered guides; keep all source step cells."""
    lines = text.splitlines(keepends=True)
    in_guide = False
    for i, line in enumerate(lines):
        if line.startswith('### '):
            alternate = '#' + line
            guide = GUIDE_HEADING.fullmatch(alternate.rstrip('\r\n'))
            if guide:
                if rows_by_id is None:
                    rows_by_id = unique_kpi_rows(identifiable_main_rows(text))
                row = heading_row(guide, rows_by_id)
                if row is None or bound_heading_label(guide, row['indicator']) is None:
                    raise ValueError('kpi_guide_unbound_source_heading')
                line = lines[i] = alternate
        if re.match(r'^#{1,4}[ \t]+', line):
            in_guide = bool(GUIDE_HEADING.match(line.rstrip('\r\n')))
            continue
        if not in_guide or '|' not in line or i+1 >= len(lines):
            continue
        labels = tuple(indicator_label(cell) for cell in _cells(line.rstrip('\r\n')))
        separator = _cells(lines[i + 1].strip())
        if (len(labels) != 5 or not all(value in allowed for value, allowed in zip(labels, _STEP_LABELS))
                or len(separator) != 5
                or not all(re.fullmatch(r':?-{3,}:?', cell) for cell in separator)):
            continue
        # Preserve previously accepted headers verbatim; canonicalize only
        # the explicitly equivalent forms needed by the existing downstream readers.
        if not ACTION_HEADER.fullmatch(line.rstrip('\r\n')):
            ending = line[len(line.rstrip('\r\n')):]
            lines[i] = '| ' + ' | '.join(_ARABIC_STEP_HEADER) + ' |' + ending
    return ''.join(lines)


def reject_unrelated_main_table(header, preceding_text, phase):
    """Only structural counts from provider replies may be written to diagnostics."""
    positional_roles = sum(indicator_label(cell) in allowed
                           for cell, allowed in zip(header, _STEP_LABELS))
    has_guide = bool(GUIDE_HEADING.search(preceding_text))
    print(f'[KPI-SOURCE-INTAKE] rejected=kpi_main_unrelated_table phase={phase} '
          f'columns={len(header)} numbered_guide_before={int(has_guide)} '
          f'matching_step_roles={positional_roles}', flush=True)
    raise ValueError('kpi_main_unrelated_table')


def normalize_main_table_outer_pipes(text):
    """Complete only optional Markdown boundaries on a uniquely bound KPI table."""
    from release_engine_v3.rel32_compiler import _provider_column_indices
    from release_engine_v3.rel32_table_schema_binding import REL32_TABLE_SCHEMAS
    columns = REL32_TABLE_SCHEMAS['kpi_main']['columns']
    text = _normalize_numbered_step_headers(text)
    lines = text.splitlines(keepends=True)

    def with_edges(line):
        body = line.rstrip('\r\n')
        ending = line[len(body):]
        if not body.lstrip().startswith('|'):
            body = '|' + body
        if not re.search(r'(?<!\\)\|[ \t]*$', body):
            body += ' |' if body.endswith(r'\|') else '|'
        # Adjacent pipes at an edge can be an empty cell or a source cell
        # ending in an escaped literal pipe. Keep the outer delimiter
        # distinct for the downstream Markdown row parser.
        body = re.sub(r'^(\s*\|)(?=\|)', r'\1 ', body)
        body = re.sub(r'\|(\|[ \t]*)$', r'| \1', body)
        return body + ending

    starts = []
    first_unrelated = None
    for index in range(len(lines) - 1):
        if not re.match(r'^\s*\|?\s*:?-{3,}', lines[index + 1]):
            continue
        separator = _cells(with_edges(lines[index + 1]))
        if len(separator) < 2 or not all(re.fullmatch(r':?-{3,}:?', cell) for cell in separator):
            continue
        header = _cells(with_edges(lines[index]))
        if len(header) != len(separator):
            continue
        indices = _provider_column_indices(list(header), columns)
        if indices is not None:
            starts.append((index, header, indices))
        elif (_provider_column_indices(list(header), REL32_TABLE_SCHEMAS['kpi_formula']['columns']) is None
              and not ACTION_HEADER.fullmatch('| ' + ' | '.join(header) + ' |')):
            if first_unrelated is None:
                first_unrelated = (index, header)
    if len(starts) > 1:
        raise ValueError('kpi_main_table_ambiguous')
    if not starts:
        return text
    if first_unrelated is not None:
        index, header = first_unrelated
        reject_unrelated_main_table(header, ''.join(lines[:index]), 'header_scan')
    index, header, indices = starts[0]
    id_col = indices[next(i for i, col in enumerate(columns) if col['key'] == 'row_num')]
    changed = list(lines)
    changed[index:index + 2] = [with_edges(line) for line in lines[index:index + 2]]
    for row in range(index + 2, len(lines)):
        line = lines[row]
        if not re.search(r'(?<!\\)\|', line):
            break
        bordered = with_edges(line)
        cells = _cells(bordered)
        if not line.lstrip().startswith('|'):
            # An unbordered fragment must bind its own ID as well as actual
            # data columns. A stray pipe in adjacent prose is not a row.
            if (id_col >= len(cells) or not (cells[id_col].isdecimal() or
                    len(cells) == len(header) and strategy_cell_is_placeholder(cells[id_col]))):
                if len(cells) == len(header):
                    raise ValueError('kpi_main_row_identity_unbound')
                break
        changed[row] = bordered
    return ''.join(changed)


def main_table_span(text):
    """Locate a single source-bound main table, excluding formula and guide tables."""
    from release_engine_v3.rel32_compiler import _provider_column_indices
    from release_engine_v3.rel32_table_schema_binding import REL32_TABLE_SCHEMAS
    cols = REL32_TABLE_SCHEMAS['kpi_main']['columns']
    matches = [table for table in _tables(_lines(text))
               if _provider_column_indices(list(table.header), cols) is not None]
    if len(matches) > 1:
        raise ValueError('kpi_main_table_ambiguous')
    return matches[0] if matches else None


def _preserve_partial_main_rows(old, supplied):
    """Bind known cells of incomplete source rows to their original numeric ID."""
    from release_engine_v3.rel32_compiler import _provider_column_indices
    from release_engine_v3.rel32_table_schema_binding import REL32_TABLE_SCHEMAS
    columns = REL32_TABLE_SCHEMAS['kpi_main']['columns']
    def rows_by_id(table):
        indices = _provider_column_indices(list(table.header), columns)
        result = {}
        for raw, cells in zip(table.raw_rows, table.rows):
            if not cells and raw.lstrip().startswith('|'):
                cells = _cells(raw.rstrip() + '|')
            if not table.separator_valid and cells and all(re.fullmatch(r'[: -]*', v) for v in cells):
                continue
            if table is old and any(not strategy_cell_is_placeholder(value)
                                    for idx, value in enumerate(cells) if idx not in indices):
                raise ValueError('kpi_main_unbound_source_cell')
            facts = {col['key']: cells[idx] for col, idx in zip(columns, indices)
                     if idx < len(cells) and not strategy_cell_is_placeholder(cells[idx])}
            identity = _numeric_id(facts.pop('row_num', ''))
            if facts:
                result.setdefault(identity, []).append(facts)
        return result
    before, after = rows_by_id(old), rows_by_id(supplied)
    matched_ids = set()
    for key, items in before.items():
        for item in items:
            # A valid unique source ID binds the proposal to the same row.
            # Otherwise the source facts themselves must match exactly one
            # independently numbered proposal; its ID cannot be reused.
            fixed = key is not None and len(items) == 1
            matches = [new_id for new_id, rows in after.items()
                       if new_id is not None and (not fixed or new_id == key)
                       and len(rows) == 1 and item.items() <= rows[0].items()]
            if len(matches) != 1 or matches[0] in matched_ids:
                # Raw cell values may include private operational details. Report
                # only the bound numeric ID, schema keys and shape of the reply.
                same_id = after.get(key, [])
                differing = ([field for field, value in item.items() if same_id[0].get(field) != value]
                             if fixed and len(same_id) == 1 else [])
                print(f'[KPI-SOURCE-REPAIR] stage=source_binding row_id={key or "unbound"} '
                      f'proposed_rows_at_id={len(same_id)} matching_rows={len(matches)} '
                      f'differing_columns={",".join(differing)}', flush=True)
                raise ValueError('kpi_main_source_changed')
            matched_ids.add(matches[0])



def merge_main_table(source, response):
    supplied = main_table_span(response)
    if supplied is None:
        raise ValueError('rel32_provider_schema:kpis:missing_table')
    old = main_table_span(source)
    replacement = response[supplied.start:supplied.end].rstrip('\r\n')
    if old is None:
        # There is no bound source table to replace. Keep any prose and
        # unbound cells untouched, and insert the new table before the guides.
        first_guide = GUIDES_HEADING.search(source) or GUIDE_HEADING.search(source)
        pos = first_guide.start() if first_guide else len(source)
        return source[:pos].rstrip() + '\n\n' + replacement + '\n\n' + source[pos:]
    _preserve_partial_main_rows(old, supplied)
    ending = source[old.start:old.end]
    newline = ending[len(ending.rstrip('\r\n')):]
    return source[:old.start] + replacement + newline + source[old.end:]


def guide_request(source, lang, bound, heading_re, summary_re):
    """Eligible main rows have unique positive IDs and unambiguous existing guides."""
    _, rows, errors = _canonicalize_provider_tables(source, 'kpi_main', lang=lang, preserve_row_numbers=True)
    ids = [row['row_num'] for _, row in rows]
    if errors:
        raise ValueError('kpi_guide_main_schema_invalid')
    if any(_numeric_id(key) is None for key in ids):
        raise ValueError('kpi_guide_main_id_invalid')
    rows_by_id = unique_kpi_rows(row for _, row in rows)
    if len(rows_by_id) != len(ids):
        raise ValueError('kpi_guide_main_id_duplicate')
    if len(summary_re.findall(source)) > 1:
        raise ValueError('kpi_guide_summary_duplicate')
    if any(len(blocks) != 1 for blocks in bound.values()):
        raise ValueError('kpi_guide_duplicate_source_block')
    headings = list(heading_re.finditer(source))
    if len(bound) != len(headings):
        reason = ('unknown_id' if any(heading_row(h, rows_by_id) is None for h in headings)
                  else 'indicator_label_mismatch')
        raise ValueError('kpi_guide_unbound_source_heading:' + reason)
    by_id = {key: blocks[0] for (key, _), blocks in bound.items()}
    pending = {}
    for _, row in rows:
        key = row['row_num']
        block = by_id.get(key)
        if not block or not block['complete']:
            pending[key] = (row, block)
    return {'pending': pending, 'add_at': max((b['end'] for b in by_id.values()), default=len(source)),
            'heading_at': None if summary_re.search(source) else min(
                (b['start'] for b in by_id.values()), default=len(source))}


def identifiable_main_rows(source):
    """Read original KPI IDs/names even when another main-table field needs repair."""
    from release_engine_v3.rel32_compiler import _provider_column_indices
    from release_engine_v3.rel32_table_schema_binding import REL32_TABLE_SCHEMAS

    table = main_table_span(source)
    if not table:
        return []
    columns = REL32_TABLE_SCHEMAS['kpi_main']['columns']
    indices = _provider_column_indices(list(table.header), columns)
    rows = [{col['key']: cells[idx] for col, idx in zip(columns, indices) if idx < len(cells)}
            for cells in table.rows]
    identified = unique_kpi_rows(row for row in rows if 'row_num' in row)
    return [row for row in identified.values() if not strategy_cell_is_placeholder(row.get('indicator'))]


def overflow_guide_rows(identified, bound, capacity, batch_limit):
    """Pick only named source rows that cannot fit after a main-table repair."""
    pending = []
    for row in identified:
        name = row['indicator']
        blocks = bound.get((row['row_num'], ' '.join(name.split())), [])
        if len(blocks) == 1 and blocks[0]['complete']:
            continue
        entry = {'row_num': row['row_num'], 'indicator': name}
        if not strategy_cell_is_placeholder(row.get('formula')):
            entry['formula'] = row['formula']
        if blocks:
            entry['existing_guide'] = '\n\n'.join(block['markdown'].strip() for block in blocks)
        pending.append(entry)
    needed = len(pending) - capacity
    if not 1 <= needed <= batch_limit:
        return []
    return pending[-needed:]


def guide_batches(plan, supplied, batch_limit):
    """Reuse each independently bound guide before counting provider requests."""
    cached, missing = [], []
    for key, (row, _) in plan['pending'].items():
        blocks = supplied.get((key, ' '.join(row['indicator'].split())), [])
        if len(blocks) == 1 and blocks[0]['complete']:
            cached.append((key, blocks[0]['markdown'].strip()))
        else:
            missing.append(key)

    batches = []
    for start in range(0, len(cached), batch_limit):
        group = cached[start:start + batch_limit]
        batch = dict(plan, pending={key: plan['pending'][key] for key, _ in group})
        batches.append((batch, '\n\n'.join(block for _, block in group)))
    for start in range(0, len(missing), batch_limit):
        group = missing[start:start + batch_limit]
        batches.append((dict(plan, pending={key: plan['pending'][key] for key in group}), None))
    return batches


def completion_prompt(plan, context):
    manifest = []
    for row, block in plan['pending'].values():
        entry = dict(row)
        if block:
            entry['existing_guide'] = block['markdown']
        manifest.append(entry)
    return (
        'أكمل فقط أدلة تقييم المؤشرات المدرجة أدناه. بيانات المنظمة والصفوف مراجع للمحتوى. '
        'لا ترسل جدول المؤشرات ولا الأدلة المكتملة ولا عنوان القسم أو أي مقدمة. '
        'كل رقم مطلوب مرة واحدة فقط. اكتب رقم الصف وحده في العنوان دون كتابة اسم المؤشر؛ '
        'سيضيف التطبيق الاسم الأصلي من الجدول. انقل الصيغة حرفياً. للدليل الجزئي '
        'احتفظ برقم الخطوة وكل خلية مصدرية سليمة واستكمل الخلايا والخطوات المفقودة. '
        'لكل مؤشر استخدم عنواناً وجدولاً واحداً بأربع خطوات عملية مكتملة على الأقل '
        'مرقمة بأعداد موجبة فريدة ثم سطر الصيغة كما يلي:\n'
        '#### دليل تقييم المؤشر رقم N\n'
        '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |\n|---|---|---|---|---|\n'
        '**الصيغة:** <الصيغة الأصلية>\nالتزم بالمجال والأطر المطلوبة.\n'
        + json.dumps(context, ensure_ascii=False, default=str)
        + '\nREQUESTED_KPI_GUIDES_JSON:\n' + json.dumps(manifest, ensure_ascii=False))


def _action_table(text):
    tables = _tables(_lines(text))
    if len(tables) > 1:
        raise ValueError('kpi_guide_table_ambiguous')
    if not tables:
        return None
    table = tables[0]
    if not table.separator_valid or not ACTION_HEADER.fullmatch('| ' + ' | '.join(table.header) + ' |'):
        raise ValueError('kpi_guide_table_invalid')
    return table


def _steps(table, *, partial, placeholder, proposed_steps=None):
    rows = {}
    for cells, raw in zip(table.rows, table.raw_rows):
        if partial:
            # The last streamed row may stop after any known cell, with or
            # without its trailing pipe. Only absent fields can be supplied.
            if not cells and not raw.rstrip().endswith('|'):
                cells = _cells(raw.rstrip() + '|')
            if 0 < len(cells) < 5:
                cells = cells + ('',) * (5 - len(cells))
        # A malformed source step number may be replaced only when its four
        # substantive action facts match exactly one proposed numbered row.
        if (partial and proposed_steps and len(cells) == 5 and not cells[0].isdecimal()
                and not any(placeholder(cell) for cell in cells[1:])):
            matches = [(step, candidate, candidate_raw)
                       for step, (candidate, candidate_raw) in proposed_steps.items()
                       if candidate[1:] == cells[1:]]
            if len(matches) == 1:
                _, cells, raw = matches[0]
        if (len(cells) != 5 or not cells[0].isdecimal() or int(cells[0]) <= 0
                or int(cells[0]) in rows or (not partial and any(placeholder(c) for c in cells))):
            raise ValueError('kpi_guide_step_invalid')
        rows[int(cells[0])] = (cells, raw)
    return rows


def _splice(text, edits):
    # Insertions at the end of a replaced span must run first.
    for start, end, value in sorted(edits, key=lambda edit: (edit[0], edit[1]), reverse=True):
        text = text[:start] + value + text[end:]
    return text


def _complete_partial(block, table_text, new_steps, formula_line, placeholder):
    table = _action_table(block)
    edits = []
    if table:
        previous = _steps(table, partial=True, placeholder=placeholder, proposed_steps=new_steps)
        if [step for step in new_steps if step in previous] != list(previous):
            raise ValueError('kpi_guide_source_steps_missing_or_reordered')
        merged = []
        for step, (proposed, raw) in new_steps.items():
            if step in previous:
                known, accepted = previous[step]
                if any(not placeholder(old) and old != new for old, new in zip(known, proposed)):
                    raise ValueError('kpi_guide_source_step_changed')
                if not any(placeholder(cell) for cell in known):
                    raw = accepted
            merged.append(raw)
        # Keep the source header, separator and existing complete data rows.
        old_lines = block[table.start:table.end].splitlines(keepends=True)
        newline = '\r\n' if old_lines[0].endswith('\r\n') else '\n'
        body = ''.join(old_lines[:2]).rstrip('\r\n') + newline + newline.join(merged)
        if old_lines[-1].endswith('\n'):
            body += newline
        edits.append((table.start, table.end, body))
    formulas = list(FORMULA.finditer(block))
    if len(formulas) > 1:
        raise ValueError('kpi_guide_formula_ambiguous')
    if formulas:
        old = formulas[0]
        if old[1].strip() != FORMULA.fullmatch(formula_line)[1].strip():
            edits.append((old.start(), old.end(), formula_line))
        if not table:
            edits.append((old.start(), old.start(), table_text + '\n\n'))
    else:
        suffix = ('\n\n' + table_text if not table else '') + '\n\n' + formula_line + '\n\n'
        edits.append((len(block), len(block), suffix))
    return _splice(block, edits)


def _only_separators(text):
    return all(not line.strip() or re.fullmatch(r'(?:-{3,}|\*{3,}|_{3,})', line.strip())
               for line in text.splitlines())


def completion_edits(source, reply, plan, heading_re, placeholder):
    """Validate this response against its exact requested subset and source facts."""
    pending = plan['pending']
    reply = _normalize_numbered_step_headers(reply, unique_kpi_rows(
        row for row, _ in pending.values()))
    found = set()
    edits, additions = [], []
    matches = list(heading_re.finditer(reply))
    if not matches:
        raise ValueError('kpi_guide_missing_response')
    prefix = reply[:matches[0].start()].strip()
    if prefix.startswith(SUMMARY):
        prefix = prefix.removeprefix(SUMMARY).removeprefix(':')
    if not _only_separators(prefix):
        raise ValueError('kpi_guide_unexpected_content')
    rows_by_id = unique_kpi_rows(row for row, _ in pending.values())
    for i, heading in enumerate(matches):
        row = heading_row(heading, rows_by_id)
        if row is None or row['row_num'] in found:
            raise ValueError('kpi_guide_unrequested_or_duplicate')
        key = row['row_num']
        _, old = pending[key]
        # An ID-only reply can use the canonical name from the immutable main
        # table. A supplied, contradictory name still invalidates the batch.
        id_only = not indicator_label(_heading_label(heading.group('label')))
        if not id_only and bound_heading_label(heading, row['indicator']) is None:
            raise ValueError('kpi_guide_name_mismatch')
        found.add(key)
        end = matches[i+1].start() if i+1 < len(matches) else len(reply)
        body = reply[heading.end():end]
        table = _action_table(body)
        formulas = list(FORMULA.finditer(body))
        reason = None
        if not table:
            reason = 'action_table_missing'
        elif len(formulas) != 1:
            reason = 'formula_count'
        elif formulas[0][1].strip() != row['formula']:
            reason = 'formula_mismatch'
        elif formulas[0].start() < table.end:
            reason = 'formula_before_table_end'
        elif body[:table.start].strip() or body[table.end:formulas[0].start()].strip():
            reason = 'unexpected_prose'
        elif not _only_separators(body[formulas[0].end():]):
            reason = 'unexpected_tail'
        if reason:
            raise ValueError('kpi_guide_content_or_formula_invalid:' + reason)
        steps = _steps(table, partial=False, placeholder=placeholder)
        if len(steps) < 4:
            raise ValueError('kpi_guide_steps_insufficient')
        if old:
            merged = _complete_partial(source[old['start']:old['end']],
                                       body[table.start:table.end].rstrip(), steps, formulas[0][0], placeholder)
            edits.append((old['start'], old['end'], merged))
        elif id_only:
            canonical = f"#### دليل تقييم المؤشر رقم {key}: {row['indicator']}"
            additions.append((canonical + ('\r' if heading[0].endswith('\r') else '') + body).strip())
        else:
            additions.append(reply[heading.start():end].strip())
    if found != set(pending):
        raise ValueError('kpi_guide_missing_response')
    return edits, additions


def apply_completion_edits(source, plan, edits, additions):
    """Apply all validated batches against their original source offsets."""
    # Cached guides may be scattered across the source. New guides follow their
    # main rows, independently of which request supplied them.
    order = {_numeric_id(key): index for index, key in enumerate(plan['pending'])}

    def guide_position(block):
        heading = GUIDE_HEADING.match(block)
        return order[_numeric_id(heading.group('num_ar') or heading.group('num_en'))]

    insertion = '\n\n'.join(sorted(additions, key=guide_position))
    if plan['heading_at'] == plan['add_at']:
        insertion = SUMMARY + '\n\n' + insertion
    elif plan['heading_at'] is not None:
        edits.append((plan['heading_at'], plan['heading_at'], SUMMARY + '\n\n'))
    if insertion:
        edits.append((plan['add_at'], plan['add_at'], '\n\n' + insertion
                      + ('\n\n' if plan['add_at'] != len(source) else '')))
    return _splice(source, edits)


def merge_completion(source, reply, plan, heading_re, placeholder):
    edits, additions = completion_edits(source, reply, plan, heading_re, placeholder)
    return apply_completion_edits(source, plan, edits, additions)


def accepted_guide_tables(source, lang):
    """Return only a fully bound one-to-one set of original KPI guide tables."""
    if not source or not str(lang).lower().startswith('ar'):
        return []
    _, main, errors = _canonicalize_provider_tables(
        source, 'kpi_main', lang=lang, preserve_row_numbers=True)
    rows_by_id = unique_kpi_rows(row for _, row in main)
    if (errors or not main or len(main) != len(rows_by_id)
            or len(GUIDES_HEADING.findall(source)) != 1):
        return []
    headings = list(GUIDE_HEADING.finditer(source))
    if len(headings) != len(main):
        return []
    seen = set()
    tables = []
    for heading in headings:
        row = heading_row(heading, rows_by_id)
        if row is None or row['row_num'] in seen:
            return []
        label = bound_heading_label(heading, row['indicator'])
        if label is None:
            return []
        number = row['row_num']
        seen.add(number)
        boundary = re.search(r'^#{1,4}[ \t]+', source[heading.end():], re.M)
        end = heading.end() + boundary.start() if boundary else len(source)
        markdown = source[heading.start():end].strip()
        try:
            table = _action_table(markdown)
            if not table:
                return []
            steps = _steps(table, partial=False, placeholder=strategy_cell_is_placeholder)
        except ValueError:
            return []
        formulas = list(FORMULA.finditer(markdown))
        if (len(steps) < 4 or len(formulas) != 1
                or formulas[0][1].strip() != row['formula']):
            return []
        # The output document uses one Arabic guide-heading family. This
        # keeps English or localized source headings from being mistaken for
        # new KPI main tables by the preview/export quality readers.
        title = f'دليل تقييم المؤشر رقم {number}:'
        if (heading[0].rstrip('\r').startswith(f'#### {title} ')
                and label == _heading_label(heading.group('label'))):
            title = heading[0].lstrip('#').strip()
        else:
            # Preserve the source label and guide body, normalizing only
            # the Markdown heading syntax after exact source binding.
            title += ' ' + label
            markdown = '#### ' + title + markdown[len(heading[0].rstrip('\r')):]
        tables.append({
            'number': number, 'indicator': row['indicator'], 'title': title,
            'header': list(table.header), 'rows': [list(cells) for cells in table.rows],
            'formula': row['formula'], 'markdown': markdown,
        })
    return tables
