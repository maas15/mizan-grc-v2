"""Complete only missing provider-authored KPI assessment guides, in one reply."""
from __future__ import annotations

import json
import re

from release_engine_v3.pr146_gap_guides import _cells, _lines, _tables
from release_engine_v3.rel32_compiler import _canonicalize_provider_tables

FORMULA = re.compile(
    r'^[ \t]*(?:\*\*)?(?:الصيغة|Formula)(?:\*\*)?[ \t]*:[ \t]*(?:\*\*)?[ \t]*([^\r\n]*)',
    re.M | re.I)
SUMMARY = '### أدلة تقييم مؤشرات الأداء'
ACTION_HEADER = re.compile(
    r'^\|\s*(?:الخطوة|Step)\s*\|\s*(?:الإجراء|Action)\s*\|'
    r'\s*(?:الأداة\s*/\s*النظام|النظام\s*/\s*الأداة|الأداة|Tool\s*/\s*System|Tool)\s*\|'
    r'\s*(?:المسؤول|Owner)\s*\|\s*(?:الناتج|المخرج|المخرجات|Output)\s*\|\s*$',
    re.I)


def guide_request(source, lang, bound, heading_re, summary_re):
    """Eligible main rows have unique positive IDs and unambiguous existing guides."""
    _, rows, errors = _canonicalize_provider_tables(source, 'kpi_main', lang=lang, preserve_row_numbers=True)
    ids = [row['row_num'] for _, row in rows]
    if (errors or any(not key.isdecimal() or int(key) < 1 for key in ids)
            or len({int(key) for key in ids}) != len(ids)
            or len(summary_re.findall(source)) > 1
            or len(bound) != len(heading_re.findall(source))
            or any(len(blocks) != 1 for blocks in bound.values())):
        return None
    by_id = {key: blocks[0] for (key, _), blocks in bound.items()}
    pending = {}
    for _, row in rows:
        key = row['row_num']
        block = by_id.get(key)
        if not block or not block['complete']:
            pending[key] = (row, block)
    if not pending:
        return None
    return {'pending': pending, 'add_at': max((b['end'] for b in by_id.values()), default=len(source)),
            'heading_at': None if summary_re.search(source) else min(
                (b['start'] for b in by_id.values()), default=len(source))}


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
        'كل رقم مطلوب مرة واحدة فقط، مع الاسم والصيغة المطابقين حرفياً. للدليل الجزئي '
        'احتفظ برقم الخطوة وكل خلية مصدرية سليمة واستكمل الخلايا والخطوات المفقودة. '
        'لكل مؤشر استخدم عنواناً وجدولاً واحداً بأربع خطوات عملية مكتملة على الأقل '
        'مرقمة بأعداد موجبة فريدة ثم سطر الصيغة كما يلي:\n'
        '#### دليل تقييم المؤشر رقم N: <اسم المؤشر>\n'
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


def _steps(table, *, partial, placeholder):
    rows = {}
    for cells, raw in zip(table.rows, table.raw_rows):
        if partial:
            # The last streamed row may stop after any known cell, with or
            # without its trailing pipe. Only absent fields can be supplied.
            if not cells and not raw.rstrip().endswith('|'):
                cells = _cells(raw.rstrip() + '|')
            if 0 < len(cells) < 5:
                cells = cells + ('',) * (5 - len(cells))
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
        previous = _steps(table, partial=True, placeholder=placeholder)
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


def merge_completion(source, reply, plan, heading_re, placeholder):
    """Bind the complete set of requested replies before changing any source."""
    pending = plan['pending']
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
    for i, heading in enumerate(matches):
        group = 'num_ar' if heading.group('num_ar') else 'num_en'
        key = heading.group(group)
        if key not in pending or key in found:
            raise ValueError('kpi_guide_unrequested_or_duplicate')
        row, old = pending[key]
        name = reply[heading.end(group):heading.end()].lstrip(' :：-–').strip()
        if name != row['indicator']:
            raise ValueError('kpi_guide_name_mismatch')
        found.add(key)
        end = matches[i+1].start() if i+1 < len(matches) else len(reply)
        body = reply[heading.end():end]
        table = _action_table(body)
        formulas = list(FORMULA.finditer(body))
        if (not table or len(formulas) != 1 or formulas[0][1].strip() != row['formula']
                or formulas[0].start() < table.end or body[:table.start].strip()
                or body[table.end:formulas[0].start()].strip()
                or not _only_separators(body[formulas[0].end():])):
            raise ValueError('kpi_guide_content_or_formula_invalid')
        steps = _steps(table, partial=False, placeholder=placeholder)
        if len(steps) < 4:
            raise ValueError('kpi_guide_steps_insufficient')
        if old:
            merged = _complete_partial(source[old['start']:old['end']],
                                       body[table.start:table.end].rstrip(), steps, formulas[0][0], placeholder)
            edits.append((old['start'], old['end'], merged))
        else:
            additions.append(reply[heading.start():end].strip())
    if found != set(pending):
        raise ValueError('kpi_guide_missing_response')
    insertion = '\n\n'.join(additions)
    if plan['heading_at'] == plan['add_at']:
        insertion = SUMMARY + '\n\n' + insertion
    elif plan['heading_at'] is not None:
        edits.append((plan['heading_at'], plan['heading_at'], SUMMARY + '\n\n'))
    if insertion:
        edits.append((plan['add_at'], plan['add_at'], '\n\n' + insertion
                      + ('\n\n' if plan['add_at'] != len(source) else '')))
    return _splice(source, edits)
