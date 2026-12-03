"""Validate provider trace links against an explicitly accepted source snapshot.

This module creates no strategy content and performs no I/O. Only the server's
accepted-source boundary may create a reference. Returned text is evidence to
compare with that reference, never a source of validation authority.
"""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
import hashlib
import json
import re
import unicodedata
from typing import Any


REFERENCE_KEY = 'pr146_source_traceability_v1'
REFERENCE_REQUIRED_KEY = 'pr146_source_traceability_required'
_PREFIX = 'provider_source_traceability:'


class SourceTraceabilityError(ValueError):
    def __init__(self, code, *, errors=()):
        self.code = str(code)
        self.errors = tuple(errors) or (self.code,)
        super().__init__('; '.join(self.errors))


def _sha(text):
    return hashlib.sha256(str(text).encode('utf-8')).hexdigest()


def _digest(value):
    return _sha(json.dumps(value, ensure_ascii=False, sort_keys=True,
                           separators=(',', ':')))


def _seal(value):
    result = deepcopy(value)
    result.pop('reference_sha256', None)
    result['reference_sha256'] = _digest(result)
    return result


def _frameworks(value):
    from release_engine_v3.rel35_domain_framework_fidelity import normalize_selected_frameworks
    if isinstance(value, str):
        value = [part.strip() for part in re.split(r'[,،;]', value) if part.strip()]
    if not isinstance(value, (list, tuple)):
        return []
    result = []
    for original in value:
        text = str(original).replace('_', ' ').strip()
        codes = re.findall(r'(?<![A-Za-z])(?:NCA\s+)?(ECC|DCC|CCC)(?![A-Za-z])', text, re.I)
        labels = ['NCA ' + code.upper() for code in codes]
        if labels:
            remainder = re.sub(r'(?<![A-Za-z])(?:NCA\s+)?(?:ECC|DCC|CCC)(?![A-Za-z])', '', text, flags=re.I)
            for display in (
                    'Essential Cybersecurity Controls', 'Data Cybersecurity Controls',
                    'Cloud Cybersecurity Controls', 'الضوابط الأساسية للأمن السيبراني',
                    'ضوابط الأمن السيبراني للبيانات', 'الضوابط الأمنية للبيانات',
                    'ضوابط الأمن السيبراني للحوسبة السحابية', 'ضوابط الأمن السيبراني السحابي',
                    'الضوابط الأمنية للحوسبة السحابية', 'ضوابط الحوسبة السحابية'):
                remainder = re.sub(re.escape(display), '', remainder, flags=re.I)
            remainder = re.sub(r'\band\b', '', remainder, flags=re.I)
            remainder = re.sub(r'[\s\d()\[\]{}+/,،;:–—\-و]+', '', remainder)
            if remainder:
                # Preserve every extra claim as an unrecognized identity. A
                # selected NCA token must not erase a mixed ISO/NIST/etc. claim.
                labels.append('unrecognized_framework:' + remainder)
        if not labels:
            labels = normalize_selected_frameworks([text])
        result.extend(label for label in labels if label not in result)
    return result


def _scope(domain, lang, document_type, doc_subtype, generation_mode, requested_frameworks):
    from release_engine_v3.domain_codes import normalize_domain_code
    result = {
        'domain': normalize_domain_code(domain, default=''), 'lang': lang,
        'document_type': document_type, 'doc_subtype': doc_subtype,
        'generation_mode': generation_mode,
        'requested_frameworks': _frameworks(requested_frameworks),
    }
    if (result['domain'] != 'cyber' or lang != 'ar'
            or document_type not in ('strategy', 'strategy document')
            or doc_subtype != 'technical' or generation_mode != 'consulting'
            or 'NCA CCC' not in result['requested_frameworks']):
        raise SourceTraceabilityError(_PREFIX + 'scope_invalid')
    return result


def _guide_digest(raw):
    from release_engine_v3.pr146_gap_guides import _lines, _tables, _schema_indices
    parts, cursor = [], 0
    for table in _tables(_lines(raw)):
        indices = _schema_indices(table.header, 'gap_action', existing=True)
        if indices is None:
            raise SourceTraceabilityError(_PREFIX + 'accepted_guide_schema_invalid')
        parts.append(raw[cursor:table.start].replace('\r\n', '\n').rstrip('\r\n'))
        parts.append([[cells[index] for index in indices] for cells in table.rows])
        cursor = table.end
    parts.append(raw[cursor:].replace('\r\n', '\n').rstrip('\r\n'))
    return _digest(parts)


def _accepted_source(gaps_text):
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    from release_engine_v3.rel32_compiler import PROVIDER_SECTION_MIN_ROWS
    coverage = inspect_gap_guides(str(gaps_text or ''), lang='ar', min_steps=1)
    if not coverage.complete or coverage.row_count < PROVIDER_SECTION_MIN_ROWS['gaps']:
        raise SourceTraceabilityError(_PREFIX + 'accepted_gap_source_invalid')
    rows = [{'id': row.gap_id, 'name': row.gap_name,
             'description': row.cells[2], 'cells': list(row.cells)}
            for row in coverage.rows]
    guides = [{'id': guide.gap_id, 'sha256': _guide_digest(guide.raw)}
              for guide in coverage.guides]
    return rows, guides


def create_source_traceability_reference(
        gaps_text, *, domain, lang, document_type, doc_subtype,
        generation_mode, requested_frameworks):
    """Called only with the server's retained, accepted provider gap source."""
    scope = _scope(domain, lang, document_type, doc_subtype,
                   generation_mode, requested_frameworks)
    rows, guides = _accepted_source(gaps_text)
    return _seal({
        'version': 1, 'stage': 'source', 'scope': scope,
        'accepted_gap_source_sha256': _sha(gaps_text),
        'accepted_rows': rows, 'accepted_guides': guides,
        'accepted_rows_sha256': _digest(rows),
    })


def _reference_errors(reference):
    if not isinstance(reference, dict):
        return [_PREFIX + 'reference_invalid']
    try:
        raw = {k: v for k, v in reference.items() if k != 'reference_sha256'}
        if reference['reference_sha256'] != _digest(raw):
            return [_PREFIX + 'reference_digest_mismatch']
        if reference['version'] != 1 or reference['stage'] not in ('source', 'bound'):
            return [_PREFIX + 'reference_version_invalid']
        scope = reference['scope']
        if _scope(**scope) != scope:
            return [_PREFIX + 'scope_invalid']
        rows = reference['accepted_rows']
        from release_engine_v3.rel32_compiler import PROVIDER_SECTION_MIN_ROWS
        if (not isinstance(rows, list) or len(rows) < PROVIDER_SECTION_MIN_ROWS['gaps']
                or reference['accepted_rows_sha256'] != _digest(rows)):
            return [_PREFIX + 'accepted_rows_invalid']
        ids, names = set(), set()
        for row in rows:
            if (not re.fullmatch(r'\d+', row['id']) or int(row['id']) <= 0
                    or int(row['id']) in ids or row['name'] in names
                    or len(row['cells']) != 5 or row['cells'][:3] != [row['id'], row['name'], row['description']]
                    or any(not isinstance(cell, str) or not cell.strip() for cell in row['cells'])):
                return [_PREFIX + 'accepted_rows_invalid']
            ids.add(int(row['id']))
            names.add(row['name'])
        if {item['id'] for item in reference['accepted_guides']} != {row['id'] for row in rows}:
            return [_PREFIX + 'accepted_guides_invalid']
        if reference['stage'] == 'bound':
            expected = reference['expected_rows']
            if (not isinstance(expected, list) or not expected
                    or not reference['frozen_gap_source_sha256']
                    or not reference['frozen_trace_source_sha256']):
                return [_PREFIX + 'bound_reference_invalid']
            if any(set(row) != {'framework', 'capability', 'gap_id', 'gap_name'}
                   or any(not isinstance(value, str) or not value.strip() for value in row.values())
                   for row in expected):
                return [_PREFIX + 'bound_rows_invalid']
            resolved, semantic = _resolve_rows(reference, [
                {'framework': row['framework'], 'capability': row['capability'],
                 'gap': row['gap_name'] + ' (فجوة #' + row['gap_id'] + ')'}
                for row in expected])
            if semantic or resolved != expected:
                return [_PREFIX + 'bound_rows_invalid']
            if {row['gap_id'] for row in expected} != {row['id'] for row in rows}:
                return [_PREFIX + 'bound_rows_incomplete']
    except (KeyError, TypeError, ValueError, SourceTraceabilityError):
        return [_PREFIX + 'reference_invalid']
    return []


def validate_source_reference(reference, sections=None, *, require_bound=False,
                              domain=None, lang=None, document_type=None,
                              doc_subtype=None, selected_frameworks=None):
    errors = _reference_errors(reference)
    if errors:
        return errors
    if require_bound and reference['stage'] != 'bound':
        return [_PREFIX + 'bound_reference_required']
    scope = reference['scope']
    for key, value in (('domain', domain), ('lang', lang),
                       ('document_type', document_type), ('doc_subtype', doc_subtype)):
        if value is not None and value != scope[key]:
            return [_PREFIX + 'scope_mismatch:' + key]
    if (selected_frameworks is not None
            and set(_frameworks(selected_frameworks)) != set(scope['requested_frameworks'])):
        return [_PREFIX + 'scope_mismatch:frameworks']
    if sections is not None:
        try:
            rows, guides = _accepted_source(sections.get('gaps', ''))
        except (SourceTraceabilityError, AttributeError):
            return [_PREFIX + 'accepted_gap_source_invalid']
        if rows != reference['accepted_rows'] or guides != reference['accepted_guides']:
            errors.append(_PREFIX + 'accepted_source_changed')
        if reference['stage'] == 'bound':
            if _sha(sections.get('gaps', '')) != reference['frozen_gap_source_sha256']:
                errors.append(_PREFIX + 'frozen_gap_source_changed')
            if _sha(sections.get('traceability', '')) != reference['frozen_trace_source_sha256']:
                errors.append(_PREFIX + 'frozen_trace_source_changed')
            actual_rows, parse_errors = _markdown_rows(sections.get('traceability', ''))
            actual, semantic = _resolve_rows(reference, actual_rows)
            if (parse_errors or semantic or
                    Counter(_digest(row) for row in actual) !=
                    Counter(_digest(row) for row in reference['expected_rows'])):
                errors.append(_PREFIX + 'frozen_trace_tuple_mismatch')
    return errors


def _semantic_text(value):
    return re.sub(r'[\u064b-\u065f\u0670\u0640]', '', str(value)).lower()


def _families(text):
    """Independent cell evidence; never use KPI/risk cells to label a capability."""
    from release_engine.traceability_substance_model import _FAMILY_DETECT
    value = _semantic_text(text)
    found = set()
    for family, tokens in _FAMILY_DETECT.items():
        # A sensitive-data adjective is not evidence of data-handling controls;
        # unqualified transfer/storage words are not data-protection evidence.
        if family == 'sensitive_handling':
            tokens = ('معالجة البيانات', 'sensitive data handling', 'data handling')
        elif family == 'data_protection':
            tokens = ('حماية البيانات', 'data protection', 'أثناء النقل', 'والمنقولة', 'transit', 'at rest')
        if any(_semantic_text(token) in value for token in tokens):
            found.add(family)
    additions = {
        'ecc_governance': ('سياسة الأمن السيبراني', 'سياسة أمن سيبراني'),
        'ecc_iam': ('الوصول المميز', 'التحكم في الوصول', 'الصلاحيات', 'privileged access'),
        'ecc_soc': ('المراقبة والتدقيق', 'سجلات التدقيق', 'سجلات الأحداث الأمنية', 'المراقبة المركزية'),
        'dlp': ('منع فقدان البيانات',),
        'awareness': ('التوعية', 'توعية', 'التدريب الأمني', 'awareness', 'phishing'),
        'cloud_controls': ('ضوابط أمن الحوسبة السحابية', 'مزودي الخدمات السحابية', 'cloud security controls'),
    }
    for family, tokens in additions.items():
        if any(_semantic_text(token) in value for token in tokens):
            found.add(family)
    return found


def _qualifiers_supported(capability, source):
    capability, source = _semantic_text(capability), _semantic_text(source)
    requirements = (
        (r'سحاب|\bcloud\b', r'سحاب|\bcloud\b'),
        (r'توطين|سيادة|إقامة|اقامة|residen|sovereign',
         r'توطين|سيادة|إقامة|اقامة|residen|sovereign'),
        (r'\bIAM\b', r'\bIAM\b|هوية|الهويات|identity'),
        (r'\bPAM\b', r'\bPAM\b|مميز|privileged'),
        (r'\bMFA\b', r'\bMFA\b|متعدد.{0,12}العوامل|multi.factor'),
    )
    return all(not re.search(claim, capability, re.I) or re.search(evidence, source, re.I)
               for claim, evidence in requirements)


def _markdown_rows(text):
    from release_engine_v3.pr146_gap_guides import _lines, _tables
    rows, errors = [], []
    for table in _tables(_lines(str(text or ''))):
        labels = [re.sub(r'[*`]', '', cell).strip().lower() for cell in table.header]
        cap = [i for i, cell in enumerate(labels) if 'قدرة' in cell or 'capability' in cell or 'ضابط' in cell]
        gap = [i for i, cell in enumerate(labels) if 'الفجوة' in cell or cell == 'gap' or cell == 'linked gap']
        fw = [i for i, cell in enumerate(labels) if 'إطار' in cell or 'framework' in cell]
        if not cap or not gap:
            continue
        if len(cap) != 1 or len(gap) != 1 or len(fw) != 1 or not table.separator_valid:
            errors.append(_PREFIX + 'trace_schema_invalid')
            continue
        for cells in table.rows:
            if len(cells) != len(labels) or any(not cell.strip() for cell in cells):
                errors.append(_PREFIX + 'trace_row_invalid')
                continue
            rows.append({'framework': cells[fw[0]], 'capability': cells[cap[0]], 'gap': cells[gap[0]]})
    if not rows:
        errors.append(_PREFIX + 'trace_rows_missing')
    return rows, errors


_ID_SUFFIX = re.compile(r'\s*\((?:الفجوة|فجوة|Gap)\s*(?:رقم\s*)?#?\s*(\d+)\)\s*$', re.I)


def _resolve_rows(reference, rows):
    from release_engine.traceability_substance_model import TRACE_CANONICAL_REGISTRY
    accepted = {item['name']: item for item in reference['accepted_rows']}
    expected, errors, seen = [], [], set()
    for number, row in enumerate(rows, 1):
        gap = str(row.get('gap') or '').strip()
        suffix = _ID_SUFFIX.search(gap)
        name = gap[:suffix.start()].strip() if suffix else gap
        source = accepted.get(name)
        if source is None or (suffix and suffix[1] != source['id']):
            errors.append(_PREFIX + f'gap_identity_mismatch:{number}')
            continue
        cap = str(row.get('capability') or '').strip()
        families = _families(cap)
        if len(families) != 1:
            errors.append(_PREFIX + f'capability_ambiguous:{number}')
            continue
        family = next(iter(families))
        source_evidence = source['name'] + '\n' + source['description']
        supported = _families(source_evidence)
        if family not in supported:
            errors.append(_PREFIX + f'family_mismatch:{number}')
            continue
        if not _qualifiers_supported(cap, source_evidence):
            errors.append(_PREFIX + f'capability_qualifier_unsupported:{number}')
            continue
        frameworks = _frameworks([row.get('framework') or ''])
        source_frameworks = _frameworks(re.findall(
            r'(?<![A-Za-z])NCA\s+(?:ECC|DCC|CCC)(?![A-Za-z])', source['description'], re.I))
        default = TRACE_CANONICAL_REGISTRY.get(family, {}).get('framework')
        baseline = default or ('NCA CCC' if family == 'cloud_controls' else 'NCA ECC')
        if baseline not in source_frameworks:
            source_frameworks.append(baseline)
        if (not frameworks or any(fw not in reference['scope']['requested_frameworks']
                                  or fw not in source_frameworks for fw in frameworks)):
            errors.append(_PREFIX + f'framework_mismatch:{number}')
            continue
        for framework in frameworks:
            key = (framework, cap)
            if key in seen:
                errors.append(_PREFIX + f'duplicate_or_conflicting_pair:{number}')
                continue
            seen.add(key)
            expected.append({'framework': framework, 'capability': cap,
                             'gap_id': source['id'], 'gap_name': source['name']})
    return expected, errors


def validate_source_traceability(reference, traceability_text):
    errors = _reference_errors(reference)
    if errors:
        return errors
    rows, errors = _markdown_rows(traceability_text)
    resolved, semantic = _resolve_rows(reference, rows)
    missing = {row['id'] for row in reference['accepted_rows']} - {row['gap_id'] for row in resolved}
    if missing:
        semantic.append(_PREFIX + 'accepted_gap_links_missing:' + ','.join(sorted(missing, key=int)))
    return list(dict.fromkeys(errors + semantic))


def source_trace_link_is_valid(reference, row):
    """Identify an accepted individual link before a scoped repair attempt.

    This is not candidate acceptance: callers must still validate the complete
    candidate, including duplicate pairs and coverage of every accepted gap.
    It lets the repair guard preserve genuine links while correcting a link
    that was never semantically accepted in the first place.
    """
    if _reference_errors(reference) or not isinstance(row, dict):
        return False
    resolved, errors = _resolve_rows(reference, [row])
    return bool(resolved) and not errors


def bind_source_traceability_reference(reference, sections):
    """Bind only a valid trace to the previously accepted source reference."""
    errors = validate_source_reference(reference, sections)
    if not errors:
        errors = validate_source_traceability(reference, sections.get('traceability', ''))
    if errors:
        raise SourceTraceabilityError(errors[0], errors=errors)
    result = deepcopy(reference)
    rows, _ = _markdown_rows(sections['traceability'])
    expected, _ = _resolve_rows(reference, rows)
    result.update(stage='bound', expected_rows=expected,
                  frozen_gap_source_sha256=_sha(sections['gaps']),
                  frozen_trace_source_sha256=_sha(sections['traceability']))
    return _seal(result)


def source_traceability_from_artifact(artifact):
    quality = (artifact.get('quality_results') if isinstance(artifact, dict)
               else getattr(artifact, 'quality_results', None))
    if isinstance(quality, dict) and (REFERENCE_KEY in quality or quality.get(REFERENCE_REQUIRED_KEY)):
        value = quality.get(REFERENCE_KEY)
        return deepcopy(value) if isinstance(value, dict) else {}
    return None


def validate_saved_source_traceability(artifact, contract_meta=None):
    """Check retained authority at an owned saved-artifact boundary.

    Contract metadata may require a reference, but never recreates a missing
    frozen reference. Both copies must agree on the accepted source identity.
    """
    def field(key, default=None):
        return artifact.get(key, default) if isinstance(artifact, dict) else getattr(artifact, key, default)
    metadata = contract_meta if isinstance(contract_meta, dict) else {}
    reference = source_traceability_from_artifact(artifact)
    declared = metadata.get(REFERENCE_KEY)
    if reference is None:
        return [_PREFIX + 'saved_reference_missing'] if REFERENCE_KEY in metadata else []
    sections = field('legacy_sections', {}) or {}
    errors = validate_source_reference(
        reference, sections, require_bound=True, domain=field('domain'),
        lang=field('language'), document_type=field('document_type'),
        doc_subtype=field('strategy_type'), selected_frameworks=field('selected_frameworks'))
    if REFERENCE_KEY in metadata:
        errors.extend(validate_source_reference(declared, sections))
        if not errors and any(reference[key] != declared[key] for key in (
                'scope', 'accepted_rows', 'accepted_guides', 'accepted_gap_source_sha256')):
            errors.append(_PREFIX + 'saved_authority_mismatch')
    return list(dict.fromkeys(errors))


def _rendered_trace_section(text):
    """Locate the actual visible matrix, excluding other document tables."""
    lines = str(text or '').replace('\r\n', '\n').splitlines()
    title = re.compile(r'^(?:#{1,6}\s*)?(?:مصفوفة تتبع الأطر المرجعية|مصفوفة التتبع|'
                       r'مصفوفة تتبع|Traceability Matrix|Framework Traceability)\s*$', re.I)
    starts = [index for index, line in enumerate(lines) if title.fullmatch(line.strip())]
    if not starts:
        return ''
    # A contents-list entry is not followed by the matrix header. Select only
    # a section that actually contains a capability/gap table before its next
    # section heading; multiple real matrices remain visible to the checker.
    sections = []
    for start in starts:
        end = len(lines)
        for index in range(start + 1, len(lines)):
            value = lines[index].strip()
            if re.match(r'^#{1,2}\s', value) or value in ('الملاحق', 'Appendices'):
                end = index
                break
        block = lines[start + 1:end]
        if any('|' in line and ('مجال القدرة' in line or 'Capability' in line)
               and ('الفجوة' in line or 'Gap' in line) for line in block):
            # The preview adds empty paragraphs between existing table lines.
            # Remove only those presentation gaps, retaining the boundary
            # before every independently headed table in the same section.
            nonempty = [line for line in block if line.strip()]
            compact = []
            for index, line in enumerate(nonempty):
                next_line = nonempty[index + 1].strip() if index + 1 < len(nonempty) else ''
                is_header = (line.strip().startswith('|')
                             and re.fullmatch(r'\|(?:\s*:?-{3,}:?\s*\|)+', next_line))
                if is_header and compact and compact[-1].strip().startswith('|'):
                    compact.append('')
                compact.append(line)
            sections.append('\n'.join(compact))
    return '\n\n'.join(sections)


def _rendered_cell_key(value):
    return ''.join(character for character in unicodedata.normalize('NFKC', str(value))
                   if not character.isspace() and unicodedata.category(character) not in ('Mn', 'Cf'))


def _restore_rendered_cell_spelling(reference, rows):
    """Undo only proven wrapping/shaping within each already extracted cell."""
    def unique_spellings(values):
        groups = {}
        for value in values:
            groups.setdefault(_rendered_cell_key(value), set()).add(value)
        return {key: next(iter(values)) for key, values in groups.items() if len(values) == 1}
    names = unique_spellings(row['name'] for row in reference['accepted_rows'])
    capabilities = unique_spellings(row['capability'] for row in reference['expected_rows'])
    restored = []
    for row in rows:
        row = dict(row)
        gap = str(row.get('gap') or '').strip()
        suffix = _ID_SUFFIX.search(gap)
        name = gap[:suffix.start()].strip() if suffix else gap
        original = names.get(_rendered_cell_key(name))
        if original is not None:
            row['gap'] = original + (gap[suffix.start():] if suffix else '')
        capability = str(row.get('capability') or '')
        row['capability'] = capabilities.get(_rendered_cell_key(capability), capability)
        restored.append(row)
    return restored


def evaluate_rendered_source_traceability(reference, text, *, docx_bytes=b'', pdf_bytes=b''):
    errors = validate_source_reference(reference, require_bound=True)
    if errors:
        return errors
    if docx_bytes.startswith(b'PK') or pdf_bytes.startswith(b'%PDF'):
        from release_engine_v3.pr146_source_traceability_rendered import extract_returned_trace_rows
        rows, parse_errors = extract_returned_trace_rows(docx_bytes=docx_bytes, pdf_bytes=pdf_bytes)
    else:
        from release_engine_v3.rel32_docx_traceability_evidence import extract_docx_flat_traceability_rows
        trace_section = _rendered_trace_section(text)
        if trace_section:
            rows, parse_errors = _markdown_rows(trace_section)
        else:
            # Flat evidence without native bytes is usable only inside a real
            # visible trace section. An unrelated pipe/table elsewhere cannot
            # choose the parser or supply a missing matrix.
            match = re.search(r'(?m)^(?:#{1,6}\s*)?(?:مصفوفة تتبع الأطر المرجعية|'
                              r'مصفوفة التتبع|Traceability Matrix|Framework Traceability)\s*$', str(text or ''))
            flat = str(text or '')[match.end():] if match else ''
            flat = re.split(r'(?m)^\s*(?:#{1,2}\s|الملاحق\s*$|Appendices\s*$)', flat, maxsplit=1)[0]
            rows = extract_docx_flat_traceability_rows(flat) if flat and '|' not in flat else []
            parse_errors = [] if rows else [_PREFIX + 'returned_trace_rows_missing']
    rows = _restore_rendered_cell_spelling(reference, rows)
    actual, semantic = _resolve_rows(reference, rows)
    errors.extend(parse_errors + semantic)
    expected = reference['expected_rows']
    if Counter(_digest(row) for row in actual) != Counter(_digest(row) for row in expected):
        errors.append(_PREFIX + 'returned_trace_tuple_mismatch')
    return list(dict.fromkeys(errors))
