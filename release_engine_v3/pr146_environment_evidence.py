"""Shared environment-depth checks and binding of accepted provider evidence."""

import json
import re

_MIN_PARAGRAPHS = 2
_MIN_PARAGRAPH_CHARS = 80
_MIN_BULLETS = 3


def _count_substantive_paragraphs(text, min_chars=_MIN_PARAGRAPH_CHARS):
    """Count narrative paragraphs in `text` of at least `min_chars` real
    characters. Excludes: headings, markdown tables, bullet/numbered lists,
    blockquotes (draft banners), and HTML comments. Paragraph boundary =
    blank line.
    """
    if not text:
        return 0
    blocks = re.split(r'\n\s*\n', text)
    n = 0
    for blk in blocks:
        raw = (blk or '').strip()
        if not raw:
            continue
        if raw.startswith('#'):
            continue
        if raw.lstrip().startswith('>'):
            continue
        # Skip if the block is a table
        if any(ln.strip().startswith('|') for ln in raw.splitlines()):
            continue
        # Skip if block is predominantly a bullet/numbered list
        non_blank = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if non_blank and all(
            re.match(r'^(?:[-*\u2022]\s|\d+[.)]\s)', ln)
            for ln in non_blank
        ):
            continue
        # Strip formatting for length measurement
        stripped = re.sub(r'[*_`#>|\-]+', '', raw)
        stripped = re.sub(r'\s+', ' ', stripped).strip()
        if len(stripped) >= min_chars:
            n += 1
    return n


def _count_env_bullets(text, min_chars=40):
    """Count substantive bullet/numbered-list lines (≥ min_chars real
    content). Used as a fallback when the environment section presents
    structured bullets instead of paragraphs.
    """
    if not text:
        return 0
    n = 0
    for ln in text.splitlines():
        s = ln.strip()
        if not re.match(r'^(?:[-*\u2022]\s|\d+[.)]\s)', s):
            continue
        body = re.sub(r'^(?:[-*\u2022]\s+|\d+[.)]\s+)', '', s)
        body = re.sub(r'[*_`]+', '', body).strip()
        if len(body) >= min_chars:
            n += 1
    return n


def _env_has_structured_table(text):
    """True if the section contains at least one markdown table with ≥ 2
    real (non-separator, non-header) rows."""
    if not text:
        return False
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        if (s.startswith('|') and s.endswith('|') and
                i + 1 < len(lines) and
                re.match(r'^\|[\s\-:|]+\|$', lines[i + 1].strip())):
            # header + separator detected — count data rows
            j = i + 2
            data_rows = 0
            while j < len(lines):
                t = lines[j].strip()
                if not (t.startswith('|') and t.endswith('|')):
                    break
                if re.match(r'^\|[\s\-:|]+\|$', t):
                    j += 1
                    continue
                data_rows += 1
                j += 1
            if data_rows >= 2:
                return True
            i = j
            continue
        i += 1
    return False


def _check_environment_topic_coverage(env_text):
    """Return a dict of {category: bool} for regulatory / threat /
    business coverage in the environment section. Per prompt clause B3.1:
    environment "must include: regulatory context, threat context,
    business/operational context". Bilingual keyword detection — a
    category is considered covered when the section text contains at
    least one keyword from its category list.
    """
    if not env_text:
        return {'regulatory': False, 'threat': False, 'business': False}
    lower = env_text.lower()
    regulatory_en = (
        'regulatory', 'regulation', 'compliance', 'law', 'statute',
        'act', 'directive', 'mandate', 'ncae', 'nca', 'ecc', 'pdpl',
        'gdpr', 'sama', 'citc', 'framework',
    )
    regulatory_ar = (
        'تنظيمي', 'تنظيمية', 'اللوائح', 'الأنظمة', 'الامتثال', 'نظام',
        'قانون', 'مرسوم', 'إلزام', 'الإطار التنظيمي', 'هيئة',
    )
    threat_en = (
        'threat', 'attack', 'adversary', 'ransomware', 'phishing',
        'intrusion', 'breach', 'malware', 'exploit', 'supply-chain',
        'supply chain', 'incident',
    )
    threat_ar = (
        'تهديد', 'التهديدات', 'هجوم', 'الهجمات', 'اختراق', 'اقتحام',
        'برامج الفدية', 'التصيد', 'الحوادث', 'سلاسل الإمداد',
        'سلسلة الإمداد',
    )
    business_en = (
        'business', 'operational', 'continuity', 'transformation',
        'digital transformation', 'services', 'customer', 'operations',
        'sector', 'strategic priority',
    )
    business_ar = (
        'الأعمال', 'تشغيلي', 'تشغيلية', 'استمرارية', 'التحول الرقمي',
        'الخدمات', 'العملاء', 'العمليات', 'القطاع', 'الاستراتيجي',
    )
    def _has_any(text_l, tokens_en, tokens_ar):
        for t in tokens_en:
            if t in text_l:
                return True
        # Arabic keywords are case-preserving; check against original text
        for t in tokens_ar:
            if t in env_text:
                return True
        return False
    return {
        'regulatory': _has_any(lower, regulatory_en, regulatory_ar),
        'threat':     _has_any(lower, threat_en, threat_ar),
        'business':   _has_any(lower, business_en, business_ar),
    }


def validate_environment_richness(sections, lang, generation_mode='consulting'):
    """Environment / Threat Context must be a real standalone section with
    narrative paragraphs and either a structured table or a structured
    bullet block, AND must cover all three required categories
    (regulatory + threat + business). Prompt clause A.3 + B3.1.

    In consulting/assurance mode the environment paragraph count bar is
    raised to 3 (one per category — regulatory, threat, business — each
    substantive enough for board-level consumption).
    """
    _is_consulting_grade = str(generation_mode).lower() in ('consulting', 'assurance')
    _min_env_paras = max(_MIN_PARAGRAPHS, 3) if _is_consulting_grade else _MIN_PARAGRAPHS
    defects = []
    env = sections.get('environment', '') or ''
    if not env.strip():
        defects.append(('environment_missing',
                        'Environment / Threat Context section is empty'))
        return defects
    n_paras = _count_substantive_paragraphs(env)
    has_tbl = _env_has_structured_table(env)
    n_bullets = _count_env_bullets(env)
    has_structured_block = has_tbl or n_bullets >= _MIN_BULLETS
    if n_paras < _min_env_paras:
        defects.append((
            'environment_paragraphs_insufficient',
            f'{n_paras}/{_min_env_paras} substantive paragraphs',
        ))
    if not has_structured_block:
        defects.append((
            'environment_structured_block_missing',
            f'no table and only {n_bullets} substantive bullets '
            f'(min {_MIN_BULLETS})',
        ))
    # Category coverage: regulatory + threat + business must all be present
    coverage = _check_environment_topic_coverage(env)
    missing_cats = [k for k, v in coverage.items() if not v]
    if missing_cats:
        defects.append((
            'environment_topic_coverage_incomplete',
            f'missing categories: {sorted(missing_cats)}',
        ))
    return defects


def _paragraph_words(block):
    if any('|' in line for line in block.splitlines()):
        return ()
    text = ' '.join(line for line in block.splitlines() if not line.lstrip().startswith('#'))
    return tuple(re.findall(r'\w+', text.casefold()))


def _changed_paragraph_echo(original, candidate):
    # A restatement differing only in one short field (date, site, owner,
    # threshold) cannot supply another independent narrative paragraph.
    if min(len(original), len(candidate)) < 8 or abs(len(original) - len(candidate)) > 2:
        return False
    common_prefix = 0
    for left, right in zip(original, candidate):
        if left != right:
            break
        common_prefix += 1
    common_suffix = 0
    for left, right in zip(reversed(original[common_prefix:]), reversed(candidate[common_prefix:])):
        if left != right:
            break
        common_suffix += 1
    return max(len(original), len(candidate)) - common_prefix - common_suffix <= 2


_ENV_SUPPLEMENT_MATRIX_HEADER = (
    '#', 'البُعد / التهديد', 'المصدر / الإشارة',
    'التأثير المحتمل', 'المبادرة أو الإجراء المرتبط',
)


_ENV_MATRIX_FIELDS = ('category', 'dimension', 'evidence', 'impact', 'action')
_ENV_MATRIX_CATEGORIES = ('regulatory', 'threat', 'business')


def structured_environment_matrix_prompt(source, profile, selected, missing):
    """Use a different wire format on retry; the application owns table layout."""
    return '\n'.join((
        'استكمل قسم البيئة التنظيمية والتهديدات بالإضافات فقط، بصيغة JSON دون Markdown.',
        'أعد مفاتيح paragraphs وrows فقط. paragraphs مصفوفة فقرات سردية مستقلة؛ '
        'أضف على الأقل العدد الناقص من الفقرات، وإلا فلتكن فارغة. الفقرة المضافة 100 حرف على الأقل.',
        'rows مصفوفة من خمسة إلى اثني عشر صفاً متميزاً. الحقول النصية لكل صف: '
        + ', '.join(_ENV_MATRIX_FIELDS) + '.',
        'category واحدة من regulatory أو threat أو business، وغطِ الفئات الثلاث. '
        'dimension البعد المحدد، evidence الإفادة أو دليل التحقق المطلوب، impact أثر محتمل، '
        'action الإجراء المقترح. لا تضع أرقام صفوف أو رموز جداول في القيم.',
        'لا تكرر النص الحالي أو تغيره، ولا تنسب للجهة دليلاً لم يرد في المصدر. '
        'إذا لم تتوفر أدلة، صف ما يلزم التحقق منه ولا تقدّم الادعاء على أنه حقيقة. '
        'لا تستخدم عبارات نائبة أو أطر عمل إضافية.',
        'ENVIRONMENT_CONTEXT_JSON:',
        json.dumps({'selected_frameworks': selected, 'missing_parts': missing,
                    'organization': profile, 'existing_source': source}, ensure_ascii=False),
    ))


def render_structured_environment_matrix(raw, missing_paragraphs):
    """Validate provider-authored text and render it; never fabricate cell values."""
    from release_engine_v3.pr146_environment_placeholders import _UNSPECIFIED

    def fail():
        raise ValueError('environment_supplement_invalid_matrix')

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                fail()
            result[key] = value
        return result

    def plain(value, low, high):
        if not isinstance(value, str):
            fail()
        value = value.strip()
        if (not low <= len(value) <= high or _UNSPECIFIED.search(value)
                or re.search(r'[|\x00-\x1f\x7f]|</?[a-z][^>]*>|\[SECTION\]', value, re.I)
                or value.startswith(('#', '>', '`', '-', '*'))
                or len(re.findall(r'\w+', value)) < 2):
            fail()
        return value

    content = (raw or '').strip()
    if not content or len(content) > 38000:
        fail()
    fence = re.fullmatch(r'```(?:json)?[ \t]*\r?\n(.*?)\r?\n```', content, re.S | re.I)
    if fence:
        content = fence[1]
    try:
        data = json.loads(content, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        fail()
    if not isinstance(data, dict) or set(data) != {'paragraphs', 'rows'}:
        fail()
    paragraphs, rows = data['paragraphs'], data['rows']
    if (not isinstance(paragraphs, list) or not missing_paragraphs <= len(paragraphs) <= 6
            or not isinstance(rows, list) or not 5 <= len(rows) <= 12):
        fail()
    prose = [plain(p, 100, 2400) for p in paragraphs]
    matrix = [_ENV_SUPPLEMENT_MATRIX_HEADER, ['---'] * len(_ENV_SUPPLEMENT_MATRIX_HEADER)]
    seen, categories = set(), set()
    for n, row in enumerate(rows, 1):
        if not isinstance(row, dict) or set(row) != set(_ENV_MATRIX_FIELDS):
            fail()
        category = row['category']
        if category not in _ENV_MATRIX_CATEGORIES:
            fail()
        dimension = plain(row['dimension'], 3, 200)
        identity = tuple(re.findall(r'\w+', dimension.casefold()))
        if identity in seen:
            fail()
        seen.add(identity)
        categories.add(category)
        matrix.append([str(n), dimension, *(plain(row[k], 8, 650) for k in _ENV_MATRIX_FIELDS[2:])])
    if categories != set(_ENV_MATRIX_CATEGORIES):
        fail()
    return '\n\n'.join([*prose, '\n'.join('| ' + ' | '.join(row) + ' |' for row in matrix)])


def normalize_environment_supplement_matrix(added):
    """Fix only Markdown layout on a complete, uniquely recognized new matrix.

    Do not infer headers or rows, convert prose into evidence, or edit
    existing source. Leave unrecognized/ambiguous layouts for the gate.
    """
    lines = added.splitlines()

    def cells(line):
        parts = re.split(r'(?<!\\)\|', line.strip())
        if parts and not parts[0].strip():
            parts.pop(0)
        if parts and not parts[-1].strip():
            parts.pop()
        return [part.strip() for part in parts]

    def heading(values):
        return tuple(re.sub(r'[\s\u064b-\u065f\u0670]', '', val)
                     for val in values)

    def next_line(index):
        while index < len(lines) and not lines[index].strip():
            index += 1
        return index

    matches = []
    expected = heading(_ENV_SUPPLEMENT_MATRIX_HEADER)
    for i, line in enumerate(lines):
        if heading(cells(line)) != expected:
            continue
        sep = next_line(i + 1)
        if sep >= len(lines):
            continue
        divider = cells(lines[sep])
        if len(divider) != len(expected) or not all(
                re.fullmatch(r':?-{3,}:?', cell) for cell in divider):
            continue
        table = [cells(line), divider]
        at = next_line(sep + 1)
        while at < len(lines):
            row = cells(lines[at])
            if len(row) != len(expected) or not row[0].isdecimal() or not all(row):
                break
            table.append(row)
            last = at
            at = next_line(at + 1)
        if len(table) < 4:
            continue
        # Never turn a valid prefix of a malformed table into a new table.
        if at < len(lines) and len(cells(lines[at])) > 1:
            continue
        first = i
        fence = i - 1
        if (fence >= 0 and re.fullmatch(r'\s*```(?:markdown|md)?\s*', lines[fence], re.I)
                and at < len(lines) and re.fullmatch(r'\s*```\s*', lines[at])):
            first, last = fence, at
        matches.append((first, last, table))
    if len(matches) != 1:
        return added
    first, last, table = matches[0]
    rendered = ['| ' + ' | '.join(row) + ' |' for row in table]
    before = '\n'.join(lines[:first]).rstrip()
    after = '\n'.join(lines[last + 1:]).lstrip()
    return '\n\n'.join(part for part in (before, '\n'.join(rendered), after) if part)


def appended_environment_blocks(source, added, has_matrix):
    """Drop exact echoes and reject alterations to a retained source matrix or paragraph."""
    seen_blocks = {block.strip() for block in re.split(r'\n\s*\n', source)}
    paragraphs = {_paragraph_words(block) for block in seen_blocks}
    result = []
    for block in re.split(r'\n\s*\n', added):
        if not block.strip() or block.strip() in seen_blocks:
            continue
        words = _paragraph_words(block)
        if words and words in paragraphs:
            continue
        if (has_matrix and any(line.count('|') >= 2 for line in block.splitlines())) or (
                words and any(_changed_paragraph_echo(original, words) for original in paragraphs)):
            raise ValueError('environment_supplement_source_rewritten')
        result.append(block)
        seen_blocks.add(block.strip())
        if words:
            paragraphs.add(words)
    return result


def bind_provider_environment(source, lang, document):
    """Bind complete, clearly titled source; preserve the original matrix and prose."""
    if lang != 'ar' or not isinstance(source, str):
        return None
    headings = re.findall(r'^##(?!#)[ \t]+(.+?)\s*$', source, re.MULTILINE)
    if len(headings) != 1:
        return None
    title = re.sub(r'^\d+[.)\-]\s*', '', headings[0]).strip()
    if title not in ('البيئة التنظيمية والتهديدات', 'السياق التنظيمي والبيئة التنظيمية',
                     'البيئة التنظيمية', 'السياق التنظيمي'):
        return None
    if validate_environment_richness({'environment': source}, lang, 'consulting'):
        return None
    narrative = '\n'.join(line for line in source.splitlines()
                         if not line.lstrip().startswith(('#', '|'))).strip()
    document.environment_context = narrative
    return source
