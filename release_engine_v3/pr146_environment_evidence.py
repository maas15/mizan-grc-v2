"""Shared environment-depth checks and binding of accepted provider evidence."""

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
