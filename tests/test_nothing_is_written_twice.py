# -*- coding: utf-8 -*-
"""A strategy had its four pillars, and then the same four in other words."""
import re

import pytest

from release_engine_v3.document_prompts import join_continuation, once


def pillar(n, name, *rows):
    return (f'### الركيزة {n}: {name}\nنص الركيزة {name}.\n\n| # | المبادرة |\n|---|---|\n'
            + '\n'.join(f'| {i} | {r} |' for i, r in enumerate(rows, 1)) + '\n')


FIRST = '## 2. الركائز\n' + pillar(1, 'الحوكمة', 'مكتب', 'سياسة') + pillar(2, 'التقنية', 'تكامل', 'بوابة')


def test_the_pillars_written_again_in_other_words_are_left_out():
    text = once(FIRST + pillar(1, 'حوكمة التحول', 'ميثاق') + pillar(2, 'البنية', 'منصة'))
    assert text.strip() == FIRST.strip()


def test_ordinals_count_as_numbers():
    a = '### الركيزة الأولى: س\nنص\n### الركيزة الثانية: ص\nنص\n'
    assert once(a + '### الركيزة الأولى: ع\nآخر').strip() == a.strip()


def test_the_part_that_stopped_gives_way_to_the_whole_one():
    text = once(FIRST + pillar(1, 'الحوكمة', 'ميثاق', 'سجل', 'لجنة')
                + pillar(2, 'التقنية', 'تكامل', 'بوابة', 'قياس') + pillar(3, 'الكوادر', 'تدريب'))
    assert re.findall(r'الركيزة (\d)', text) == ['1', '2', '3']
    assert 'مكتب' in text and 'ميثاق' not in text     # the first pillar was whole
    assert 'قياس' in text                              # the second had stopped


@pytest.mark.parametrize('text', [
    '# T\n## 1. A\n### الأدلة\nx\n## 2. B\n### الأدلة\ny',
    '## 4. Policy\n### 4.1 A\nx\n### 4.2 B\ny\n## 5. Roles\n| A | B |\n|---|---|\n| 1 | 2 |',
    '### دليل تنفيذ الفجوة رقم 1: س\nx\n### دليل تنفيذ الفجوة رقم 2: س\ny\n### مؤشرات الركيزة 1\nz\n### الركيزة 1\nw',
    '```\n## 1. A\n## 1. A\n```', '', 'plain',
])
def test_a_document_without_repeats_is_untouched(text):
    assert once(text) == text


def test_a_continuation_that_starts_again_adds_only_what_is_new():
    done = '# Policy\n\n## 1. Purpose\nWhy.\n\n## 2. Scope\nAll.'
    more = '## 1. Purpose\nWhy again.\n\n## 2. Scope\nAll.\n\n## 3. Roles\nWho.'
    text = join_continuation(done, more)
    assert re.findall(r'(?m)^## (\d)', text) == ['1', '2', '3']
    assert 'Why again' not in text


def test_the_sections_of_a_strategy_are_split_without_repeats():
    import app
    from release_engine_v3 import written_strategy as ws
    twice = ('## 2. الركائز الاستراتيجية\n' + FIRST.split('\n', 1)[1]
             + pillar(1, 'حوكمة التحول', 'ميثاق') + pillar(2, 'البنية', 'منصة'))
    got = ws.split(twice, app._section_of_heading)['pillars']
    assert re.findall(r'### الركيزة (\d)', got) == ['1', '2']
