"""Table detection in the PDF files this application writes.

Recent PyMuPDF versions run a neural page-layout model on every page before
they look for tables. Our tables are drawn with ruled lines and are found
without it; the model took most of the time of a PDF export (about three
minutes on the staging server).
"""
from __future__ import annotations

import inspect
from typing import Any


def find_page_tables(page: Any) -> Any:
    """``page.find_tables()`` from the ruled lines only."""
    try:
        params = inspect.signature(page.find_tables).parameters
        by_lines = 'use_layout' in params or any(
            p.kind is p.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        by_lines = False
    if by_lines:
        try:
            return page.find_tables(use_layout=False)
        except TypeError:       # a version without the option
            pass
    return page.find_tables()
