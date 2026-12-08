"""Shared pagination helper.

The findings list and the allowlist both grow past one screen, so they share one
small pager object that a single Jinja macro renders. Keeping the maths here means
the two pages can never drift apart (different page maths on two lists is exactly
the kind of bug nobody notices until a demo).
"""
import math

PER_PAGE_OPTIONS = (10, 25, 50, 100)
DEFAULT_PER_PAGE = 25


def clean_per_page(raw) -> int:
    """Return a sane rows-per-page, falling back to the default."""
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_PER_PAGE
    return value if value in PER_PAGE_OPTIONS else DEFAULT_PER_PAGE


def clean_page(raw) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return 1
    return value if value > 0 else 1


def build_pager(page, per_page, total, qs="", window=2) -> dict:
    """Describe the page to show plus the links around it.

    ``qs`` is the query string of the current filters *without* ``page`` and
    without a leading ``?``; the pager macro appends ``page=N`` to it. That keeps
    the filter state while paging, which is the whole point of paging a filtered list.
    """
    per_page = max(1, int(per_page or DEFAULT_PER_PAGE))
    total = max(0, int(total or 0))
    pages = max(1, math.ceil(total / per_page)) if total else 1
    page = min(max(1, clean_page(page)), pages)

    # Always show the first and last page; add a short window around the current
    # one. A gap where pages are skipped is rendered as an ellipsis.
    wanted = {1, pages}
    for n in range(page - window, page + window + 1):
        if 1 <= n <= pages:
            wanted.add(n)
    items = []
    prev = 0
    for n in sorted(wanted):
        if prev and n - prev > 1:
            items.append(None)
        items.append(n)
        prev = n

    start = (page - 1) * per_page
    return {
        "page": page,
        "per_page": per_page,
        "pages": pages,
        "total": total,
        "start": start,
        "end": min(start + per_page, total),
        "has_prev": page > 1,
        "has_next": page < pages,
        "prev_page": page - 1,
        "next_page": page + 1,
        "numbers": items,
        "qs": qs,
    }


def query_string(**kwargs) -> str:
    """Join the non-empty filter values into ``a=1&b=2`` (order kept)."""
    parts = []
    for key, value in kwargs.items():
        if value in (None, "", 0):
            continue
        parts.append(f"{key}={value}")
    return "&".join(parts)

