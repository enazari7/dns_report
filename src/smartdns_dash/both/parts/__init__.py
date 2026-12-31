"""The questions of the pages. Each module has the reading of a server and
the adding up beside each other; what is added up is what the dashboard's own
modules read for one server."""

from __future__ import annotations

from ..questions import Book
from . import first, groups, history, logs, pages, queries


def fill(book: Book) -> None:
    for module in (first, history, groups, queries, logs, pages):
        book.add(*module.QUESTIONS)
