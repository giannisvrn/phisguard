"""Custom column types."""

from __future__ import annotations

from enum import Enum
from typing import Any

from sqlalchemy import String
from sqlalchemy.types import TypeDecorator


class EnumType(TypeDecorator):
    """Stores a Python enum as its string value and loads it back as the enum.

    Deliberately not SQLAlchemy's native `Enum`: that creates a database-level ENUM type on
    PostgreSQL, which turns every added vocabulary member into a schema migration. A plain
    VARCHAR keeps the schema portable between PostgreSQL and SQLite while this decorator
    guarantees the application always sees a real enum member — so identity comparisons and
    enum properties behave the same whether a value was just constructed or just loaded.
    """

    impl = String
    cache_ok = True

    def __init__(self, enum_class: type[Enum], length: int = 32, **kwargs: Any) -> None:
        self.enum_class = enum_class
        super().__init__(length=length, **kwargs)

    def process_bind_param(self, value: Any, dialect: Any) -> str | None:
        if value is None:
            return None
        if isinstance(value, self.enum_class):
            return str(value.value)
        # Accept the raw string too, so hand-written filters keep working.
        return str(self.enum_class(value).value)

    def process_result_value(self, value: Any, dialect: Any) -> Enum | None:
        if value is None:
            return None
        try:
            return self.enum_class(value)
        except ValueError:
            # A value written by an older version of the vocabulary: return it unchanged
            # rather than failing the whole query.
            return value

    def copy(self, **kwargs: Any) -> "EnumType":
        return EnumType(self.enum_class, length=self.impl.length)
