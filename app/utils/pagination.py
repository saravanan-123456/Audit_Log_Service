"""Sequence-number cursor pagination helpers."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class CursorPageParams(BaseModel):
    """Validated sequence-based cursor pagination parameters."""

    cursor: int | None = Field(default=None, ge=0)
    limit: int = Field(default=50, ge=1, le=200)
    order: Literal["asc", "desc"] = "desc"


class PaginationMeta(BaseModel):
    """Pagination metadata returned alongside query results."""

    model_config = ConfigDict(populate_by_name=True)

    limit: int
    order: Literal["asc", "desc"]
    next_cursor: int | None = Field(default=None, alias="nextCursor")
    has_more: bool = Field(alias="hasMore")
    total_count: int = Field(alias="totalCount")
