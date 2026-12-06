from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    repo: str = Field(min_length=1)
    gitleaks_path: str | None = None


class FindingResponse(BaseModel):
    id: int
    scanner: str
    severity: str
    title: str
    details: dict[str, Any]


class ScanRunResponse(BaseModel):
    id: int
    repository: str
    started_at: datetime
    finished_at: datetime | None
    status: str
    issues: list[str]
    findings: list[FindingResponse]
