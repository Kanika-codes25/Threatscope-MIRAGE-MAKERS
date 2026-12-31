
from datetime import datetime
from pydantic import BaseModel, HttpUrl, ConfigDict, Field


class ScanRequest(BaseModel):
    url: HttpUrl


class FindingResponse(BaseModel):
    check_name: str
    status: str
    severity: str
    message: str


class ScanResponse(BaseModel):
    id: int
    url: str
    risk_score: int = Field(ge=0, le=100)
    risk_level: str
    scan_status: str
    created_at: datetime
    findings: list[FindingResponse] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)
