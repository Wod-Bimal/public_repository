from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

import repo_scanner
from app.database import create_tables, get_db
from app.models import Finding, ScanRun
from app.schemas import ScanRequest, ScanRunResponse


app = FastAPI(title="Public Repository Security Dashboard")


@app.on_event("startup")
def startup() -> None:
    create_tables()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scan", response_model=ScanRunResponse, status_code=status.HTTP_201_CREATED)
def run_scan(request: ScanRequest, db: Session = Depends(get_db)) -> ScanRun:
    try:
        repo_path = repo_scanner.validate_repository(Path(request.repo))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scan_run = ScanRun(repository=str(repo_path), status="running", issues=[])
    db.add(scan_run)
    db.commit()
    db.refresh(scan_run)

    findings: list[repo_scanner.Finding] = []
    issues: list[str] = []
    gitleaks_binary = repo_scanner.resolve_gitleaks(request.gitleaks_path)
    if gitleaks_binary is None:
        issues.append("gitleaks was not found; secret scan was skipped")
    else:
        try:
            findings.extend(repo_scanner.scan_secrets(repo_path, gitleaks_binary))
        except repo_scanner.ScanError as exc:
            issues.append(f"secret scan failed: {exc}")

    try:
        dependency_findings, dependency_issues = repo_scanner.scan_dependencies(repo_path)
        findings.extend(dependency_findings)
        issues.extend(dependency_issues)
    except repo_scanner.ScanError as exc:
        issues.append(f"dependency scan failed: {exc}")

    for finding in findings:
        db.add(
            Finding(
                scan_run_id=scan_run.id,
                scanner=finding.scanner,
                severity=finding.severity,
                title=finding.title,
                details=finding.details,
            )
        )

    scan_run.status = "failed" if issues else "success"
    scan_run.issues = issues
    scan_run.finished_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(scan_run)
    return scan_run


@app.get("/scans/{scan_id}", response_model=ScanRunResponse)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanRun:
    scan_run = db.get(ScanRun, scan_id)
    if scan_run is None:
        raise HTTPException(status_code=404, detail="Scan run not found")
    return scan_run


@app.get("/scans", response_model=list[ScanRunResponse])
def list_scans(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[ScanRun]:
    statement = select(ScanRun).order_by(ScanRun.started_at.desc()).limit(limit)
    return list(db.scalars(statement).all())
