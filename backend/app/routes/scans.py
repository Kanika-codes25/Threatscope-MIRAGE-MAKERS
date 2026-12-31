
import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Scan, Finding
from app.schemas import ScanRequest
from app.services.scanner import scan_website
from app.services.scoring import calculate_risk_score
from app.services.ai_explainer import generate_explanation

router = APIRouter(prefix="/scans", tags=["Website Scans"])


@router.post("/")
async def create_scan(
    request: ScanRequest,
    db: Session = Depends(get_db)
):
    try:
        result = await scan_website(str(request.url))

        findings = result["findings"]
        score_data = calculate_risk_score(findings)

        explanation = generate_explanation(
            findings,
            score_data["risk_score"]
        )

        scan = Scan(
            url=str(request.url),
            normalized_url=result["url"],
            risk_score=score_data["risk_score"],
            
            risk_level=score_data["risk_level"],
            scan_status=result["scan_status"]
        )

        db.add(scan)
        db.flush()

        for item in findings:
            db.add(Finding(
                scan_id=scan.id,
                check_name=item["check_name"],
                status=item["status"],
                severity=item["severity"],
                message=item["message"],
                evidence_json=json.dumps(item)
            ))

        db.commit()
        db.refresh(scan)

        return {
            "success": True,
            "scan_id": scan.id,
            "url": scan.url,
            "risk_score": scan.risk_score,
            "security_score": 100 - scan.risk_score,
            "risk_level": scan.risk_level,
            "scan_status": scan.scan_status,
            "findings": findings,
            "explanation": explanation
        }

    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="The scan could not be completed."
        )

@router.get("/")
def get_scan_history(db: Session = Depends(get_db)):
    scans = (
        db.query(Scan)
        .order_by(Scan.created_at.desc())
        .limit(100)
        .all()
    )

    return {
        "success": True,
        "total": len(scans),
        "scans": [
            {
                "id": scan.id,
                "url": scan.url,
                "risk_score": scan.risk_score,
                "security_score": 100 - scan.risk_score,
                "risk_level": scan.risk_level,
                "scan_status": scan.scan_status,
                "created_at": scan.created_at,
            }
            for scan in scans
        ]
    }


@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()

    if not scan:
        raise HTTPException(
            status_code=404,
            detail="Scan not found."
        )

    stored_findings = (
        db.query(Finding)
        .filter(Finding.scan_id == scan_id)
        .all()
    )

    findings = []

    for item in stored_findings:
        try:
            finding_data = json.loads(item.evidence_json)
            findings.append(finding_data)
        except (json.JSONDecodeError, TypeError):
            findings.append({
                "check_name": item.check_name,
                "status": item.status,
                "severity": item.severity,
                "message": item.message,
                "evidence": {},
                "data_integrity_warning": (
                    "Stored finding details could not be decoded."
                )
            })

    explanation = generate_explanation(
        findings,
        scan.risk_score
    )

    return {
        "success": True,
        "scan": {
            "id": scan.id,
            "url": scan.url,
            "normalized_url": scan.normalized_url,
            "risk_score": scan.risk_score,
            "security_score": 100 - scan.risk_score,
            "risk_level": scan.risk_level,
            "scan_status": scan.scan_status,
            "created_at": scan.created_at,
        },
        "findings": findings,
        "explanation": explanation
    }
