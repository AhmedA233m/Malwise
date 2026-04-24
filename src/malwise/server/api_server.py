from __future__ import annotations

import json
import shutil
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from malwise.core.final_pipeline import MalwisePipeline

# -------------------------------------------------------------------
# MODELS
# -------------------------------------------------------------------
class DeleteBatchRequest(BaseModel):
    analysis_ids: list[str]

# -------------------------------------------------------------------
# PATH SETUP
# -------------------------------------------------------------------
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent.parent.parent

UPLOAD_DIR = PROJECT_ROOT / "temp_uploads"
RESULTS_DIR = PROJECT_ROOT / "results"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# -------------------------------------------------------------------
# APP SETUP
# -------------------------------------------------------------------
app = FastAPI(
    title="Malwise API",
    description="Malwise hybrid malware detection API",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# -------------------------------------------------------------------
# IN-MEMORY STORAGE (No Persistence)
# -------------------------------------------------------------------
# Store results only in memory during the session
# Results are NOT saved to disk unless user manually exports them
ANALYSIS_RESULTS: dict[str, dict[str, Any]] = {}

print("[INFO] Results will be stored in memory only (no persistence to disk)")
print("[INFO] Results will be cleared when the server stops")
print("[INFO] Users can manually export results to save them")
        
        # Cleanup uploaded file
        for file in UPLOAD_DIR.glob(f"{analysis_id}_*"):
            try:
                file.unlink()
            except Exception:
                pass
    finally:
        conn.close()

# -------------------------------------------------------------------
# PIPELINE INIT
# -------------------------------------------------------------------
pipeline = MalwisePipeline()

# -------------------------------------------------------------------
# IN-MEMORY STORAGE (Kept for compatibility during analysis)
# -------------------------------------------------------------------
ANALYSIS_RESULTS: dict[str, dict[str, Any]] = {}
ANALYSIS_STATUS: dict[str, dict[str, Any]] = {}


# -------------------------------------------------------------------
# HELPERS
# -------------------------------------------------------------------
def _top_factors_from_explainability(explainability: dict[str, Any]) -> list[dict[str, Any]]:
    factors = []
    for item in explainability.get("top_features", []):
        factors.append(
            {
                "name": item.get("feature"),
                "value": item.get("value"),
                "impact": item.get("shap_value"),
                "reason": item.get("reason"),
            }
        )
    return factors


def _convert_pipeline_result(result: dict[str, Any], analysis_id: str) -> dict[str, Any]:
    final_decision = result.get("final_decision", {})
    static_analysis = result.get("static_analysis", {})
    dynamic_analysis = result.get("dynamic_analysis", {})
    explainability = result.get("explainability", {})
    file_metadata = result.get("file_metadata", {})

    converted = {
        "analysis_id": analysis_id,
        "status": "completed",
        "detection_result": {
            "final_prediction": final_decision.get("prediction"),
            "confidence": explainability.get("confidence", final_decision.get("risk_score")),
            "static_confidence": static_analysis.get("probability"),
            "dynamic_confidence": dynamic_analysis.get("probability"),
            "risk_level": final_decision.get("risk_level"),
            "decision_source": final_decision.get("decision_source"),
            "file_size": file_metadata.get("file_size"),
            "analysis_timestamp": result.get("timestamp"),
        },
        "static_analysis": static_analysis,
        "dynamic_analysis": dynamic_analysis,
        "unified_explanation": {
            "prediction": final_decision.get("prediction"),
            "confidence": explainability.get("confidence"),
            "summary": explainability.get("summary"),
            "top_factors": _top_factors_from_explainability(explainability),
            "recommendations": explainability.get("suggestions", []),
            "recommended_action": None,
            "risk_assessment": {
                "level": final_decision.get("risk_level"),
                "score": final_decision.get("risk_score"),
                "decision_source": final_decision.get("decision_source"),
            },
        },
        "raw_result": result,
    }
    return converted


# -------------------------------------------------------------------
# ROUTES
# -------------------------------------------------------------------
@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "Malwise API",
        "version": "1.0.0",
    }


@app.post("/analyze")
async def analyze_file(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Empty filename")

    analysis_id = str(uuid.uuid4())[:8]

    # Use absolute safe path
    safe_name = Path(file.filename).name
    saved_path = (UPLOAD_DIR / f"{analysis_id}_{safe_name}").resolve()

    ANALYSIS_STATUS[analysis_id] = {
        "status": "processing",
        "file_name": safe_name,
    }

    try:
        with open(saved_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        pipeline_result = pipeline.analyze_file(str(saved_path))
        converted_result = _convert_pipeline_result(pipeline_result, analysis_id)

        ANALYSIS_RESULTS[analysis_id] = converted_result
        ANALYSIS_STATUS[analysis_id] = {
            "status": "completed",
            "file_name": safe_name,
            "file_size": saved_path.stat().st_size,
        }
        
        # Store result in memory (not persisted to disk)
        # Results are kept in memory for the session only
        file_size = saved_path.stat().st_size

        return {
            "analysis_id": analysis_id,
            "status": "completed",
            "file_name": safe_name,
            "file_size": file_size,
            "message": f"Analysis completed. Get results at /result/{analysis_id}",
        }

    except Exception as e:
        ANALYSIS_STATUS[analysis_id] = {
            "status": "failed",
            "file_name": safe_name,
            "error": str(e),
        }
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/status/{analysis_id}")
async def get_status(analysis_id: str):
    if analysis_id not in ANALYSIS_STATUS:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")

    return {
        "analysis_id": analysis_id,
        **ANALYSIS_STATUS[analysis_id],
    }


@app.get("/result/{analysis_id}")
async def get_result(analysis_id: str):
    """Get analysis result from in-memory storage."""
    if analysis_id in ANALYSIS_RESULTS:
        return ANALYSIS_RESULTS[analysis_id]
    
    raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")


@app.get("/list-all")
async def list_all_analyses():
    """Get list of all analyses from in-memory storage (session only)."""
    analyses = []
    for analysis_id, result in ANALYSIS_RESULTS.items():
        detection_result = result.get("detection_result", {})
        analyses.append({
            "id": analysis_id,
            "file_name": detection_result.get("file_name", "Unknown"),
            "file_size": detection_result.get("file_size"),
            "analysis_timestamp": detection_result.get("analysis_timestamp"),
            "status": "completed",
            "prediction": detection_result.get("final_prediction"),
            "confidence": detection_result.get("confidence"),
            "risk_level": detection_result.get("risk_level"),
        })
    return {
        "total": len(analyses),
        "analyses": analyses
    }


@app.delete("/delete/{analysis_id}")
async def delete_analysis(analysis_id: str):
    """Delete analysis from in-memory storage."""
    if analysis_id not in ANALYSIS_RESULTS:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
    
    # Remove from in-memory storage
    ANALYSIS_RESULTS.pop(analysis_id, None)
    ANALYSIS_STATUS.pop(analysis_id, None)
    
    return {
        "status": "deleted",
        "analysis_id": analysis_id,
        "message": f"Analysis {analysis_id} deleted successfully (not saved)"
    }


@app.post("/delete-batch")
async def delete_batch(request: DeleteBatchRequest):
    """Delete multiple analyses from in-memory storage."""
    analysis_ids = request.analysis_ids
    deleted = []
    failed = []
    
    for analysis_id in analysis_ids:
        if analysis_id in ANALYSIS_RESULTS:
            ANALYSIS_RESULTS.pop(analysis_id, None)
            ANALYSIS_STATUS.pop(analysis_id, None)
            deleted.append(analysis_id)
        else:
            failed.append({"analysis_id": analysis_id, "error": "Not found"})
    
    return {
        "deleted": deleted,
        "failed": failed,
        "total_deleted": len(deleted)
    }


@app.get("/explain/{analysis_id}")
async def get_explanation(analysis_id: str):
    if analysis_id not in ANALYSIS_RESULTS:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")

    result = ANALYSIS_RESULTS[analysis_id]
    unified = result.get("unified_explanation", {})

    return {
        "analysis_id": analysis_id,
        "prediction": unified.get("prediction"),
        "confidence": unified.get("confidence"),
        "summary": unified.get("summary"),
        "top_factors": unified.get("top_factors", []),
        "recommendations": unified.get("recommendations", []),
        "recommended_action": unified.get("recommended_action"),
        "risk_assessment": unified.get("risk_assessment", {}),
    }


# -------------------------------------------------------------------
# RUN SERVER
# -------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "malwise.server.api_server:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
    )