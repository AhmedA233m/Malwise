from __future__ import annotations

import json
import shutil
import uuid
import threading
import traceback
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

UPLOAD_DIR   = PROJECT_ROOT / "temp_uploads"
RESULTS_DIR  = PROJECT_ROOT / "results"
CACHE_DIR    = PROJECT_ROOT / "cache"

# Persistent storage files
RESULTS_STORE_PATH = CACHE_DIR / "analysis_results.json"
STATUS_STORE_PATH  = CACHE_DIR / "analysis_status.json"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)


# -------------------------------------------------------------------
# PERSISTENT STORAGE HELPERS
# -------------------------------------------------------------------
_store_lock = threading.Lock()


def _load_store(path: Path) -> dict:
    """Load a JSON store from disk. Returns empty dict on failure."""
    if path.exists():
        try:
            with open(path) as f:
                return json.load(f)
        except Exception as e:
            print(f"[WARN] Could not load store {path.name}: {e}")
    return {}


def _save_store(path: Path, data: dict):
    """Persist a JSON store to disk. Thread-safe."""
    with _store_lock:
        try:
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            with open(tmp, "w") as f:
                json.dump(data, f, indent=2, default=str)
            tmp.replace(path)
        except Exception as e:
            print(f"[WARN] Could not save store {path.name}: {e}")


# Load existing results on startup
ANALYSIS_RESULTS: dict[str, dict[str, Any]] = _load_store(RESULTS_STORE_PATH)
ANALYSIS_STATUS:  dict[str, dict[str, Any]] = _load_store(STATUS_STORE_PATH)

print(f"[INFO] Loaded {len(ANALYSIS_RESULTS)} cached results from disk")
print(f"[INFO] Loaded {len(ANALYSIS_STATUS)} status records from disk")


def _persist_results():
    """Save both stores to disk."""
    _save_store(RESULTS_STORE_PATH, ANALYSIS_RESULTS)
    _save_store(STATUS_STORE_PATH,  ANALYSIS_STATUS)


# -------------------------------------------------------------------
# APP SETUP
# -------------------------------------------------------------------
app = FastAPI(
    title="Malwise API",
    description="Malwise hybrid malware detection API",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# -------------------------------------------------------------------
# PIPELINE INIT
# -------------------------------------------------------------------
pipeline = MalwisePipeline()


# -------------------------------------------------------------------
# HELPERS
# -------------------------------------------------------------------
def _top_factors_from_explainability(
    explainability: dict[str, Any],
) -> list[dict[str, Any]]:
    return [
        {
            "name":   item.get("feature"),
            "value":  item.get("value"),
            "impact": item.get("shap_value"),
            "reason": item.get("reason"),
        }
        for item in explainability.get("top_features", [])
    ]


def _convert_pipeline_result(
    result: dict[str, Any], analysis_id: str
) -> dict[str, Any]:
    final_decision   = result.get("final_decision", {})
    static_analysis  = result.get("static_analysis", {})
    dynamic_analysis = result.get("dynamic_analysis", {})
    evasion_analysis = result.get("evasion_analysis", {})
    explainability   = result.get("explainability", {})
    file_metadata    = result.get("file_metadata", {})

    return {
        "analysis_id": analysis_id,
        "status": "completed",
        "detection_result": {
            "final_prediction":   final_decision.get("prediction"),
            "confidence":         explainability.get(
                                    "confidence",
                                    final_decision.get("risk_score"),
                                  ),
            "static_confidence":  static_analysis.get("probability"),
            "dynamic_confidence": dynamic_analysis.get("probability"),
            "evasion_probability":evasion_analysis.get("probability"),
            "fused_probability":  final_decision.get("fused_probability"),
            "risk_level":         final_decision.get("risk_level"),
            "decision_source":    final_decision.get("decision_source"),
            "file_name":          file_metadata.get("file_name"),
            "file_size":          file_metadata.get("file_size"),
            "analysis_timestamp": result.get("timestamp"),
        },
        "static_analysis":  static_analysis,
        "dynamic_analysis": dynamic_analysis,
        "evasion_analysis": evasion_analysis,
        "unified_explanation": {
            "prediction":         final_decision.get("prediction"),
            "confidence":         explainability.get("confidence"),
            "summary":            explainability.get("summary"),
            "top_factors":        _top_factors_from_explainability(explainability),
            "recommendations":    explainability.get("suggestions", []),
            "recommended_action": None,
            "risk_assessment": {
                "level":           final_decision.get("risk_level"),
                "score":           final_decision.get("risk_score"),
                "fused_score":     final_decision.get("fused_probability"),
                "decision_source": final_decision.get("decision_source"),
                "reason":          final_decision.get("reason"),
            },
            # Evasion warning — surfaces sandbox evasion without changing verdict
            "evasion_warning":     final_decision.get("evasion_warning", False),
            "evasion_warning_msg": final_decision.get("evasion_warning_msg"),
        },
        "raw_result": result,
    }


def _update_status(analysis_id: str, **kwargs):
    current = ANALYSIS_STATUS.get(analysis_id, {})
    current.update(kwargs)
    ANALYSIS_STATUS[analysis_id] = current
    _persist_results()


def _run_analysis_background(
    analysis_id: str,
    saved_path: Path,
    safe_name: str,
    file_size: int,
):
    try:
        print("\n====================================")
        print("Starting Background Malware Analysis")
        print(f"File        : {saved_path}")
        print(f"Analysis ID : {analysis_id}")
        print("====================================\n")

        _update_status(
            analysis_id,
            status="running",
            stage="pipeline_started",
            message="Malware analysis pipeline started",
            progress=20,
            started_at=datetime.now().isoformat(),
        )

        pipeline_result = pipeline.analyze_file(str(saved_path))

        _update_status(
            analysis_id,
            status="running",
            stage="generating_report",
            message="Generating final report",
            progress=90,
        )

        converted_result = _convert_pipeline_result(pipeline_result, analysis_id)

        # Check if dynamic analysis was served from cache
        dynamic_cached = (
            pipeline_result.get("dynamic_analysis", {}).get("cached", False)
        )
        if dynamic_cached:
            print(f"[INFO] Dynamic result for {analysis_id} served from cache")
            converted_result["detection_result"]["cache_hit"] = True

        ANALYSIS_RESULTS[analysis_id] = converted_result

        ANALYSIS_STATUS[analysis_id] = {
            "status":       "completed",
            "stage":        "completed",
            "file_name":    safe_name,
            "file_size":    file_size,
            "message":      "Analysis completed successfully",
            "progress":     100,
            "completed_at": datetime.now().isoformat(),
            "cache_hit":    dynamic_cached,
        }

        _persist_results()
        print(f"[INFO] Analysis completed and persisted: {analysis_id}")

    except Exception as e:
        error_text     = str(e)
        traceback_text = traceback.format_exc()

        print(f"[ERROR] Analysis failed for {analysis_id}: {error_text}")
        print(traceback_text)

        ANALYSIS_STATUS[analysis_id] = {
            "status":    "failed",
            "stage":     "failed",
            "file_name": safe_name,
            "file_size": file_size,
            "error":     error_text,
            "traceback": traceback_text,
            "message":   "Analysis failed",
            "progress":  0,
            "failed_at": datetime.now().isoformat(),
        }
        _persist_results()

    finally:
        try:
            if saved_path.exists():
                saved_path.unlink()
                print(f"[INFO] Cleaned uploaded file: {saved_path}")
        except Exception as cleanup_error:
            print(f"[WARN] Could not delete uploaded file: {cleanup_error}")


# -------------------------------------------------------------------
# ROUTES
# -------------------------------------------------------------------
@app.get("/health")
async def health_check():
    return {
        "status":          "healthy",
        "service":         "Malwise API",
        "version":         "2.0.0",
        "total_analyses":  len(ANALYSIS_STATUS),
        "cache_dir":       str(CACHE_DIR),
    }


@app.post("/analyze")
async def analyze_file(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Empty filename")

    analysis_id = str(uuid.uuid4())[:8]
    safe_name   = Path(file.filename).name
    saved_path  = (UPLOAD_DIR / f"{analysis_id}_{safe_name}").resolve()

    try:
        with open(saved_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        file_size = saved_path.stat().st_size

        ANALYSIS_STATUS[analysis_id] = {
            "status":      "queued",
            "stage":       "uploaded",
            "file_name":   safe_name,
            "file_size":   file_size,
            "message":     "File uploaded successfully. Analysis queued.",
            "progress":    10,
            "queued_at":   datetime.now().isoformat(),
        }
        _persist_results()

        worker = threading.Thread(
            target=_run_analysis_background,
            args=(analysis_id, saved_path, safe_name, file_size),
            daemon=True,
        )
        worker.start()

        return {
            "analysis_id": analysis_id,
            "status":      "queued",
            "file_name":   safe_name,
            "file_size":   file_size,
            "message":     f"Analysis started. Check status at /status/{analysis_id}",
        }

    except Exception as e:
        try:
            if saved_path.exists():
                saved_path.unlink()
        except Exception:
            pass

        ANALYSIS_STATUS[analysis_id] = {
            "status":    "failed",
            "stage":     "upload_failed",
            "file_name": safe_name,
            "error":     str(e),
            "message":   "File upload or analysis start failed",
            "progress":  0,
        }
        _persist_results()
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/status/{analysis_id}")
async def get_status(analysis_id: str):
    if analysis_id not in ANALYSIS_STATUS:
        raise HTTPException(
            status_code=404,
            detail=f"Analysis {analysis_id} not found",
        )
    return {"analysis_id": analysis_id, **ANALYSIS_STATUS[analysis_id]}


@app.get("/result/{analysis_id}")
async def get_result(analysis_id: str):
    if analysis_id in ANALYSIS_RESULTS:
        return ANALYSIS_RESULTS[analysis_id]

    if analysis_id in ANALYSIS_STATUS:
        status = ANALYSIS_STATUS[analysis_id].get("status")

        if status in ["queued", "running", "processing"]:
            raise HTTPException(
                status_code=202,
                detail=f"Analysis {analysis_id} is still running",
            )
        if status == "failed":
            raise HTTPException(
                status_code=500,
                detail=ANALYSIS_STATUS[analysis_id].get(
                    "error", f"Analysis {analysis_id} failed"
                ),
            )

    raise HTTPException(
        status_code=404,
        detail=f"Analysis {analysis_id} not found",
    )


@app.get("/list-all")
async def list_all_analyses():
    analyses = []
    for analysis_id, status_data in ANALYSIS_STATUS.items():
        result           = ANALYSIS_RESULTS.get(analysis_id, {})
        detection_result = result.get("detection_result", {})

        analyses.append({
            "id":                 analysis_id,
            "file_name":          status_data.get("file_name",
                                    detection_result.get("file_name", "Unknown")),
            "file_size":          status_data.get("file_size",
                                    detection_result.get("file_size")),
            "analysis_timestamp": detection_result.get("analysis_timestamp"),
            "queued_at":          status_data.get("queued_at"),
            "completed_at":       status_data.get("completed_at"),
            "status":             status_data.get("status"),
            "stage":              status_data.get("stage"),
            "message":            status_data.get("message"),
            "progress":           status_data.get("progress", 0),
            "prediction":         detection_result.get("final_prediction"),
            "confidence":         detection_result.get("confidence"),
            "fused_probability":  detection_result.get("fused_probability"),
            "risk_level":         detection_result.get("risk_level"),
            "decision_source":    detection_result.get("decision_source"),
            "cache_hit":          status_data.get("cache_hit", False),
        })

    # Sort by queued_at descending (most recent first)
    analyses.sort(
        key=lambda x: x.get("queued_at") or "",
        reverse=True
    )

    return {"total": len(analyses), "analyses": analyses}


@app.delete("/delete/{analysis_id}")
async def delete_analysis(analysis_id: str):
    if analysis_id not in ANALYSIS_STATUS and analysis_id not in ANALYSIS_RESULTS:
        raise HTTPException(
            status_code=404,
            detail=f"Analysis {analysis_id} not found",
        )

    ANALYSIS_RESULTS.pop(analysis_id, None)
    ANALYSIS_STATUS.pop(analysis_id, None)
    _persist_results()

    return {
        "status":      "deleted",
        "analysis_id": analysis_id,
        "message":     f"Analysis {analysis_id} deleted successfully",
    }


@app.post("/delete-batch")
async def delete_batch(request: DeleteBatchRequest):
    deleted = []
    failed  = []

    for analysis_id in request.analysis_ids:
        if analysis_id in ANALYSIS_RESULTS or analysis_id in ANALYSIS_STATUS:
            ANALYSIS_RESULTS.pop(analysis_id, None)
            ANALYSIS_STATUS.pop(analysis_id, None)
            deleted.append(analysis_id)
        else:
            failed.append({"analysis_id": analysis_id, "error": "Not found"})

    _persist_results()

    return {
        "deleted":       deleted,
        "failed":        failed,
        "total_deleted": len(deleted),
    }


@app.get("/explain/{analysis_id}")
async def get_explanation(analysis_id: str):
    if analysis_id not in ANALYSIS_RESULTS:
        raise HTTPException(
            status_code=404,
            detail=f"Analysis {analysis_id} not found",
        )

    result  = ANALYSIS_RESULTS[analysis_id]
    unified = result.get("unified_explanation", {})

    return {
        "analysis_id":        analysis_id,
        "prediction":         unified.get("prediction"),
        "confidence":         unified.get("confidence"),
        "summary":            unified.get("summary"),
        "top_factors":        unified.get("top_factors", []),
        "recommendations":    unified.get("recommendations", []),
        "recommended_action": unified.get("recommended_action"),
        "risk_assessment":    unified.get("risk_assessment", {}),
    }


@app.get("/cache/stats")
async def cache_stats():
    """Return statistics about the dynamic analysis cache."""
    from malwise.dynamic_analysis.dynamic_pipeline import (
        DYNAMIC_CACHE_PATH, _load_cache
    )
    cache = _load_cache()
    return {
        "total_cached_files": len(cache),
        "cache_path":         str(DYNAMIC_CACHE_PATH),
        "results_persisted":  len(ANALYSIS_RESULTS),
        "status_persisted":   len(ANALYSIS_STATUS),
    }


@app.delete("/cache/clear")
async def clear_dynamic_cache():
    """Clear the dynamic analysis file hash cache."""
    from malwise.dynamic_analysis.dynamic_pipeline import DYNAMIC_CACHE_PATH
    if DYNAMIC_CACHE_PATH.exists():
        DYNAMIC_CACHE_PATH.unlink()
    return {"status": "cleared", "message": "Dynamic cache cleared successfully"}


# -------------------------------------------------------------------
# RUN SERVER
# -------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "malwise.server.api_server:app",
        host="0.0.0.0",
        port=8000,
        reload=False,
    )