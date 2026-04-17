"""
Enhanced Malwise API Server with Explainability Endpoints.

This extends the original Malwise API with full explainability support:
- /analyze: Submits a file for analysis with full explanations
- /result: Gets the explainable analysis result
- /explain: Gets just the explanation for a previous analysis
- /health: Health check
"""

import shutil
import json
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

# Import explainable pipeline
import sys
sys.path.insert(0, str(Path(__file__).parent))
from explainable_malwise_pipeline import ExplainableMalwisePipeline

# Initialize FastAPI
app = FastAPI(
    title="Malwise Explainable API",
    description="Malware detection with interpretable explanations",
    version="1.0.0"
)

# Add CORS middleware to allow requests from frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize pipeline
try:
    pipeline = ExplainableMalwisePipeline()
    print("[API] ExplainableMalwisePipeline initialized successfully")
except Exception as e:
    print(f"[ERROR] Failed to initialize pipeline: {e}")
    pipeline = None

# Setup directories
UPLOAD_DIR = Path("server/uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

RESULTS_DIR = Path("server/results")
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# In-memory storage for results
ANALYSIS_RESULTS = {}
ANALYSIS_STATUS = {}


# ============================================================================
# HEALTH & INFO ENDPOINTS
# ============================================================================

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "Malwise Explainable API",
        "version": "1.0.0"
    }


@app.get("/info")
async def get_info():
    """Get API information."""
    return {
        "name": "Malwise Explainable Detection API",
        "description": "Malware detection with built-in explainability",
        "features": [
            "static_analysis",
            "dynamic_analysis",
            "hybrid_decision",
            "explainability",
            "risk_assessment",
        ],
        "endpoints": {
            "POST /analyze": "Submit a file for analysis with explanations",
            "GET /result/{analysis_id}": "Get complete analysis result with explanations",
            "GET /explain/{analysis_id}": "Get just the explanation for an analysis",
            "GET /status/{analysis_id}": "Check analysis status",
        }
    }


# ============================================================================
# ANALYSIS ENDPOINTS
# ============================================================================

@app.post("/analyze")
async def analyze_file(file: UploadFile = File(...), background_tasks: BackgroundTasks = None):
    """
    Submit a file for analysis with full explainability.
    
    Returns:
        {
            "analysis_id": "unique_id",
            "status": "processing",
            "file_name": "file.exe",
            "file_size": 12345,
            "message": "Analysis submitted. Results available at /result/{analysis_id}"
        }
    """
    
    if not pipeline:
        raise HTTPException(
            status_code=503,
            detail="Pipeline not initialized"
        )
    
    try:
        # Save uploaded file
        file_path = UPLOAD_DIR / file.filename
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        
        # Generate analysis ID
        import uuid
        analysis_id = str(uuid.uuid4())[:8]
        
        # Store metadata
        ANALYSIS_STATUS[analysis_id] = {
            "status": "processing",
            "file_name": file.filename,
            "file_path": str(file_path),
            "file_size": file_path.stat().st_size,
        }
        
        # Run analysis in background (optional - can also be synchronous)
        # For now, we'll run synchronously for faster feedback
        try:
            result = pipeline.analyze_file_with_explanations(str(file_path))
            ANALYSIS_RESULTS[analysis_id] = result
            ANALYSIS_STATUS[analysis_id]["status"] = "completed"
        except Exception as e:
            ANALYSIS_STATUS[analysis_id]["status"] = "failed"
            ANALYSIS_RESULTS[analysis_id] = {"error": str(e)}
        
        return {
            "analysis_id": analysis_id,
            "status": ANALYSIS_STATUS[analysis_id]["status"],
            "file_name": file.filename,
            "file_size": ANALYSIS_STATUS[analysis_id]["file_size"],
            "message": f"Analysis completed. Get results at /result/{analysis_id}",
        }
    
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={
                "error": str(e),
                "error_type": type(e).__name__,
            }
        )


@app.get("/result/{analysis_id}")
async def get_result(analysis_id: str):
    """
    Get complete analysis result with explanations.
    
    Returns:
        {
            "analysis_id": "...",
            "status": "completed",
            "detection_result": {...},
            "static_analysis": {...},
            "dynamic_analysis": {...},
            "unified_explanation": {...}
        }
    """
    
    if analysis_id not in ANALYSIS_RESULTS:
        raise HTTPException(
            status_code=404,
            detail=f"Analysis {analysis_id} not found"
        )
    
    result = ANALYSIS_RESULTS[analysis_id]
    status = ANALYSIS_STATUS.get(analysis_id, {}).get("status", "unknown")
    
    return {
        "analysis_id": analysis_id,
        "status": status,
        **result
    }


@app.get("/explain/{analysis_id}")
async def get_explanation(analysis_id: str):
    """
    Get just the unified explanation for an analysis.
    
    Returns:
        {
            "analysis_id": "...",
            "prediction": "malware|benign",
            "confidence": 0.85,
            "summary": "...",
            "top_factors": [...],
            "recommendations": [...],
            "risk_assessment": {...}
        }
    """
    
    if analysis_id not in ANALYSIS_RESULTS:
        raise HTTPException(
            status_code=404,
            detail=f"Analysis {analysis_id} not found"
        )
    
    result = ANALYSIS_RESULTS[analysis_id]
    unified = result.get("unified_explanation", {})
    
    return {
        "analysis_id": analysis_id,
        "prediction": unified.get("prediction"),
        "confidence": unified.get("confidence"),
        "summary": unified.get("summary"),
        "top_factors": unified.get("top_factors", []),
        "recommendations": unified.get("recommendations", []),
        "recommended_action": unified.get("recommendation_action"),
        "risk_assessment": unified.get("risk_assessment", {}),
    }


@app.get("/status/{analysis_id}")
async def get_status(analysis_id: str):
    """
    Check the status of an analysis.
    
    Returns:
        {
            "analysis_id": "...",
            "status": "processing|completed|failed",
            "file_name": "..."
        }
    """
    
    if analysis_id not in ANALYSIS_STATUS:
        raise HTTPException(
            status_code=404,
            detail=f"Analysis {analysis_id} not found"
        )
    
    status_info = ANALYSIS_STATUS[analysis_id]
    
    return {
        "analysis_id": analysis_id,
        "status": status_info.get("status"),
        "file_name": status_info.get("file_name"),
        "file_size": status_info.get("file_size"),
    }


# ============================================================================
# BATCH ENDPOINT
# ============================================================================

@app.post("/analyze-batch")
async def analyze_batch(files: list[UploadFile] = File(...)):
    """
    Analyze multiple files at once.
    
    Returns:
        {
            "batch_id": "...",
            "total_files": 3,
            "analyses": [
                {"analysis_id": "...", "file_name": "..."},
                ...
            ]
        }
    """
    
    import uuid
    batch_id = str(uuid.uuid4())[:8]
    analyses = []
    
    for file in files:
        try:
            file_path = UPLOAD_DIR / file.filename
            with open(file_path, "wb") as buffer:
                shutil.copyfileobj(file.file, buffer)
            
            analysis_id = str(uuid.uuid4())[:8]
            
            ANALYSIS_STATUS[analysis_id] = {
                "status": "processing",
                "file_name": file.filename,
                "file_path": str(file_path),
                "batch_id": batch_id,
            }
            
            try:
                result = pipeline.analyze_file_with_explanations(str(file_path))
                ANALYSIS_RESULTS[analysis_id] = result
                ANALYSIS_STATUS[analysis_id]["status"] = "completed"
            except Exception as e:
                ANALYSIS_STATUS[analysis_id]["status"] = "failed"
                ANALYSIS_RESULTS[analysis_id] = {"error": str(e)}
            
            analyses.append({
                "analysis_id": analysis_id,
                "file_name": file.filename,
                "status": ANALYSIS_STATUS[analysis_id]["status"],
            })
        
        except Exception as e:
            analyses.append({
                "file_name": file.filename,
                "error": str(e),
                "status": "failed",
            })
    
    return {
        "batch_id": batch_id,
        "total_files": len(files),
        "analyses": analyses,
    }


# ============================================================================
# STATISTICS & REPORTING
# ============================================================================

@app.get("/stats")
async def get_statistics():
    """Get API statistics."""
    total_analyses = len(ANALYSIS_RESULTS)
    
    malware_count = 0
    benign_count = 0
    
    for result in ANALYSIS_RESULTS.values():
        prediction = result.get("detection_result", {}).get("final_prediction")
        if prediction == "malware":
            malware_count += 1
        elif prediction == "benign":
            benign_count += 1
    
    return {
        "total_analyses": total_analyses,
        "malware_detected": malware_count,
        "benign_files": benign_count,
        "detection_rate": malware_count / total_analyses if total_analyses > 0 else 0,
    }


# ============================================================================
# RUN SERVER
# ============================================================================

if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        log_level="info"
    )
