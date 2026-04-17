import shutil
from pathlib import Path

from fastapi import FastAPI, UploadFile, File
from fastapi.responses import JSONResponse

from dynamic_analysis.dynamic_pipeline import DynamicPipeline
from models.dynamic_model.dynamic_runtime_shap import DynamicRuntimeShap

app = FastAPI(title="Malwise CAPE Server")

pipeline = DynamicPipeline()
dynamic_shap = DynamicRuntimeShap()

UPLOAD_DIR = Path("server/uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

TASK_STATUS = {}
TASK_RESULTS = {}


@app.get("/")
def home():
    return {"message": "Malwise CAPE Server Running"}


# ---------------------------------------------------------
# 1. Submit file to CAPE
# ---------------------------------------------------------
@app.post("/submit")
async def submit_file(file: UploadFile = File(...)):
    try:
        file_path = UPLOAD_DIR / file.filename
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        task_id = pipeline.submit_file_to_cape(str(file_path))
        TASK_STATUS[task_id] = "submitted"

        return {
            "task_id": task_id,
            "status": "submitted"
        }

    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={
                "error": str(e),
                "error_type": type(e).__name__
            }
        )


# ---------------------------------------------------------
# 2. Check status
# ---------------------------------------------------------
@app.get("/status/{task_id}")
def check_status(task_id: int):
    try:
        analysis_path = Path("/home/cape/CAPEv2/storage/analyses") / str(task_id)

        if analysis_path.exists() and (analysis_path / "analysis.log").exists():
            TASK_STATUS[task_id] = "completed"
            return {
                "task_id": task_id,
                "status": "completed"
            }

        return {
            "task_id": task_id,
            "status": "running"
        }

    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={
                "error": str(e),
                "error_type": type(e).__name__
            }
        )


# ---------------------------------------------------------
# 3. Get result
# ---------------------------------------------------------
@app.get("/result/{task_id}")
def get_result(task_id: int):
    try:
        if task_id in TASK_RESULTS:
            return TASK_RESULTS[task_id]

        analysis_path = pipeline.wait_for_analysis(task_id)

        result = pipeline.analyze_existing_analysis(
            analysis_path=str(analysis_path),
            sample_name=f"task_{task_id}"
        )

        dynamic_probability = float(result["dynamic_probability"])
        dynamic_prediction = int(result["dynamic_prediction"])
        dynamic_features_df = result["features"]

        top_features = dynamic_shap.explain(dynamic_features_df)

        response = {
            "task_id": task_id,
            "status": "completed",
            "dynamic_analysis": {
                "executed": True,
                "model": "RandomForest",
                "probability": dynamic_probability,
                "prediction": "malware" if dynamic_prediction == 1 else "benign",
                "analysis_path": result["analysis_path"],
                "top_features": top_features
            }
        }

        TASK_RESULTS[task_id] = response
        TASK_STATUS[task_id] = "completed"

        return response

    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={
                "error": str(e),
                "error_type": type(e).__name__
            }
        )