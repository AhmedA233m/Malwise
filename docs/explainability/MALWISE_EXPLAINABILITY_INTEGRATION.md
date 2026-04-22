# Malwise + Explainability AI Integration Guide

## Overview

Your Malwise malware detection system now has **built-in explainability** that provides human-readable interpretations for every prediction. This integration allows security analysts to understand **why** a file was flagged as malware or benign, not just **that** it was flagged.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│               INPUT: PE File to Analyze                     │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
         ┌─────────────────────────────────────┐
         │      Static Analysis Pipeline       │
         │   - Feature Extraction              │
         │   - Model Prediction (prob: 0-1)    │
         │   - SHAP Feature Importance         │
         └────────────┬────────────────────────┘
                      │
                      ▼
    ┌────────────────────────────────────────────┐
    │  Malwise Explainability Bridge            │
    │  - Converts predictions to explanations    │
    │  - Maps features to security meanings     │
    │  - Generates risk assessments            │
    └────────────┬───────────────────────────────┘
                 │
          ┌──────┴──────┐
          │             │
          ▼             ▼
    ┌──────────┐  ┌──────────────────────┐
    │ Confident│  │     Uncertain?       │
    │ Decision?│  │  Run Dynamic Analysis│
    └────┬─────┘  └──────────┬───────────┘
         │                   │
         │ YES               │ NO
         │                  ▼
         │         ┌─────────────────────┐
         │         │  Dynamic Pipeline   │
         │         │  - CAPE Server      │
         │         │  - Behavior Analysis│
         │         │  - SHAP Values      │
         │         └──────────┬──────────┘
         │                    │
         │                    ▼
         │         ┌─────────────────────┐
         │         │  Explainability     │
         │         │  Bridge (Dynamic)   │
         │         └──────────┬──────────┘
         │                    │
         └────────┬───────────┘
                  │
                  ▼
    ┌─────────────────────────────────────┐
    │      UNIFIED EXPLANATION            │
    │  - Final Prediction & Confidence    │
    │  - Top Contributing Factors         │
    │  - Risk Assessment                  │
    │  - Security Recommendations         │
    │  - Actionable Suggestions          │
    └─────────────────────────────────────┘
                  │
                  ▼
    ┌─────────────────────────────────────┐
    │   OUTPUT: Explainable Result JSON   │
    │   - Machine-readable structure      │
    │   - API-ready format                │
    │   - UI-friendly data                │
    └─────────────────────────────────────┘
```

## Components

### 1. **malwise_explainability_bridge.py** (Core Bridge)
The main integration module that connects Malwise predictions with explainability.

**Key Class:** `MalwiseExplainabilityBridge`

**Main Methods:**
- `explain_malwise_result()`: Generates explanation for a single prediction
- `explain_final_decision()`: Creates final explanation from static ± dynamic analyses
- Feature enrichment, risk assessment, and suggestion generation

**Usage:**
```python
from malwise_explainability_bridge import explain_malwise_prediction

# Simple usage
explanation = explain_malwise_prediction(
    prediction="malware",
    probability=0.85,
    features_df=features,  # pandas DataFrame with 1 row
    model=trained_model,   # Optional: for SHAP values
)

print(f"Prediction: {explanation['prediction']}")
print(f"Risk Level: {explanation['risk_assessment']['level']}")
for suggestion in explanation['suggestions']:
    print(f"  - {suggestion}")
```

### 2. **explainable_malwise_pipeline.py** (Full Pipeline)
An end-to-end pipeline that wraps Malwise and automatically adds explanations at every step.

**Key Class:** `ExplainableMalwisePipeline`

**Main Method:**
- `analyze_file_with_explanations()`: Complete analysis with built-in explanations

**Usage:**
```python
from explainable_malwise_pipeline import analyze_file_with_explanations

# Analyze a file with full explanations
result = analyze_file_with_explanations("path/to/file.exe")

# Access results
print(f"Verdict: {result['detection_result']['final_prediction']}")
print(f"Confidence: {result['detection_result']['final_confidence']:.1%}")
print(f"Summary: {result['unified_explanation']['summary']}")
```

### 3. **explainable_api_server.py** (REST API)
FastAPI server that exposes the entire analysis pipeline through REST endpoints.

**Endpoints:**
- `POST /analyze` - Submit file for analysis
- `GET /result/{analysis_id}` - Get complete result with explanations
- `GET /explain/{analysis_id}` - Get just the explanation
- `GET /status/{analysis_id}` - Check analysis status
- `POST /analyze-batch` - Analyze multiple files
- `GET /stats` - Get API statistics

**Running the Server:**
```bash
cd d:\fyp
python explainable_api_server.py
```

Server runs on `http://localhost:8000`

## Integration Workflows

### Workflow 1: Python Script Integration

**Analyze a single file and print explanation:**

```python
from explainable_malwise_pipeline import analyze_file_with_explanations
import json

# Analyze file
result = analyze_file_with_explanations("path/to/suspicious_file.exe")

# Pretty print results
print(json.dumps(result, indent=2, default=str))

# Access specific components
detection = result['detection_result']
explanation = result['unified_explanation']

if detection['final_prediction'] == 'malware':
    print(f"ALERT: Detected as MALWARE with {detection['final_confidence']:.1%} confidence")
    print(f"Risk Level: {detection['risk_level']}")
    print("\nTop Risk Factors:")
    for factor in explanation['top_factors'][:3]:
        print(f"  - {factor['feature']}: {factor['reason']}")
    print("\nRecommendations:")
    for rec in explanation['recommendations']:
        print(f"  {rec}")
```

### Workflow 2: REST API Usage

**Submit a file via REST API:**

```bash
# Upload and analyze
curl -X POST "http://localhost:8000/analyze" \
  -F "file=@suspicious_file.exe"

# Response:
# {
#   "analysis_id": "a1b2c3d4",
#   "status": "completed",
#   "file_name": "suspicious_file.exe",
#   "message": "Analysis completed. Get results at /result/a1b2c3d4"
# }

# Get results
curl "http://localhost:8000/result/a1b2c3d4" | python -m json.tool

# Get just explanation
curl "http://localhost:8000/explain/a1b2c3d4" | python -m json.tool
```

### Workflow 3: Python Integration with Models

**Analyze file with SHAP explanations:**

```python
from explainable_malwise_pipeline import ExplainableMalwisePipeline
from models.static_model.static_predict import StaticPredictor

# Initialize
pipeline = ExplainableMalwisePipeline()

# Analyze (includes SHAP-based feature importance)
result = pipeline.analyze_file_with_explanations("file.exe")

# Result includes SHAP values for each feature
static_analysis = result['static_analysis']
print("Top Contributing Features (with SHAP values):")
for feature in static_analysis['top_features']:
    print(f"  {feature['feature']}: {feature['shap_value']:.4f} impact")
```

## Output Structure

The unified explanation output contains:

```json
{
  "prediction": "malware",
  "confidence": 0.85,
  "analysis_type": "static",
  "risk_assessment": {
    "level": "HIGH",
    "score": 0.85,
    "suspicious_indicators": 3,
    "total_factors": 5
  },
  "top_features": [
    {
      "feature": "suspicious_api_count",
      "value": 7.0,
      "shap_value": 0.42,
      "reason": "A high number of suspicious API imports may indicate...",
      "is_suspicious": true
    }
  ],
  "feature_explanations": [
    "1. **suspicious_api_count** (value: 7.0000): A high number of suspicious API imports..."
  ],
  "summary": "This file is classified as MALWARE with high confidence...",
  "suggestions": [
    "⚠️ HIGH RISK: Strongly recommended to quarantine this file.",
    "⚠️ HIGH RISK: Review with security team before taking any action.",
    "🔍 This file attempts to use suspicious system APIs..."
  ],
  "recommendation": "QUARANTINE"
}
```

## Feature Mapping

The system maps technical PE features to security meanings:

| Feature | Security Meaning |
|---------|------------------|
| `entropy` | Packing, obfuscation, or compression |
| `suspicious_api_count` | Malicious API usage patterns |
| `rwx_sections` | Code injection or shellcode execution |
| `entry_point_anomaly` | PE header tampering or custom loaders |
| `imports_createprocess` | Process spawning for payload delivery |
| `imports_writeprocessmemory` | Memory injection into other processes |
| `powershell_indicators` | PowerShell-based attacks, lateral movement |
| `cmd_indicators` | Command-line based system manipulation |

See `feature_reason_mapper.py` for the complete mapping.

## Risk Levels and Recommendations

### Risk Levels
- **MINIMAL**: probability ≤ 0.15 (benign)
- **LOW**: probability 0.15-0.30
- **MEDIUM**: probability 0.30-0.60
- **HIGH**: probability 0.60-0.85
- **CRITICAL**: probability ≥ 0.85

### Recommendations
- **ALLOW**: Safe to execute
- **ALLOW_WITH_MONITORING**: Likely safe, but monitor
- **MONITOR**: Uncertain, needs observation
- **QUARANTINE**: High confidence malware
- **BLOCK_EXECUTE**: Critical threat, block immediately

## Advanced Usage

### Custom Feature Explanations

```python
from feature_reason_mapper import get_feature_reason, FEATURE_REASON_MAP

# Get explanation for a feature
reason = get_feature_reason("entropy")
print(reason)

# Add custom features (edit feature_reason_mapper.py)
FEATURE_REASON_MAP["custom_feature"] = "Custom security explanation..."
```

### Batch Analysis

```python
import os
from pathlib import Path
from explainable_malwise_pipeline import ExplainableMalwisePipeline

pipeline = ExplainableMalwisePipeline()
files_dir = "path/to/suspicious/files"

results = []
for file in Path(files_dir).glob("*.exe"):
    result = pipeline.analyze_file_with_explanations(str(file))
    results.append(result)
    
    # Export to JSON
    with open(f"results/{file.stem}_analysis.json", "w") as f:
        import json
        json.dump(result, f, indent=2, default=str)
```

### Dynamic Analysis Explanation

When the file analysis is uncertain after static analysis, the system runs CAPE dynamic analysis:

```python
result = pipeline.analyze_file_with_explanations("uncertain_file.exe")

if result['dynamic_analysis']['executed']:
    print("Dynamic analysis was performed:")
    print(f"  Result: {result['dynamic_analysis']['prediction']}")
    print(f"  Confidence: {result['dynamic_analysis']['confidence']:.1%}")
    
    dynamic_exp = result['dynamic_analysis']['explanation']
    print(f"  Summary: {dynamic_exp['summary']}")
```

## Integration Points with Malwise

### 1. Static Analysis Point
```python
# In explainable_malwise_pipeline.py, line ~80
static_explanation = self.explainability_bridge.explain_malwise_result(
    prediction=static_label,
    probability=static_probability,
    features_df=static_features_df,
    model=self.static_pipeline.model,
    analysis_type="static"
)
```

### 2. Dynamic Analysis Point
```python
# In explainable_malwise_pipeline.py, line ~130
dynamic_explanation = self.explainability_bridge.explain_malwise_result(
    prediction=dynamic_label,
    probability=dynamic_probability,
    features_df=features_df,
    analysis_type="dynamic"
)
```

### 3. Decision Engine Integration
The decision engine from Malwise is wrapped and explanations are generated based on its decisions.

## Testing the Integration

### Test 1: Single File Analysis

```bash
cd d:\fyp
python -c "
from explainable_malwise_pipeline import analyze_file_with_explanations
result = analyze_file_with_explanations('Malwise-main/Malwise-main/data/processed/sample.exe')
import json
print(json.dumps(result, indent=2, default=str))
"
```

### Test 2: API Server

```bash
cd d:\fyp

# Terminal 1: Start server
python explainable_api_server.py

# Terminal 2: Test endpoint
curl -X POST "http://localhost:8000/analyze" \
  -F "file=@test_file.exe"
```

### Test 3: Bridge Only

```bash
python -c "
from malwise_explainability_bridge import explain_malwise_prediction
import pandas as pd

# Create dummy features
features = pd.DataFrame({
    'entropy': [7.2],
    'suspicious_api_count': [5],
    'rwx_sections': [1]
})

explanation = explain_malwise_prediction(
    prediction='malware',
    probability=0.85,
    features_df=features
)
print(explanation['summary'])
"
```

## Troubleshooting

### Issue: SHAP values not computed
**Solution:** The bridge falls back to simple feature ranking. Ensure the model is passed to `explain_malwise_result()`.

### Issue: Dynamic analysis skipped
**Solution:** This is expected if static analysis is confident. Check `result['dynamic_analysis']['reason']`.

### Issue: API server not responsive
**Solution:** Ensure `explainable_malwise_pipeline.py` is in the Python path and all dependencies are installed.

## Next Steps

1. **Test the bridge** with sample files from the Malwise dataset
2. **Deploy the API** on a server for team access
3. **Create a UI** to visualize explanations (integrate with Chart.js, D3.js, etc.)
4. **Add webhooks** for automated alerts when malware is detected
5. **Export reports** in multiple formats (JSON, HTML, PDF)

## Dependencies

Ensure these are installed:
```bash
pip install pandas numpy scikit-learn xgboost shap fastapi uvicorn
```

## Contact & Support

For integration issues or questions:
1. Check the `INTEGRATION_GUIDE.md` for detailed documentation
2. Review sample outputs in `EXAMPLE_OUTPUT.md`
3. Test with `test_with_dummy_data.py` for verification
