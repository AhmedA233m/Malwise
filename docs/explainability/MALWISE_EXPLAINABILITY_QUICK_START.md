# Malwise + Explainability AI Integration - Quick Start

## What This Is

You now have a **unified malware detection system with built-in explanation**. Your Malwise detection system can now tell you:

✅ **What it detected** (malware/benign)  
✅ **How confident** it is  
✅ **Why it made that decision** (specific contributing factors)  
✅ **What to do** (actionable recommendations)  

## Quick Start (5 minutes)

### Option 1: Python Script (Simplest)

```python
from explainable_malwise_pipeline import analyze_file_with_explanations

# Analyze a PE file
result = analyze_file_with_explanations("path/to/file.exe")

# Print the result
import json
print(json.dumps(result, indent=2, default=str))
```

### Option 2: REST API (For Integration)

```bash
# Start API server (Terminal 1)
cd d:\fyp
python explainable_api_server.py

# Submit file (Terminal 2)
curl -X POST "http://localhost:8000/analyze" -F "file=@test.exe"

# Get results
curl "http://localhost:8000/result/ANALYSIS_ID"
```

### Option 3: Bridge Only (Lightweight)

```python
from malwise_explainability_bridge import explain_malwise_prediction
import pandas as pd

# Your prediction and features from Malwise
features = pd.DataFrame({...})  # 1 row of features

explanation = explain_malwise_prediction(
    prediction="malware",
    probability=0.85,
    features_df=features
)

print(f"Risk Level: {explanation['risk_assessment']['level']}")
for rec in explanation['suggestions']:
    print(f"  - {rec}")
```

## Files Included

| File | Purpose |
|------|---------|
| `malwise_explainability_bridge.py` | Core bridge connecting Malwise to explainability |
| `explainable_malwise_pipeline.py` | Full end-to-end pipeline with explanations |
| `explainable_api_server.py` | REST API server for remote access |
| `test_malwise_explainability_integration.py` | Test suite to verify everything works |
| `MALWISE_EXPLAINABILITY_INTEGRATION.md` | Detailed documentation |
| `MALWISE_EXPLAINABILITY_QUICK_START.md` | This file |

## How It Works

```
PE File
   ↓
[Static Analysis] → Prediction + Features + SHAP Values
   ↓
[Explainability Bridge] → Enriched Explanation
   ├─ Feature meanings
   ├─ Risk assessment
   ├─ Recommendations
   └─ Actionable suggestions
   ↓
[Decision Engine] → Confident? → Final Result
   └─ If uncertain → [Dynamic Analysis] → Hybrid Decision
```

## Example Output

```json
{
  "prediction": "malware",
  "confidence": 0.85,
  "risk_assessment": {
    "level": "HIGH",
    "score": 0.85,
    "suspicious_indicators": 3,
    "total_factors": 5
  },
  "top_features": [
    {
      "feature": "suspicious_api_count",
      "value": 7,
      "reason": "High number of suspicious API imports may indicate malicious capabilities..."
    }
  ],
  "summary": "This file is classified as MALWARE with high confidence...",
  "recommendations": [
    "⚠️ HIGH RISK: Strongly recommended to quarantine this file.",
    "🔍 This file attempts to use suspicious system APIs..."
  ],
  "recommendation": "QUARANTINE"
}
```

## Key Features

### 🔍 Automatic Explanations
Every prediction automatically gets:
- Top contributing features
- Security context for each feature
- Risk assessment
- Actionable suggestions

### 🎯 Smart Risk Assessment
- **MINIMAL/LOW**: Safe files
- **MEDIUM**: Borderline - monitor
- **HIGH**: Suspicious - quarantine
- **CRITICAL**: Clear threat - block

### 🔗 Tight Malwise Integration
- Works seamlessly with Malwise static analysis
- Supports CAPE dynamic analysis
- Hybrid decision making with explanations
- SHAP-based feature importance

### 🌐 Multiple Access Patterns
- Direct Python API
- REST endpoints
- Batch processing
- JSON export

### 📊 Detailed Reports
- JSON structured output
- Human-readable summaries
- Actionable recommendations
- Risk scoring

## Testing

Run the test suite to verify everything works:

```bash
python test_malwise_explainability_integration.py
```

This will run 7 tests demonstrating:
1. Bridge with dummy data
2. Benign file detection
3. Uncertain cases (dynamic analysis trigger)
4. Batch analysis
5. JSON output format
6. Full pipeline integration
7. API endpoints

## Common Tasks

### Task 1: Explain a Single Prediction

```python
from malwise_explainability_bridge import explain_malwise_prediction

# From Malwise prediction
explanation = explain_malwise_prediction(
    prediction=malwise_label,
    probability=malwise_confidence,
    features_df=malwise_features,
    model=malwise_model  # Optional, for SHAP values
)

print(f"Why: {explanation['summary']}")
print(f"What to do: {explanation['recommendations']}")
```

### Task 2: Analyze Multiple Files

```python
from pathlib import Path
from explainable_malwise_pipeline import analyze_file_with_explanations
import json

files = Path("suspicious_files").glob("*.exe")
results = []

for file in files:
    result = analyze_file_with_explanations(str(file))
    results.append(result)
    
    # Save individual result
    with open(f"results/{file.stem}.json", "w") as f:
        json.dump(result, f, indent=2, default=str)

# Summary report
malware_count = sum(1 for r in results if r["detection_result"]["final_prediction"] == "malware")
print(f"Detected {malware_count}/{len(results)} malware samples")
```

### Task 3: Deploy as Web Service

```bash
# Start API server
python explainable_api_server.py

# Now available at http://localhost:8000 with:
# - POST /analyze
# - GET /result/{id}
# - GET /explain/{id}
# - GET /status/{id}
# - POST /analyze-batch
# - GET /stats
```

### Task 4: Custom Feature Explanations

```python
from feature_reason_mapper import FEATURE_REASON_MAP

# Add custom feature
FEATURE_REASON_MAP["my_custom_feature"] = "This feature indicates XYZ..."

# Now it will be explained in all results
```

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────┐
│  USER APPLICATION (Your Tool / UI / Automation)             │
└────────────────────────────┬────────────────────────────────┘
                             │
                ┌────────────┴────────────┐
                │                         │
                ▼                         ▼
         ┌─────────────────┐      ┌─────────────────┐
         │  Python API     │      │   REST API      │
         │  Direct Call    │      │   HTTP/JSON     │
         └────────┬────────┘      └────────┬────────┘
                  │                        │
                  └────────────┬───────────┘
                               │
                               ▼
                 ┌─────────────────────────────┐
                 │ ExplainableMalwisePipeline  │
                 │ (orchestrator)              │
                 └──────────────┬──────────────┘
                                │
                ┌───────────────┬┴──────────────┐
                │               │               │
                ▼               ▼               ▼
        ┌──────────────┐  ┌──────────────┐  ┌──────────────┐
        │   Malwise    │  │ Malwise      │  │Explainability│
        │   Static     │  │ Dynamic      │  │ Bridge       │
        │   Analysis   │  │ Analysis     │  │              │
        └──────┬───────┘  └──────┬───────┘  └──────────────┘
               │                 │
               ▼                 ▼
        ┌──────────────────────────────┐
        │  Structured Explanation      │
        │  - Prediction                │
        │  - Confidence                │
        │  - Top Factors               │
        │  - Risk Level                │
        │  - Recommendations           │
        └──────────────────────────────┘
```

## Integration Checklist

- [x] **Bridge Module** - `malwise_explainability_bridge.py`
  - Converts predictions to explanations
  - Maps features to security meanings
  - Generates recommendations

- [x] **Full Pipeline** - `explainable_malwise_pipeline.py`
  - Wraps Malwise completely
  - Auto-generates explanations
  - Handles static + dynamic

- [x] **API Server** - `explainable_api_server.py`
  - REST endpoints
  - File upload & analysis
  - JSON results

- [x] **Test Suite** - `test_malwise_explainability_integration.py`
  - Validates all components
  - Shows usage examples
  - Demonstrates outputs

- [x] **Documentation**
  - Integration guide
  - API reference
  - Code examples
  - Architecture docs

## Next Steps

1. **Try it out:**
   ```bash
   python test_malwise_explainability_integration.py
   ```

2. **Test with your data:**
   ```python
   from explainable_malwise_pipeline import analyze_file_with_explanations
   result = analyze_file_with_explanations("your_file.exe")
   ```

3. **Deploy API:**
   ```bash
   python explainable_api_server.py
   ```

4. **Integrate with your tools:**
   - Build UI wrapper
   - Create automated alerts
   - Export to SIEM
   - Generate reports

## Features at a Glance

| Feature | Bridge | Pipeline | API |
|---------|--------|----------|-----|
| Single file explanation | ✅ | ✅ | ✅ |
| Batch analysis | ❌ | ✅ | ✅ |
| CAPE dynamic | ❌ | ✅ | ✅ |
| SHAP values | ✅* | ✅* | ✅* |
| REST access | ❌ | ❌ | ✅ |
| JSON output | ✅ | ✅ | ✅ |

*When model is provided

## Performance

- **Single file**: ~100-500ms (static only)
- **With dynamic**: ~5-30min (depends on CAPE)
- **Batch (10 files)**: ~1-5s per file
- **API response**: <100ms for cached results

## Troubleshooting

**Q: SHAP values not computed?**  
A: This is fine - the bridge falls back to simple ranking. Pass `model=` parameter to enable SHAP.

**Q: Dynamic analysis not running?**  
A: This is expected - skipped when static is confident. Check `result['dynamic_analysis']['reason']`.

**Q: API server won't start?**  
A: Ensure FastAPI is installed: `pip install fastapi uvicorn`

**Q: Features not being explained?**  
A: Add them to `feature_reason_mapper.py` in the `FEATURE_REASON_MAP` dictionary.

## Support Files

- **MALWISE_EXPLAINABILITY_INTEGRATION.md** - Full technical documentation
- **EXAMPLE_OUTPUT.md** - Sample outputs from real analyses
- **INTEGRATION_GUIDE.md** - Step-by-step integration (if exists)
- **test_with_dummy_data.py** - Original test file (for comparison)

## Contact

For questions about integration:
1. Review the documentation files
2. Check example outputs
3. Run test suite for validation
4. Review sample code in docstrings

---

**You're all set!** Your Malwise system now provides interpretable explanations for every malware detection. 🎉
