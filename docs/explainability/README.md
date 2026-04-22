# Explainable AI Phase - Implementation Documentation

## Project Overview

This is the **Explainability AI (Phase B)** component of the Malware Detection FYP. This phase provides a complete explainability engine that explains malware detection predictions using SHAP (SHapley Additive exPlanations) and converts technical metrics into human-readable security insights.

**Status**: Phase A (Dummy Data Testing) ✓ COMPLETE
**Next**: Phase B (Integration with Phase 1 Detection Models)

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                    Explainability Engine                         │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Input: PE File Feature Vector + Trained Detection Model        │
│                                                                  │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐     │
│  │   Prediction │───>│ SHAP Analysis│───>│ Feature      │     │
│  │   (Class +   │    │              │    │ Mapping &    │     │
│  │  Confidence) │    │              │    │ Reasoning    │     │
│  └──────────────┘    └──────────────┘    └──────────────┘     │
│                                               │                │
│                                               v                │
│                                    ┌──────────────┐            │
│                                    │  Summary &   │            │
│                                    │ Suggestions  │            │
│                                    └──────────────┘            │
│                                               │                │
│       Output: {prediction, confidence,       │                │
│               top_features[], summary,       │                │
│               suggestions[], report}         │                │
│                                               v                │
└─────────────────────────────────────────────────────────────────┘
          |
          |- UI Integration
          |- Report Generation
          |- Log Storage
```

---

## File Structure and Responsibilities

### 1. **explainability_engine.py** (Main Interface)
**Purpose**: The core orchestration module that ties everything together.  
**Key Functions**:
- `explain_sample(model, sample_df, feature_names, top_n=5)` - Main function to explain one prediction
- `explain_batch(model, samples_df, feature_names, top_n=5)` - Batch processing for multiple samples
- `explain_sample_simple(model, sample_df, feature_names)` - Lightweight version with essential info only
- `print_explanation(explanation_dict, include_full_report=True)` - Pretty-print for console output
- `get_explanation_as_json(explanation_dict)` - Convert to JSON-serializable format

**Output Structure**:
```python
{
    "prediction": "malware" | "benign",
    "confidence": 0.0-1.0,
    "top_features": [
        {
            "feature": str,
            "value": float,
            "shap_value": float,
            "reason": str
        },
        ...
    ],
    "feature_explanations": [str],     # Detailed sentences
    "summary": str,                    # Final summary paragraph
    "suggestions": [str],              # Actionable recommendations
    "full_report": str                 # Formatted text report
}
```

### 2. **shap_analyzer.py** (SHAP-Specific Logic)
**Purpose**: Handles all SHAP computation and feature extraction.  
**Key Functions**:
- `create_explainer(model)` - Create a SHAP TreeExplainer
- `compute_shap_values(explainer, sample_df)` - Compute SHAP values for a sample
- `extract_top_features(sample_df, shap_values, feature_names, top_n=5)` - Get top N features sorted by absolute SHAP value
- `get_all_feature_contributions(sample_df, shap_values, feature_names)` - Get ALL features with contributions

**Key Technical Detail**: Handles various NumPy array shapes and types robustly.

### 3. **feature_reason_mapper.py** (Feature-to-Meaning Mapping)
**Purpose**: Maps technical feature names to security-relevant explanations.  
**Key Components**:
- `FEATURE_REASON_MAP` - Dictionary of 20+ PE features and their security meanings
- `get_feature_reason(feature_name)` - Retrieve explanation for a feature
- `is_feature_known(feature_name)` - Check if feature has mapping
- `add_custom_feature_reason(feature_name, explanation)` - Add custom mappings at runtime

**Supported Features**:
- Static Structure: entropy, num_sections, suspicious_imports, entry_point_anomaly
- API Imports: suspicious_api_count, CreateProcess, WriteProcessMemory, VirtualAlloc
- Section Features: rwx_sections, writable_sections, executable_sections
- String Patterns: suspicious_strings_count, powershell_indicators, cmd_indicators
- Dynamic Behavior: process_created, registry_modified, file_written, network_connection, dns_query

### 4. **summary_generator.py** (Explanation Text Generation)
**Purpose**: Converts technical data into human-readable explanations.  
**Key Functions**:
- `generate_feature_sentences(top_features)` - Create detailed sentences for each feature
- `generate_summary(prediction_label, confidence, top_features)` - Generate one-paragraph summary
- `generate_detailed_report(prediction_label, confidence, top_features)` - Full formatted report
- `get_suggestions_based_on_prediction(prediction_label, confidence)` - Actionable recommendations

**Output Example**:
```
The model classified this file as MALWARE with very high confidence (100.0%). 
The main reasons include high entropy, suspicious API imports, and writable-executable 
sections, all of which are common indicators of malicious PE files and suggest capabilities 
for obfuscation, code injection, persistence, or suspicious behavior.

Recommendations:
  [!] QUARANTINE: Move the file to quarantine immediately.
  [CRITICAL] HIGH CONFIDENCE: This is very likely malware. Take immediate action.
  [*] SUBMIT: Consider submitting to VirusTotal for confirmation.
  [+] ANALYZE: Perform deeper dynamic analysis in a sandbox.
  [#] REPORT: Log the incident for threat intelligence tracking.
```

### 5. **test_with_dummy_data.py** (Testing & Validation)
**Purpose**: Comprehensive test suite demonstrating the complete pipeline.  
**Test Cases**:
1. High-risk file (Expected: MALWARE)
2. Low-risk file (Expected: BENIGN)
3. Borderline case (Mixed risk signals)
4. Batch mode processing (All samples)
5. JSON output format (For UI integration)

**Run Test**: `python test_with_dummy_data.py`

---

## How It Works

### Step-by-Step Workflow

1. **Input Phase**:
   - Receive trained model (RandomForest, XGBoost, etc.)
   - Receive one PE file feature vector as pandas DataFrame
   - Know feature column names

2. **Prediction Phase**:
   - Model makes a prediction (0=benign, 1=malware)
   - Compute probability/confidence score

3. **SHAP Analysis Phase**:
   - Create SHAP TreeExplainer for the model
   - Compute SHAP values for the sample
   - Extract features sorted by absolute SHAP value

4. **Feature Meaning Phase**:
   - Look up security meaning for each top feature
   - Combine feature value with its SHAP contribution and reason

5. **Explanation Generation Phase**:
   - Generate detailed sentences explaining each feature
   - Create summary paragraph with confidence level
   - Generate actionable recommendations

6. **Output Phase**:
   - Return structured dictionary with all explanations
   - Can be rendered as text, JSON, or full report

---

## Integration with Phase 1 (Detection Models)

When Phase 1 detection models are ready, follow these steps:

### Step 1: Prepare Phase 1 Outputs
Request these items from the detection team:

**For Static Model**:
```
- trained_static_model.pkl (or similar format)
- static_feature_names = ['entropy', 'num_sections', ...]
- one_example_sample.csv (or DataFrame)
- static_preprocessing_script.py
- label_mapping (e.g., {0: 'benign', 1: 'malware'})
```

**For Dynamic Model**:
```
- trained_dynamic_model.pkl
- dynamic_feature_names = [...]
- one_example_sample.csv
- dynamic_preprocessing_script.py
- threshold logic or confidence adjustment
```

### Step 2: Load Models and Features
```python
import joblib
import pandas as pd
from explainability_engine import explain_sample

# Load static model
static_model = joblib.load('trained_static_model.pkl')
static_features = pd.read_csv('static_feature_names.csv')['features'].tolist()

# Load dynamic model
dynamic_model = joblib.load('trained_dynamic_model.pkl')
dynamic_features = pd.read_csv('dynamic_feature_names.csv')['features'].tolist()
```

### Step 3: Extract Features from PE File
```python
# Assuming Phase 1 provides feature extraction functions
import phase1_static_extractor
import phase1_dynamic_extractor

pe_file_path = "suspicious.exe"

# Extract static features
static_features_vector = phase1_static_extractor.extract(pe_file_path)
static_df = pd.DataFrame([static_features_vector])

# Extract dynamic features (requires dynamic analysis sandbox)
dynamic_features_vector = phase1_dynamic_extractor.extract(pe_file_path)
dynamic_df = pd.DataFrame([dynamic_features_vector])
```

### Step 4: Get Explanations
```python
# Explain static prediction
static_explanation = explain_sample(static_model, static_df, static_features, top_n=5)

# Explain dynamic prediction
dynamic_explanation = explain_sample(dynamic_model, dynamic_df, dynamic_features, top_n=5)

# Print to user
from explainability_engine import print_explanation
print_explanation(static_explanation)
```

### Step 5: Optional - Fusion Explanation
If both static and dynamic predictions are combined:
```python
# Combine both explanations into a single narrative
combined_explanation = {
    "prediction": "malware",  # Final fused prediction
    "confidence": 0.95,       # Fused confidence
    "static_explanation": static_explanation,
    "dynamic_explanation": dynamic_explanation,
    "reasoning": "Both static and dynamic analysis indicate malicious behavior..."
}
```

---

## Extending Feature Mappings

To add support for new PE features:

### Method 1: Edit feature_reason_mapper.py
```python
# Add to FEATURE_REASON_MAP dictionary
FEATURE_REASON_MAP["new_feature_name"] = (
    "Human-readable explanation of what this feature indicates "
    "in the context of malware detection."
)
```

### Method 2: Add at Runtime
```python
from feature_reason_mapper import add_custom_feature_reason

add_custom_feature_reason(
    "new_api_import",
    "Imports of this API may indicate capabilities for lateral movement."
)
```

---

## Performance Notes

**Single Sample Processing**:
- Training model: ~100ms (dummy data)
- SHAP analysis: ~10-50ms per sample (depends on model complexity)
- Explanation generation: ~1-5ms per sample
- Total per file: **100-200ms** (for single file explanation)

**Batch Processing**:
- More efficient for 10+ files due to SHAP vectorization
- Can explain 100 files in ~5-10 seconds

**Optimization Tips**:
- Use `explain_sample_simple()` for quick predictions (returns only {pred, confidence, summary, suggestions})
- Use batch mode for processing multiple files
- Cache feature mappings if doing thousands of explanations

---

## Testing Guide

### Run Single Test
```python
python test_with_dummy_data.py
```

### Run Custom Test
```python
import sys
sys.path.insert(0, 'd:/fyp')

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from explainability_engine import explain_sample

# Create your test data
data = pd.DataFrame({...})
labels = [...]

# Train model
model = RandomForestClassifier()
model.fit(data, labels)

# Explain prediction
sample = data.iloc[[0]]
explanation = explain_sample(model, sample, list(data.columns), top_n=5)

# Print results
print(explanation["summary"])
```

---

## Troubleshooting

### Issue: "NumPy version mismatch"
**Solution**: Ensure numpy<2 is installed
```
pip uninstall numpy
pip install "numpy<2"
```

### Issue: "SHAP values are NaN/None"
**Solution**: Check that feature names match training data exactly. SHAP requires proper alignment.

### Issue: "Feature not in FEATURE_REASON_MAP"
**Solution**: Uses default explanation. Add custom mapping if needed:
```python
from feature_reason_mapper import add_custom_feature_reason
add_custom_feature_reason("feature_name", "Your explanation here")
```

### Issue: "Model prediction accuracy is wrong"
**Note**: The explainability engine doesn't validate predictions. If the underlying model is wrong, explanations will be for wrong predictions. Verify Phase 1 model accuracy first.

---

## Next Steps (Phase B Integration)

1. **Wait for Phase 1 Completion**: Get detection models and feature lists
2. **Load Real Models**: Follow integration steps above
3. **Test with Real Data**: Run on actual PE files
4. **Refine Feature Mappings**: Adjust explanations based on domain knowledge
5. **UI Integration**: Connect to UI teammate using `explain_sample()` function
6. **Performance Tuning**: Optimize for production use if needed
7. **Documentation Update**: Document final setup for users

---

## API Quick Reference

```python
from explainability_engine import explain_sample, explain_batch, print_explanation

# Single file explanation
explanation = explain_sample(
    model=trained_model,
    sample_df=pd.DataFrame([features]),
    feature_names=['entropy', 'num_sections', ...],
    top_n=5
)

# Multiple files explanation
explanations = explain_batch(
    model=trained_model,
    samples_df=pd.DataFrame(all_features),
    feature_names=['entropy', 'num_sections', ...],
    top_n=5
)

# Display results
print_explanation(explanation, include_full_report=True)

# Get JSON for API/UI
import json
json_output = json.dumps(explanation, indent=2)
```

---

## References

- **SHAP Documentation**: https://shap.readthedocs.io/
- **TreeExplainer**: https://github.com/slundberg/shap/tree/master/shap/explainers
- **PE File Analysis**: https://en.wikipedia.org/wiki/Portable_Executable
- **Explainable AI**: https://christophm.github.io/interpretable-ml-book/

---

**Project Status**: Phase A Complete ✓  
**Last Updated**: April 15, 2026  
**FYP Title**: Malware Detection with Explainable AI for Windows PE Files
