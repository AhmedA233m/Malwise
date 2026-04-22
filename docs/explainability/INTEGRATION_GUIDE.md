# Explainability Engine Implementation Guide

## Quick Start for Phase 1 Integration

When you get the detection models from your teammate, use this guide to integrate them.

---

## Prerequisites

```bash
pip install numpy<2 shap scikit-learn pandas xgboost matplotlib joblib
python --version  # Should be 3.11+
```

---

## Step 1: Understand Your Model Files

Ask your Phase 1 teammate for:

```
Detection Model Package:
├── static_model.pkl                 # Trained model (RandomForest/XGBoost)
├── static_feature_names.txt         # List of feature column names
├── dynamic_model.pkl                # Second model if applicable
├── dynamic_feature_names.txt
├── preprocessing_info.json          # How features were preprocessed
└── example_input.csv                # One sample for testing
```

---

## Step 2: Load and Test

```python
import joblib
import pandas as pd
from explainability_engine import explain_sample

# Load model
model = joblib.load('static_model.pkl')

# Load feature names
with open('static_feature_names.txt', 'r') as f:
    feature_names = [line.strip() for line in f.readlines()]

# Load example input
sample = pd.read_csv('example_input.csv')

# Get explanation
explanation = explain_sample(model, sample, feature_names, top_n=5)

# Print result
print(f"Prediction: {explanation['prediction']}")
print(f"Confidence: {explanation['confidence']*100:.1f}%")
print(f"\nSummary:\n{explanation['summary']}")
```

---

## Step 3: Create a PE File Analysis Script

```python
"""
pe_file_analyzer.py - Analyze a PE file and explain the result
"""

import joblib
import pandas as pd
from explainability_engine import explain_sample, print_explanation

# Load models and feature names
static_model = joblib.load('models/static_model.pkl')
static_features = [line.strip() for line in open('models/static_features.txt')]

if os.path.exists('models/dynamic_model.pkl'):
    dynamic_model = joblib.load('models/dynamic_model.pkl')
    dynamic_features = [line.strip() for line in open('models/dynamic_features.txt')]
else:
    dynamic_model = None
    dynamic_features = None

def analyze_pe_file(pe_file_path, use_dynamic=False):
    """Analyze a PE file and return explanation."""
    
    # Extract static features (use Phase 1 extractor)
    import phase1_static
    static_features_dict = phase1_static.extract(pe_file_path)
    static_df = pd.DataFrame([static_features_dict])
    
    # Get static explanation
    static_exp = explain_sample(static_model, static_df, static_features, top_n=5)
    
    # Get dynamic explanation if available
    if use_dynamic and dynamic_model:
        import phase1_dynamic
        dynamic_features_dict = phase1_dynamic.extract(pe_file_path)
        dynamic_df = pd.DataFrame([dynamic_features_dict])
        dynamic_exp = explain_sample(dynamic_model, dynamic_df, dynamic_features, top_n=5)
    else:
        dynamic_exp = None
    
    return {
        "file": pe_file_path,
        "static": static_exp,
        "dynamic": dynamic_exp,
        "final_prediction": static_exp["prediction"] if not dynamic_exp else "TBD"
    }

# Example usage
if __name__ == "__main__":
    result = analyze_pe_file("test_file.exe", use_dynamic=True)
    print_explanation(result["static"])
```

---

## Step 4: Build UI Integration

### For Web/API Backend

```python
"""
api_endpoint.py - Flask/FastAPI endpoint for malware analysis
"""

from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
import tempfile
import os
from explainability_engine import explain_sample, get_explanation_as_json

app = Flask(__name__)
UPLOAD_FOLDER = tempfile.mkdtemp()

@app.route('/api/analyze', methods=['POST'])
def analyze_file():
    """
    POST /api/analyze
    Content-Type: multipart/form-data
    file: <PE executable>
    
    Returns:
    {
        "prediction": "malware|benign",
        "confidence": 0.95,
        "summary": "...",
        "suggestions": ["...", "..."],
        "top_features": [...]
    }
    """
    
    if 'file' not in request.files:
        return jsonify({"error": "No file provided"}), 400
    
    file = request.files['file']
    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    file.save(filepath)
    
    try:
        # Extract features and get prediction
        features = extract_features(filepath)
        sample_df = pd.DataFrame([features])
        
        # Get explanation
        explanation = explain_sample(model, sample_df, feature_names, top_n=5)
        
        # Return JSON (without full_report to keep size small)
        return jsonify(get_explanation_as_json(explanation))
        
    finally:
        os.remove(filepath)

if __name__ == '__main__':
    app.run(debug=False, port=5000)
```

### For Desktop UI (PyQt/PySimpleGUI)

```python
"""
desktop_ui.py - Desktop application interface
"""

import PySimpleGUI as sg
from explainability_engine import explain_sample, print_explanation
import pandas as pd

sg.theme('DarkBlue3')

layout = [
    [sg.Text('PE Malware Detection with Explainable AI')],
    [sg.Button('Load PE File', size=(15, 1)), sg.InputText(key='-FILE-')],
    [sg.Multiline(size=(80, 20), key='-OUTPUT-', disabled=True)],
    [sg.Button('Analyze'), sg.Button('Clear'), sg.Button('Exit')]
]

window = sg.Window('Malware Detector', layout)

while True:
    event, values = window.read()
    
    if event == sg.WINDOW_CLOSED or event == 'Exit':
        break
    
    if event == 'Load PE File':
        filename = sg.popup_get_file('Choose PE file')
        if filename:
            window['-FILE-'].update(filename)
    
    if event == 'Analyze':
        if values['-FILE-']:
            # Extract features and analyze
            features = extract_features(values['-FILE-'])
            sample_df = pd.DataFrame([features])
            
            explanation = explain_sample(model, sample_df, feature_names)
            output_text = f"""
PREDICTION: {explanation['prediction'].upper()}
CONFIDENCE: {explanation['confidence']*100:.1f}%

SUMMARY:
{explanation['summary']}

RECOMMENDATIONS:
{chr(10).join(explanation['suggestions'])}

TOP CONTRIBUTING FEATURES:
""" + "\n".join([f"- {f['feature']}: {f['reason']}" for f in explanation['top_features']])
            
            window['-OUTPUT-'].update(output_text)
    
    if event == 'Clear':
        window['-OUTPUT-'].update('')

window.close()
```

---

## Step 5: Format Recommendations for Users

Create human-friendly output:

```python
def format_analysis_report(explanation, filename="unknown"):
    """Format explanation into a user-friendly report."""
    
    report = f"""
╔════════════════════════════════════════════════════════════════════╗
║                 MALWARE ANALYSIS REPORT                           ║
╚════════════════════════════════════════════════════════════════════╝

File: {filename}
Analysis Time: {datetime.now().isoformat()}

VERDICT: {explanation['prediction'].upper()}
━━━━━━━━
Confidence: {explanation['confidence']*100:.1f}%

ANALYSIS SUMMARY:
━━━━━━━━━━━━━━━━
{explanation['summary']}

TOP RISK FACTORS:
━━━━━━━━━━━━━━━━
"""
    
    for i, feature in enumerate(explanation['top_features'], 1):
        report += f"\n{i}. {feature['feature'].upper()}"
        report += f"\n   Value: {feature['value']:.2f}"
        report += f"\n   Impact: {feature['reason']}"
    
    report += "\n\nRECOMMENDED ACTIONS:\n"
    report += "━━━━━━━━━━━━━━━━━━━━\n"
    for suggestion in explanation['suggestions']:
        report += f"  {suggestion}\n"
    
    report += f"\n{"="*70}\n"
    
    return report

# Example
explanation = explain_sample(model, sample_df, feature_names)
report = format_analysis_report(explanation, "malware.exe")
print(report)
```

---

## Step 6: Log and Store Results

```python
import json
from datetime import datetime

def log_analysis(filename, explanation, output_dir="logs"):
    """Save analysis results for audit trail."""
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    log_entry = {
        "timestamp": timestamp,
        "filename": filename,
        "prediction": explanation["prediction"],
        "confidence": float(explanation["confidence"]),
        "top_features": explanation["top_features"],
        "summary": explanation["summary"]
    }
    
    # Save JSON log
    log_file = f"{output_dir}/{filename}_{timestamp}.json"
    with open(log_file, 'w') as f:
        json.dump(log_entry, f, indent=2)
    
    # Also save to database if available
    # db.insert_analysis(log_entry)
    
    return log_file
```

---

## Step 7: Testing Checklist

- [ ] Load Phase 1 static model successfully
- [ ] Load Phase 1 static feature names
- [ ] Extract features from a test PE file
- [ ] Run explain_sample() without errors
- [ ] Verify predictions match Phase 1 model
- [ ] Check that explanations are sensible
- [ ] Test batch processing with multiple files
- [ ] Verify JSON output format
- [ ] Test with edge cases (small files, weird PE files)
- [ ] Measure performance (~100-200ms per file)
- [ ] If dynamic model available, repeat for dynamic features

---

## Common Integration Issues & Solutions

### Issue #1: Feature Names Don't Match

**Problem**: Phase 1 sends features as `['entropy', 'num_sections']` but your model was trained with `['file_entropy', 'section_count']`

**Solution**:
```python
# Create a mapping
feature_mapping = {
    'entropy': 'file_entropy',
    'num_sections': 'section_count',
    ...
}

# When loading Phase 1 features:
phase1_names = [...]  # from Phase 1
model_names = [feature_mapping.get(n, n) for n in phase1_names]
```

### Issue #2: Different Data Types

**Problem**: Phase 1 sends features as numpy arrays, your model expects DataFrame

**Solution**:
```python
# Ensure proper format
if not isinstance(sample_data, pd.DataFrame):
    sample_df = pd.DataFrame([sample_data])
else:
    sample_df = sample_data
```

### Issue #3: Missing Preprocessing

**Problem**: Phase 1 preprocessed the training data but didn't document it

**Solution**:
```python
# Ask Phase 1 for preprocessing info
# Example preprocessing to apply:
from sklearn.preprocessing import StandardScaler

scaler = joblib.load('models/scaler.pkl')
features_scaled = scaler.transform(sample_df)
sample_df = pd.DataFrame(features_scaled, columns=feature_names)
```

### Issue #4: Slow SHAP Computation

**Problem**: Each file takes 5+ seconds to explain

**Solution**:
```python
# Use simpler explainer type or batch processing
from shap_analyzer import extract_top_features, get_explanation_as_json

# Option 1: Use simpler explanation
explanation = explain_sample_simple(model, sample_df, feature_names)
# Output: {prediction, confidence, summary, suggestions} only

# Option 2: Batch process
explanations = explain_batch(model, all_samples_df, feature_names, top_n=3)
```

---

## Performance Optimization Tips

```python
# Tip 1: Cache explainer if analyzing many files with same model
from shap_analyzer import create_explainer

explainer = create_explainer(model)  # Create once

for sample in many_samples:
    shap_values = explainer.shap_values(sample)
    # ... process ...

# Tip 2: Use summary statistics instead of full SHAP for many files
def quick_summary(model, sample_df, feature_names):
    """Get prediction without detailed SHAP."""
    pred = model.predict(sample_df)[0]
    conf = model.predict_proba(sample_df)[0].max()
    return {"prediction": pred, "confidence": conf}

# Tip 3: Parallelize for many files
from multiprocessing import Pool

def analyze_file(args):
    filepath, model, feature_names = args
    features = extract_features(filepath)
    sample = pd.DataFrame([features])
    return explain_sample(model, sample, feature_names)

with Pool(4) as p:  # 4 processes
    results = p.map(analyze_file, file_args)
```

---

## Phase 2 Checklist

Before going to production:

- [ ] Validated on real PE files from Phase 1
- [ ] Explanation accuracy verified by security experts
- [ ] Performance acceptable (<500ms per file)
- [ ] UI fully integrated and tested
- [ ] Error handling for edge cases
- [ ] Logging/audit trail working
- [ ] Documentation complete
- [ ] Security review passed
- [ ] User testing completed
- [ ] Deployment plan ready

---

**Next**: When Phase 1 is ready, start with Step 1 above!
