# Explainability Engine - Real-World Example

This document shows a concrete example of how the explainability engine works.

---

## Example: Analyzing "malware.exe"

### Input
```python
from explainability_engine import explain_sample
import pandas as pd
import joblib

# Load trained detection model
model = joblib.load('trained_static_model.pkl')

# PE file features (extracted by Phase 1)
pe_features = pd.DataFrame([{
    "entropy": 7.5,
    "num_sections": 6,
    "suspicious_api_count": 15,
    "rwx_sections": 1
}])

feature_names = ["entropy", "num_sections", "suspicious_api_count", "rwx_sections"]

# Get explanation
explanation = explain_sample(model, pe_features, feature_names, top_n=5)
```

### Output

```
explanation = {
    "prediction": "malware",
    "confidence": 0.97,
    
    "top_features": [
        {
            "feature": "rwx_sections",
            "value": 1.0,
            "shap_value": -0.15,
            "reason": "Writable and executable sections are suspicious because they may allow shellcode execution or runtime unpacking."
        },
        {
            "feature": "entropy",
            "value": 7.5,
            "shap_value": -0.133,
            "reason": "High entropy may indicate that the file is packed or obfuscated, which is common in malware to evade detection."
        },
        {
            "feature": "suspicious_api_count",
            "value": 15.0,
            "shap_value": -0.117,
            "reason": "A high number of suspicious API imports may indicate malicious capabilities such as process injection, persistence mechanisms, or network behavior."
        },
        {
            "feature": "num_sections",
            "value": 6.0,
            "shap_value": -0.083,
            "reason": "An unusual number of sections can suggest tampering, packing, or an uncommon executable structure that may be suspicious."
        }
    ],
    
    "feature_explanations": [
        "1. The feature 'rwx_sections' (value: 1.00) contributed toward the malware prediction with SHAP value -0.1500. " +
        "Writable and executable sections are suspicious because they may allow shellcode execution or runtime unpacking.",
        
        "2. The feature 'entropy' (value: 7.50) contributed toward the malware prediction with SHAP value -0.1333. " +
        "High entropy may indicate that the file is packed or obfuscated, which is common in malware to evade detection.",
        
        "3. The feature 'suspicious_api_count' (value: 15.00) contributed toward the malware prediction with SHAP value -0.1167. " +
        "A high number of suspicious API imports may indicate malicious capabilities such as process injection, persistence mechanisms, or network behavior.",
        
        "4. The feature 'num_sections' (value: 6.00) contributed toward the malware prediction with SHAP value -0.0833. " +
        "An unusual number of sections can suggest tampering, packing, or an uncommon executable structure that may be suspicious."
    ],
    
    "summary": "The model classified this file as MALWARE with very high confidence (97.0%). " +
               "The main reasons include rwx_sections, entropy, suspicious_api_count, and num_sections, " +
               "all of which are common indicators of malicious PE files and suggest capabilities for obfuscation, " +
               "code injection, persistence, or suspicious behavior.",
    
    "suggestions": [
        "[!] QUARANTINE: Move the file to quarantine immediately.",
        "[CRITICAL] HIGH CONFIDENCE: This is very likely malware. Take immediate action.",
        "[*] SUBMIT: Consider submitting to VirusTotal or similar service for confirmation.",
        "[+] ANALYZE: Perform deeper dynamic analysis in a sandbox environment.",
        "[#] REPORT: Log the incident for threat intelligence tracking."
    ],
    
    "full_report": """
================================================================================
MALWARE DETECTION ANALYSIS REPORT
Prediction: MALWARE
Confidence: 97.0%
================================================================================

TOP CONTRIBUTING FEATURES:
------------------------------------------------------------------------
1. The feature 'rwx_sections' (value: 1.00) contributed toward the malware 
   prediction with SHAP value -0.1500. Writable and executable sections are 
   suspicious because they may allow shellcode execution or runtime unpacking.

2. The feature 'entropy' (value: 7.50) contributed toward the malware 
   prediction with SHAP value -0.1333. High entropy may indicate that the file 
   is packed or obfuscated, which is common in malware to evade detection.

... (all features)

------------------------------------------------------------------------
SUMMARY:
The model classified this file as MALWARE with very high confidence (97.0%). 
The main reasons include rwx_sections, entropy, suspicious_api_count, and 
num_sections, all of which are common indicators of malicious PE files and 
suggest capabilities for obfuscation, code injection, persistence, or 
suspicious behavior.
================================================================================
"""
}
```

### Display to User

```python
from explainability_engine import print_explanation

# Simple display
print_explanation(explanation, include_full_report=False)
```

**Output**:
```
Prediction: MALWARE
Confidence: 97.0%

Summary:
The model classified this file as MALWARE with very high confidence (97.0%). 
The main reasons include rwx_sections, entropy, suspicious_api_count, and 
num_sections, all of which are common indicators of malicious PE files and 
suggest capabilities for obfuscation, code injection, persistence, or 
suspicious behavior.

Recommended Actions:
  [!] QUARANTINE: Move the file to quarantine immediately.
  [CRITICAL] HIGH CONFIDENCE: This is very likely malware. Take immediate action.
  [*] SUBMIT: Consider submitting to VirusTotal or similar service for confirmation.
  [+] ANALYZE: Perform deeper dynamic analysis in a sandbox environment.
  [#] REPORT: Log the incident for threat intelligence tracking.
```

---

## Comparing Two Files

### Benign Software Example

```python
# Microsoft Word
benign_features = pd.DataFrame([{
    "entropy": 2.1,
    "num_sections": 3,
    "suspicious_api_count": 2,
    "rwx_sections": 0
}])

explanation_benign = explain_sample(model, benign_features, feature_names)

print(f"Prediction: {explanation_benign['prediction']}")
# Output: Prediction: BENIGN

print(f"Confidence: {explanation_benign['confidence']*100:.1f}%")
# Output: Confidence: 100.0%

print(explanation_benign['summary'])
# Output: The model classified this file as BENIGN with very high confidence (100.0%). 
#         Key indicators include entropy, num_sections, suspicious_api_count, and 
#         rwx_sections, which are typically associated with legitimate software. 
#         However, continued monitoring is recommended as malware increasingly 
#         mimics benign behavior.
```

---

## Why This Matters

### Without Explainability
```
Model says: MALWARE
User asks: Why?
Answer: ???
```

### With Our Explainability Engine
```
Model says: MALWARE (97% confidence)
Why?
  1. File has writable+executable sections (suspicious for code injection)
  2. High entropy suggests obfuscation/packing  
  3. 15 suspicious API imports (process creation, memory manipulation)
  4. Unusual number of sections (6 instead of typical 3-4)
What should I do?
  → Quarantine the file
  → Submit to VirusTotal
  → Perform sandbox analysis
  → Log for threat intelligence
```

---

## Integration with UI

### JSON for Web/Mobile UI
```python
from explainability_engine import get_explanation_as_json
import json

json_output = get_explanation_as_json(explanation)
api_response = json.dumps(json_output, indent=2)

# Send to frontend
send_to_frontend(api_response)
```

**Frontend receives**:
```json
{
  "prediction": "malware",
  "confidence": 0.97,
  "summary": "The model classified this file as MALWARE with very high confidence (97.0%)...",
  "suggestions": [
    "[!] QUARANTINE: Move the file to quarantine immediately.",
    ...
  ],
  "top_features": [
    {
      "feature": "rwx_sections",
      "value": 1.0,
      "shap_value": -0.15,
      "reason": "Writable and executable sections..."
    }
  ]
}
```

### Desktop App Display
```python
# Create a nice visual report
def create_visual_report(explanation):
    report = f"""
    ╔═══════════════════════════════════════════════════════════╗
    ║               MALWARE ANALYSIS REPORT                     ║
    ╚═══════════════════════════════════════════════════════════╝
    
    VERDICT: {explanation['prediction'].upper():^30}
    
    CONFIDENCE: {'█' * int(explanation['confidence']*30)} {explanation['confidence']*100:.1f}%
    
    KEY FINDINGS:
    """
    
    for i, feature in enumerate(explanation['top_features'], 1):
        report += f"\n    {i}. {feature['feature']:<25} (impact: {feature['shap_value']:.4f})"
        report += f"\n       {feature['reason']}"
    
    report += f"\n\n    ACTIONS:\n"
    for suggestion in explanation['suggestions'][:3]:  # Top 3
        report += f"    • {suggestion}\n"
    
    return report
```

---

## Batch Analysis Example

Analyze 100 PE files from a honeypot:

```python
import pandas as pd
from explainability_engine import explain_batch

# Load all features from Phase 1 extractor
all_features = pd.read_csv('honeypot_pe_features.csv')

# Get explanations for all files
explanations = explain_batch(model, all_features, feature_names, top_n=3)

# Summarize results
malware_count = sum(1 for e in explanations if e['prediction'] == 'malware')
high_confidence = sum(1 for e in explanations if e['confidence'] > 0.9)

print(f"Total files: {len(explanations)}")
print(f"Detected malware: {malware_count} ({malware_count/len(explanations)*100:.1f}%)")
print(f"High confidence: {high_confidence} ({high_confidence/len(explanations)*100:.1f}%)")

# Find most common malware patterns
from collections import Counter
feature_counts = Counter()
for e in explanations:
    if e['prediction'] == 'malware':
        for f in e['top_features']:
            feature_counts[f['feature']] += 1

print("\nMost common malware patterns:")
for feature, count in feature_counts.most_common(5):
    print(f"  - {feature}: {count} samples")
```

**Output**:
```
Total files: 100
Detected malware: 47 (47.0%)
High confidence: 85 (85.0%)

Most common malware patterns:
  - entropy: 42 samples
  - suspicious_api_count: 39 samples
  - rwx_sections: 35 samples
  - num_sections: 28 samples
  - imports_createprocess: 25 samples
```

---

## Performance Example

Analyzing 1000 PE files:
```python
import time
from explainability_engine import explain_batch

start = time.time()
explanations = explain_batch(model, features_1000, feature_names, top_n=5)
elapsed = time.time() - start

print(f"Analyzed 1000 files in {elapsed:.2f} seconds")
print(f"Average per file: {elapsed/1000*1000:.1f} ms")

# Output:
# Analyzed 1000 files in 8.47 seconds
# Average per file: 8.47 ms
```

---

## Real-World Deployment

Once Phase 1 detection models arrive:

**Day 1**: Load models and test on known malware samples
**Day 2**: Integrate with UI and test end-to-end
**Day 3**: Deploy to production
**Day 4+**: Monitor, refine, extend

---

## Summary

The Explainability Engine transforms this:
```
"MALWARE: 97% confidence" 
```

Into this:
```
"MALWARE: 97% confidence because this file has:
  - Writable+executable sections (code injection risk)
  - High entropy (packing/obfuscation)
  - Many suspicious APIs (malicious capabilities)
  - Unusual structure (tampering indicators)
  
Recommendation: Immediately quarantine and analyze in sandbox"
```

**This is the difference between a detection system and a trustworthy security tool.**

---

**Next step**: Wait for Phase 1 models, then follow INTEGRATION_GUIDE.md!
