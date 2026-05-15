"""
=============================================================================
  retrain_expanded.py
  Malwise — Retrain Dynamic + Evasion Models on Expanded Dataset

  Usage:
      cd /home/cape/Malwise
      python3 retrain_expanded.py

  What it does:
    1. Backs up existing model artefacts to models/*/backup_pre_expanded/
    2. Retrains dynamic model  on dynamic_dataset_expanded.csv
    3. Retrains evasion model  on dynamic_dataset_expanded.csv
    4. Saves all artefacts in-place (same paths dynamic_pipeline.py expects)
    5. Prints a before/after comparison table

  Expanded dataset:
      src/malwise/data/processed/dynamic_dataset_expanded.csv
      → 1,989 samples  (990 benign / 999 malware)
=============================================================================
"""

import json
import shutil
import warnings
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
import numpy as np
import pandas as pd
import seaborn as sns
import shap
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")

# =============================================================================
# PATHS
# =============================================================================
SCRIPT_DIR   = Path(__file__).resolve().parent
SRC_MALWISE  = SCRIPT_DIR / "src" / "malwise"

INPUT_CSV    = SRC_MALWISE / "data" / "processed" / "dynamic_dataset_expanded.csv"

DYN_MODEL_DIR   = SRC_MALWISE / "models" / "dynamic_model"
EVAS_MODEL_DIR  = SRC_MALWISE / "models" / "evasion_classifier"

DYN_LOG_DIR     = SRC_MALWISE / "logs" / "dynamic_model"
EVAS_LOG_DIR    = SRC_MALWISE / "logs" / "evasion_classifier"

OLD_DYN_RESULTS  = DYN_LOG_DIR  / "dynamic_model_results.json"
OLD_EVAS_RESULTS = EVAS_LOG_DIR / "evasion_model_results.json"

SEED      = 42
TEST_SIZE = 0.20
np.random.seed(SEED)

# Evasion feature exclusions (same logic as original evasion_classifier.py)
EVASION_BOOL_COLS = [
    "evade_process_enumeration",
    "evade_timing_checks",
    "evade_username_checks",
    "evade_vm_artifact_checks",
]
META_COLS = {"task_id", "label"}

SEP = "=" * 70

# =============================================================================
# HELPERS
# =============================================================================

def banner(title):
    print(f"\n{SEP}\n  {title}\n{SEP}")


def tick(msg):
    print(f"  ✓ {msg}")


def load_expanded_dataset():
    banner("STEP 1 — Loading expanded dataset")
    assert INPUT_CSV.exists(), f"Dataset not found: {INPUT_CSV}"
    df = pd.read_csv(INPUT_CSV)
    print(f"  Path    : {INPUT_CSV}")
    print(f"  Shape   : {df.shape}")
    print(f"  Labels  :\n{df['label'].value_counts().to_string()}\n")
    nulls = df.isnull().sum()
    if nulls.any():
        print(f"  WARNING: filling {nulls[nulls > 0].to_dict()} nulls with 0")
        df = df.fillna(0)
    return df


def backup_artefacts(model_dir: Path, name: str):
    backup_dir = model_dir / "backup_pre_expanded"
    backup_dir.mkdir(exist_ok=True)
    backed = 0
    for ext in ["*.pkl", "*.json"]:
        for f in model_dir.glob(ext):
            dest = backup_dir / f.name
            shutil.copy2(f, dest)
            backed += 1
    tick(f"Backed up {backed} {name} artefacts → {backup_dir.relative_to(SCRIPT_DIR)}")


def load_old_metrics(path: Path):
    if path.exists():
        return json.loads(path.read_text())
    return None


def train_xgboost(X_train, X_test, y_train, y_test, scale_pos_weight, n_estimators=400):
    model = XGBClassifier(
        n_estimators     = n_estimators,
        max_depth        = 6,
        learning_rate    = 0.05,
        subsample        = 0.8,
        colsample_bytree = 0.8,
        min_child_weight = 3,
        gamma            = 0.1,
        reg_alpha        = 0.1,
        reg_lambda       = 1.0,
        scale_pos_weight = scale_pos_weight,
        objective        = "binary:logistic",
        eval_metric      = "logloss",
        random_state     = SEED,
        n_jobs           = -1,
    )
    model.fit(X_train, y_train, eval_set=[(X_test, y_test)], verbose=False)
    return model


def evaluate(model, X_test, y_test, target_names):
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]
    fpr, tpr, _  = roc_curve(y_test, y_prob)
    prec, rec, _ = precision_recall_curve(y_test, y_prob)
    return {
        "f1"          : float(f1_score(y_test, y_pred, zero_division=0)),
        "roc_auc"     : float(roc_auc_score(y_test, y_prob)),
        "avg_prec"    : float(average_precision_score(y_test, y_prob)),
        "report"      : classification_report(y_test, y_pred, target_names=target_names),
        "report_dict" : classification_report(y_test, y_pred, target_names=target_names, output_dict=True),
        "cm"          : confusion_matrix(y_test, y_pred),
        "fpr"         : fpr, "tpr": tpr,
        "precision"   : prec, "recall": rec,
        "y_pred"      : y_pred, "y_prob": y_prob,
    }


def save_plots(metrics, log_dir: Path, title_prefix: str, target_names):
    log_dir.mkdir(parents=True, exist_ok=True)
    BLUE = "#2563EB"; GREEN = "#16A34A"

    # Confusion matrix
    fig, ax = plt.subplots(figsize=(7, 6))
    sns.heatmap(metrics["cm"], annot=True, fmt="d", cmap="Blues",
                xticklabels=target_names, yticklabels=target_names, ax=ax,
                annot_kws={"size": 16, "weight": "bold"})
    ax.set_xlabel("Predicted", fontsize=13, fontweight="bold")
    ax.set_ylabel("Actual",    fontsize=13, fontweight="bold")
    ax.set_title(f"Confusion Matrix — {title_prefix}", fontsize=14, fontweight="bold", pad=15)
    plt.tight_layout()
    plt.savefig(log_dir / "confusion_matrix.png", dpi=150, bbox_inches="tight")
    plt.close()
    tick("confusion_matrix.png")

    # ROC
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.plot(metrics["fpr"], metrics["tpr"], color=BLUE, lw=2.5,
            label=f"XGBoost (AUC = {metrics['roc_auc']:.4f})")
    ax.plot([0,1],[0,1],"k--",lw=1.5,label="Random")
    ax.fill_between(metrics["fpr"], metrics["tpr"], alpha=0.08, color=BLUE)
    ax.set_xlabel("FPR", fontsize=13); ax.set_ylabel("TPR", fontsize=13)
    ax.set_title(f"ROC Curve — {title_prefix}", fontsize=14, fontweight="bold")
    ax.legend(fontsize=12); ax.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(log_dir / "roc_curve.png", dpi=150, bbox_inches="tight")
    plt.close()
    tick("roc_curve.png")

    # PR
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.plot(metrics["recall"], metrics["precision"], color=GREEN, lw=2.5,
            label=f"XGBoost (AP = {metrics['avg_prec']:.4f})")
    ax.fill_between(metrics["recall"], metrics["precision"], alpha=0.08, color=GREEN)
    ax.set_xlabel("Recall", fontsize=13); ax.set_ylabel("Precision", fontsize=13)
    ax.set_title(f"PR Curve — {title_prefix}", fontsize=14, fontweight="bold")
    ax.legend(fontsize=12); ax.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(log_dir / "pr_curve.png", dpi=150, bbox_inches="tight")
    plt.close()
    tick("pr_curve.png")


def save_shap(model, X_test, feature_cols, log_dir: Path, label_name_map):
    log_dir.mkdir(parents=True, exist_ok=True)
    shap_n      = min(300, len(X_test))
    X_shap      = X_test.iloc[:shap_n].reset_index(drop=True)
    explainer   = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X_shap)
    if isinstance(shap_values, list):
        shap_values = shap_values[1]
    elif isinstance(shap_values, np.ndarray) and shap_values.ndim == 3:
        shap_values = shap_values[:, :, 1]

    plt.figure(figsize=(12, 8))
    shap.summary_plot(shap_values, X_shap, plot_type="dot", show=False, max_display=20)
    plt.title(f"SHAP Summary — Top 20 Features ({log_dir.name})",
              fontsize=14, fontweight="bold", pad=15)
    plt.tight_layout()
    plt.savefig(log_dir / "shap_summary_beeswarm.png", dpi=150, bbox_inches="tight")
    plt.close()
    tick("shap_summary_beeswarm.png")

    plt.figure(figsize=(11, 7))
    shap.summary_plot(shap_values, X_shap, plot_type="bar", show=False, max_display=20)
    plt.title("SHAP Feature Importance — Mean |SHAP| (Top 20)",
              fontsize=14, fontweight="bold", pad=15)
    plt.tight_layout()
    plt.savefig(log_dir / "shap_summary_bar.png", dpi=150, bbox_inches="tight")
    plt.close()
    tick("shap_summary_bar.png")


# =============================================================================
# PART A — Retrain Dynamic Model
# =============================================================================

def retrain_dynamic(df):
    banner("PART A — Retrain Dynamic Model")

    old_metrics = load_old_metrics(OLD_DYN_RESULTS)
    backup_artefacts(DYN_MODEL_DIR, "dynamic")

    # Features
    y = (df["label"] == "malware").astype(int)
    drop = [c for c in META_COLS if c in df.columns]
    X    = df.drop(columns=drop)

    zero_var = [c for c in X.columns if X[c].nunique() <= 1]
    if zero_var:
        print(f"  Dropping {len(zero_var)} zero-variance columns")
        X = X.drop(columns=zero_var)
    feature_cols = list(X.columns)

    scaler   = StandardScaler()
    X_scaled = pd.DataFrame(scaler.fit_transform(X), columns=feature_cols)

    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y, test_size=TEST_SIZE, random_state=SEED, stratify=y
    )
    print(f"  Train : {len(X_train)}  Test : {len(X_test)}")

    neg = (y_train == 0).sum(); pos = (y_train == 1).sum()
    spw = neg / pos if pos > 0 else 1.0
    print(f"  Benign: {neg}  Malware: {pos}  scale_pos_weight: {spw:.2f}")

    model   = train_xgboost(X_train, X_test, y_train, y_test, spw, n_estimators=400)
    metrics = evaluate(model, X_test, y_test, ["Benign", "Malware"])

    cv        = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    cv_scores = cross_val_score(model, X_scaled, y, cv=cv, scoring="f1", n_jobs=-1)

    print(f"\n{metrics['report']}")
    print(f"  5-Fold CV F1: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    # Save artefacts
    DYN_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    DYN_LOG_DIR.mkdir(parents=True, exist_ok=True)

    joblib.dump(model,  DYN_MODEL_DIR / "dynamic_model.pkl")
    joblib.dump(scaler, DYN_MODEL_DIR / "dynamic_scaler.pkl")
    (DYN_MODEL_DIR / "dynamic_feature_columns.json").write_text(
        json.dumps(feature_cols, indent=2)
    )

    assert hasattr(model, "feature_names_in_"), \
        "ERROR: model missing feature_names_in_ — will break dynamic_pipeline.py"
    tick(f"dynamic_model.pkl  ({len(feature_cols)} features, feature_names_in_ ✓)")
    tick("dynamic_scaler.pkl")
    tick("dynamic_feature_columns.json")

    results = {
        "f1": metrics["f1"], "roc_auc": metrics["roc_auc"],
        "avg_precision": metrics["avg_prec"],
        "cv_f1_mean": float(cv_scores.mean()), "cv_f1_std": float(cv_scores.std()),
        "feature_count": len(feature_cols),
        "train_samples": int(len(X_train)), "test_samples": int(len(X_test)),
        "dataset": "dynamic_dataset_expanded.csv",
    }
    (DYN_LOG_DIR / "dynamic_model_results.json").write_text(json.dumps(results, indent=2))

    report_txt = (
        "DYNAMIC MALWARE CLASSIFIER — CLASSIFICATION REPORT (EXPANDED DATASET)\n"
        + "=" * 65 + "\n\n"
        + metrics["report"]
        + f"\n5-Fold CV F1 : {cv_scores.mean():.4f} ± {cv_scores.std():.4f}\n"
        + f"ROC-AUC      : {metrics['roc_auc']:.4f}\n"
        + f"Avg Precision: {metrics['avg_prec']:.4f}\n"
    )
    (DYN_LOG_DIR / "classification_report.txt").write_text(report_txt)

    save_plots(metrics, DYN_LOG_DIR, "Dynamic Malware Classifier (Expanded)", ["Benign", "Malware"])
    save_shap(model, X_test, feature_cols, DYN_LOG_DIR / "dynamic_shap",
              {0: "Benign", 1: "Malware"})

    return results, old_metrics, cv_scores


# =============================================================================
# PART B — Retrain Evasion Model
# =============================================================================

def retrain_evasion(df):
    banner("PART B — Retrain Evasion Model")

    old_metrics = load_old_metrics(OLD_EVAS_RESULTS)
    backup_artefacts(EVAS_MODEL_DIR, "evasion")

    # Derive evasion label (identical logic to original evasion_classifier.py)
    for col in EVASION_BOOL_COLS:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype(int)

    evade_score_flag = (df["evade_score"] >= 1).astype(int) if "evade_score" in df.columns else 0
    bool_flag        = df[[c for c in EVASION_BOOL_COLS if c in df.columns]].max(axis=1)
    sleep_flag       = (df["evade_sleep_calls_count"] > 0).astype(int) if "evade_sleep_calls_count" in df.columns else 0
    df["evasion_label"] = ((evade_score_flag | bool_flag | sleep_flag) > 0).astype(int)

    n_evasive     = int((df["evasion_label"] == 1).sum())
    n_non_evasive = int((df["evasion_label"] == 0).sum())
    print(f"  Evasive: {n_evasive}   Non-evasive: {n_non_evasive}")

    if n_evasive < 20 or n_non_evasive < 20:
        raise RuntimeError("Insufficient samples in one class — check evade_* columns.")

    EXCLUDE = META_COLS | set(EVASION_BOOL_COLS) | {"evasion_label"}
    feature_cols = [c for c in df.columns if c not in EXCLUDE]

    X = df[feature_cols].apply(pd.to_numeric, errors="coerce").fillna(0)
    y = df["evasion_label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=TEST_SIZE, random_state=SEED, stratify=y
    )
    scaler     = StandardScaler()
    X_train_sc = pd.DataFrame(scaler.fit_transform(X_train), columns=feature_cols)
    X_test_sc  = pd.DataFrame(scaler.transform(X_test),      columns=feature_cols)

    print(f"  Train : {len(X_train)}  Test : {len(X_test)}")

    spw   = n_non_evasive / n_evasive if n_evasive > 0 else 1.0
    print(f"  scale_pos_weight: {spw:.2f}")

    model   = train_xgboost(X_train_sc, X_test_sc, y_train, y_test, spw, n_estimators=300)
    metrics = evaluate(model, X_test_sc, y_test, ["Non-Evasive", "Evasive"])

    cv        = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    cv_scores = cross_val_score(model, X_train_sc, y_train, cv=cv, scoring="f1", n_jobs=-1)

    print(f"\n{metrics['report']}")
    print(f"  5-Fold CV F1: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    # Save artefacts
    EVAS_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    EVAS_LOG_DIR.mkdir(parents=True, exist_ok=True)

    joblib.dump(model,  EVAS_MODEL_DIR / "evasion_model.pkl")
    joblib.dump(scaler, EVAS_MODEL_DIR / "evasion_scaler.pkl")
    (EVAS_MODEL_DIR / "evasion_feature_columns.json").write_text(
        json.dumps(feature_cols, indent=2)
    )

    assert list(model.feature_names_in_) == feature_cols, \
        "Feature name mismatch between model and saved JSON!"
    tick(f"evasion_model.pkl  ({len(feature_cols)} features, feature_names_in_ ✓)")
    tick("evasion_scaler.pkl")
    tick("evasion_feature_columns.json")

    results = {
        "f1": metrics["f1"], "roc_auc": metrics["roc_auc"],
        "avg_precision": metrics["avg_prec"],
        "cv_f1_mean": float(cv_scores.mean()), "cv_f1_std": float(cv_scores.std()),
        "feature_count": len(feature_cols),
        "train_samples": int(len(X_train)), "test_samples": int(len(X_test)),
        "n_evasive": n_evasive, "n_non_evasive": n_non_evasive,
        "dataset": "dynamic_dataset_expanded.csv",
    }
    (EVAS_LOG_DIR / "evasion_model_results.json").write_text(json.dumps(results, indent=2))

    report_txt = (
        "EVASION CLASSIFIER — CLASSIFICATION REPORT (EXPANDED DATASET)\n"
        + "=" * 60 + "\n\n"
        + metrics["report"]
        + f"\n5-Fold CV F1 : {cv_scores.mean():.4f} ± {cv_scores.std():.4f}\n"
        + f"ROC-AUC      : {metrics['roc_auc']:.4f}\n"
        + f"Avg Precision: {metrics['avg_prec']:.4f}\n"
    )
    (EVAS_LOG_DIR / "classification_report.txt").write_text(report_txt)

    save_plots(metrics, EVAS_LOG_DIR, "Evasion Classifier (Expanded)", ["Non-Evasive", "Evasive"])
    save_shap(model, X_test_sc, feature_cols, EVAS_LOG_DIR,
              {0: "Non-Evasive", 1: "Evasive"})

    return results, old_metrics, cv_scores


# =============================================================================
# COMPARISON TABLE
# =============================================================================

def print_comparison(dyn_new, dyn_old, evas_new, evas_old):
    banner("BEFORE / AFTER COMPARISON")

    def fmt(val, old_val, key):
        new_v = val.get(key, 0)
        if old_val:
            old_v = old_val.get(key, 0)
            delta = new_v - old_v
            arrow = "▲" if delta > 0 else ("▼" if delta < 0 else "─")
            return f"{new_v:.4f}  ({arrow}{abs(delta):.4f})"
        return f"{new_v:.4f}  (no baseline)"

    rows = [
        ("",               "DYNAMIC MODEL",                   "EVASION MODEL"),
        ("Metric",         "Old → New",                       "Old → New"),
        ("─"*14,           "─"*30,                            "─"*30),
        ("F1",             fmt(dyn_new,  dyn_old,  "f1"),     fmt(evas_new, evas_old, "f1")),
        ("ROC-AUC",        fmt(dyn_new,  dyn_old,  "roc_auc"),fmt(evas_new, evas_old, "roc_auc")),
        ("Avg Precision",  fmt(dyn_new,  dyn_old,  "avg_precision"), fmt(evas_new, evas_old, "avg_precision")),
        ("CV F1 mean",     fmt(dyn_new,  dyn_old,  "cv_f1_mean"),    fmt(evas_new, evas_old, "cv_f1_mean")),
        ("Train samples",
         f"{dyn_new['train_samples']}  (was {dyn_old['train_samples'] if dyn_old else '?'})",
         f"{evas_new['train_samples']}  (was {evas_old['train_samples'] if evas_old else '?'})"),
    ]

    col_w = [16, 36, 36]
    for row in rows:
        print("  " + "".join(str(c).ljust(w) for c, w in zip(row, col_w)))

    print(f"""
  Key takeaway
  ─────────────────────────────────────────────────────────
  Dynamic model now trained on {dyn_new['train_samples'] + dyn_new['test_samples']} samples
  (990 benign including complex real-world software).
  The false-positive issue on Firefox/AnyDesk/compilers
  should be significantly reduced.

  Next steps
  ─────────────────────────────────────────────────────────
  1. Smoke-test with known FP files:
       curl -X POST http://localhost:8000/analyze -F "file=@/path/to/firefox.exe"
  2. Check decision_engine.py threshold (static_benign_threshold=0.10 ✓ already set)
  3. Run full regression on your test set if you have labelled holdout files
  4. If evasion CV F1 looks low, inspect evade_* column distributions in
     the expanded dataset — more benign complex files may have diluted the signal
""")


# =============================================================================
# MAIN
# =============================================================================

def main():
    print(SEP)
    print("  Malwise — Retrain on Expanded Dataset")
    print(f"  Dataset : {INPUT_CSV}")
    print(SEP)

    df = load_expanded_dataset()

    dyn_new,  dyn_old,  dyn_cv  = retrain_dynamic(df.copy())
    evas_new, evas_old, evas_cv = retrain_evasion(df.copy())

    print_comparison(dyn_new, dyn_old, evas_new, evas_old)


if __name__ == "__main__":
    main()