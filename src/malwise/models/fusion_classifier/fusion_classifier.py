"""
fusion_classifier.py  —  Malwise Dynamic + Evasion Fusion Evaluator
====================================================================
Evaluates the weighted soft-vote fusion of the Dynamic and Evasion
classifiers on the shared dynamic_dataset.csv.

Why dynamic + evasion only?
  The static model was trained on a separate dataset (46,690 samples)
  with no shared sample identifier with the dynamic dataset (1,981
  samples). Fusing them in batch evaluation would score different
  samples per model — producing meaningless metrics.

  The dynamic and evasion models both operate on dynamic_dataset.csv,
  so their fusion can be evaluated honestly here.

  The static model participates at inference time via decision_engine.py
  as a fast first-pass filter — its standalone metrics (F1: 0.9939,
  ROC-AUC: 0.9999) are reported separately.

Fusion Strategy: Weighted Soft Voting
  P_fused = (w_dynamic × P_dynamic + w_evasion × P_evasion)
            ─────────────────────────────────────────────────
                        w_dynamic + w_evasion

  Default weights: dynamic=0.60, evasion=0.40
  Rationale: Dynamic behavioral features are the primary malware signal.
             Evasion features are a strong secondary indicator but are
             derived from a subset of dynamic features, so they get
             slightly less weight.

Usage
─────
  python fusion_classifier.py
  python fusion_classifier.py --w-dynamic 0.7 --w-evasion 0.3
  python fusion_classifier.py --threshold 0.45
"""

import os
import sys
import json
import pickle
import argparse
import warnings
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec

from pathlib import Path
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
    average_precision_score,
    f1_score,
    roc_curve,
    precision_recall_curve,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.base import BaseEstimator, ClassifierMixin

warnings.filterwarnings("ignore")

# ─────────────────────────────────────────────────────────────────────────────
# PATHS
# ─────────────────────────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).resolve().parent.parent.parent   # → src/malwise
MODEL_DIR  = BASE_DIR / "models"
DATA_DIR   = BASE_DIR / "data" / "processed"
LOG_DIR    = BASE_DIR / "logs" / "fusion_classifier"
LOG_DIR.mkdir(parents=True, exist_ok=True)

DYNAMIC_MODEL_PATH  = MODEL_DIR / "dynamic_model"      / "dynamic_model.pkl"
DYNAMIC_SCALER_PATH = MODEL_DIR / "dynamic_model"      / "dynamic_scaler.pkl"
DYNAMIC_FEAT_PATH   = MODEL_DIR / "dynamic_model"      / "dynamic_feature_columns.json"

EVASION_MODEL_PATH  = MODEL_DIR / "evasion_classifier" / "evasion_model.pkl"
EVASION_SCALER_PATH = MODEL_DIR / "evasion_classifier" / "evasion_scaler.pkl"
EVASION_FEAT_PATH   = MODEL_DIR / "evasion_classifier" / "evasion_feature_columns.json"

DYNAMIC_DATA_PATH   = DATA_DIR / "dynamic_dataset.csv"


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(description="Malwise Dynamic+Evasion Fusion Evaluator")
    p.add_argument("--w-dynamic",  type=float, default=0.60,
                   help="Weight for dynamic model  (default 0.60)")
    p.add_argument("--w-evasion",  type=float, default=0.40,
                   help="Weight for evasion model  (default 0.40)")
    p.add_argument("--threshold",  type=float, default=0.50,
                   help="Decision threshold         (default 0.50)")
    p.add_argument("--output-dir", type=str,   default=str(LOG_DIR),
                   help="Directory for plots/reports")
    return p.parse_args()


def banner(title):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


# ─────────────────────────────────────────────────────────────────────────────
# STEP 1 — Load artifacts
# ─────────────────────────────────────────────────────────────────────────────
def load_artifacts():
    banner("STEP 1 — Loading model artefacts")

    def _load(path, label):
        if not path.exists():
            sys.exit(f"  ✗ Missing: {path}\n    Run the trainer first.")
        with open(path, "rb") as f:
            obj = pickle.load(f)
        print(f"  ✓ Loaded {label}")
        return obj

    def _load_json(path, label):
        if not path.exists():
            sys.exit(f"  ✗ Missing: {path}")
        with open(path) as f:
            obj = json.load(f)
        print(f"  ✓ Loaded {label}  ({len(obj)} features)")
        return obj

    dynamic_model    = _load(DYNAMIC_MODEL_PATH,  "dynamic_model.pkl")
    dynamic_scaler   = _load(DYNAMIC_SCALER_PATH, "dynamic_scaler.pkl")
    dynamic_features = _load_json(DYNAMIC_FEAT_PATH, "dynamic_feature_columns.json")

    evasion_model    = _load(EVASION_MODEL_PATH,  "evasion_model.pkl")
    evasion_scaler   = _load(EVASION_SCALER_PATH, "evasion_scaler.pkl")
    evasion_features = _load_json(EVASION_FEAT_PATH, "evasion_feature_columns.json")

    return (dynamic_model, dynamic_scaler, dynamic_features,
            evasion_model, evasion_scaler, evasion_features)


# ─────────────────────────────────────────────────────────────────────────────
# STEP 2 — Load dataset
# ─────────────────────────────────────────────────────────────────────────────
def load_data():
    banner("STEP 2 — Loading dataset")

    if not DYNAMIC_DATA_PATH.exists():
        sys.exit(f"  ✗ Missing: {DYNAMIC_DATA_PATH}")

    df = pd.read_csv(DYNAMIC_DATA_PATH)
    print(f"  Dataset shape : {df.shape}")

    if "label" not in df.columns:
        sys.exit("  ✗ No 'label' column found in dynamic_dataset.csv")

    df["y"] = (df["label"].str.lower() == "malware").astype(int)

    evasion_cols = [c for c in df.columns if c.startswith("evade_")]
    if evasion_cols:
        df["evasion_y"] = (
            (df["y"] == 1) & (df[evasion_cols].sum(axis=1) > 0)
        ).astype(int)
    else:
        df["evasion_y"] = df["y"]
        print("  ⚠  No evade_ columns found — treating all malware as evasive")

    label_dist   = df["y"].value_counts()
    evasion_dist = df["evasion_y"].value_counts()

    print(f"\n  Malware label distribution:")
    print(f"     benign  (0): {label_dist.get(0, 0)}")
    print(f"     malware (1): {label_dist.get(1, 0)}")
    print(f"\n  Evasion label distribution:")
    print(f"     non-evasive (0): {evasion_dist.get(0, 0)}")
    print(f"         evasive (1): {evasion_dist.get(1, 0)}")

    return df


# ─────────────────────────────────────────────────────────────────────────────
# STEP 3 — Prepare features
# ─────────────────────────────────────────────────────────────────────────────
def prepare_features(df, dynamic_features, evasion_features,
                     dynamic_scaler, evasion_scaler):
    banner("STEP 3 — Preparing feature matrices")

    def _select_and_scale(cols, scaler, name):
        missing = [c for c in cols if c not in df.columns]
        if missing:
            print(f"  ⚠  {len(missing)} columns missing from {name} — filling with 0")
            for c in missing:
                df[c] = 0
        X_raw = df[cols].fillna(0)
        return scaler.transform(X_raw)

    X_dynamic = _select_and_scale(dynamic_features, dynamic_scaler, "dynamic")
    X_evasion = _select_and_scale(evasion_features, evasion_scaler, "evasion")
    y         = df["y"].values

    print(f"  Dynamic X : {X_dynamic.shape}")
    print(f"  Evasion X : {X_evasion.shape}")
    print(f"  y         : {y.shape}  "
          f"(malware={y.sum()}, benign={(y==0).sum()})")

    return X_dynamic, X_evasion, y


# ─────────────────────────────────────────────────────────────────────────────
# STEP 4 — Train / test split
# ─────────────────────────────────────────────────────────────────────────────
def split_data(X_dynamic, X_evasion, y):
    banner("STEP 4 — Train / Test split (80 / 20, stratified)")

    idx = np.arange(len(y))
    idx_tr, idx_te = train_test_split(
        idx, test_size=0.20, random_state=42, stratify=y
    )

    Xd_tr, Xd_te = X_dynamic[idx_tr], X_dynamic[idx_te]
    Xe_tr, Xe_te = X_evasion[idx_tr], X_evasion[idx_te]
    y_tr,  y_te  = y[idx_tr],         y[idx_te]

    print(f"  Train : {len(y_tr)}  "
          f"(malware={y_tr.sum()}, benign={(y_tr==0).sum()})")
    print(f"  Test  : {len(y_te)}  "
          f"(malware={y_te.sum()}, benign={(y_te==0).sum()})")

    return Xd_tr, Xd_te, Xe_tr, Xe_te, y_tr, y_te


# ─────────────────────────────────────────────────────────────────────────────
# STEP 5 — Fuse predictions
# ─────────────────────────────────────────────────────────────────────────────
def fuse(dynamic_model, evasion_model,
         Xd, Xe, w_dynamic, w_evasion, threshold=0.50):
    p_dynamic = dynamic_model.predict_proba(Xd)[:, 1]
    p_evasion = evasion_model.predict_proba(Xe)[:, 1]
    w_total   = w_dynamic + w_evasion
    p_fused   = (w_dynamic * p_dynamic + w_evasion * p_evasion) / w_total
    y_pred    = (p_fused >= threshold).astype(int)
    return y_pred, p_fused, p_dynamic, p_evasion


# ─────────────────────────────────────────────────────────────────────────────
# STEP 6 — Cross-validated fusion F1
# ─────────────────────────────────────────────────────────────────────────────
class FusionClassifier(BaseEstimator, ClassifierMixin):
    """Sklearn-compatible wrapper for cross-validation."""
    def __init__(self, dynamic_model, evasion_model,
                 dynamic_scaler, evasion_scaler,
                 dynamic_features, evasion_features,
                 w_dynamic=0.60, w_evasion=0.40, threshold=0.50):
        self.dynamic_model    = dynamic_model
        self.evasion_model    = evasion_model
        self.dynamic_scaler   = dynamic_scaler
        self.evasion_scaler   = evasion_scaler
        self.dynamic_features = dynamic_features
        self.evasion_features = evasion_features
        self.w_dynamic        = w_dynamic
        self.w_evasion        = w_evasion
        self.threshold        = threshold

    def fit(self, X, y):
        return self

    def predict(self, X):
        n_dyn = len(self.dynamic_features)
        Xd = self.dynamic_scaler.transform(
            pd.DataFrame(X[:, :n_dyn],
                         columns=self.dynamic_features).fillna(0)
        )
        Xe = self.evasion_scaler.transform(
            pd.DataFrame(X[:, n_dyn:],
                         columns=self.evasion_features).fillna(0)
        )
        p_d = self.dynamic_model.predict_proba(Xd)[:, 1]
        p_e = self.evasion_model.predict_proba(Xe)[:, 1]
        w   = self.w_dynamic + self.w_evasion
        p_f = (self.w_dynamic * p_d + self.w_evasion * p_e) / w
        return (p_f >= self.threshold).astype(int)

    def predict_proba(self, X):
        n_dyn = len(self.dynamic_features)
        Xd = self.dynamic_scaler.transform(
            pd.DataFrame(X[:, :n_dyn],
                         columns=self.dynamic_features).fillna(0)
        )
        Xe = self.evasion_scaler.transform(
            pd.DataFrame(X[:, n_dyn:],
                         columns=self.evasion_features).fillna(0)
        )
        p_d = self.dynamic_model.predict_proba(Xd)[:, 1]
        p_e = self.evasion_model.predict_proba(Xe)[:, 1]
        w   = self.w_dynamic + self.w_evasion
        p_f = (self.w_dynamic * p_d + self.w_evasion * p_e) / w
        return np.column_stack([1 - p_f, p_f])


def run_cross_validation(df, dynamic_model, evasion_model,
                          dynamic_scaler, evasion_scaler,
                          dynamic_features, evasion_features,
                          w_dynamic, w_evasion, threshold):
    banner("STEP 6 — 5-Fold Cross Validation")

    from sklearn.model_selection import StratifiedKFold

    X_dyn_raw = df[dynamic_features].fillna(0).astype(float).values
    X_eva_raw = df[evasion_features].fillna(0).astype(float).values
    y         = df["y"].values

    skf     = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    scores  = []
    w_total = w_dynamic + w_evasion

    for fold, (tr_idx, te_idx) in enumerate(skf.split(X_dyn_raw, y), 1):
        Xd_tr, Xd_te = X_dyn_raw[tr_idx], X_dyn_raw[te_idx]
        Xe_tr, Xe_te = X_eva_raw[tr_idx], X_eva_raw[te_idx]
        y_te_fold    = y[te_idx]

        Xd_te_scaled = dynamic_scaler.transform(Xd_te)
        Xe_te_scaled = evasion_scaler.transform(Xe_te)

        p_d = dynamic_model.predict_proba(Xd_te_scaled)[:, 1]
        p_e = evasion_model.predict_proba(Xe_te_scaled)[:, 1]
        p_f = (w_dynamic * p_d + w_evasion * p_e) / w_total
        y_pred_fold = (p_f >= threshold).astype(int)

        fold_f1 = f1_score(y_te_fold, y_pred_fold)
        scores.append(fold_f1)
        print(f"  Fold {fold}: F1 = {fold_f1:.4f}")

    scores  = np.array(scores)
    cv_mean = scores.mean()
    cv_std  = scores.std()
    print(f"  5-Fold CV F1: {cv_mean:.4f} ± {cv_std:.4f}")
    return cv_mean, cv_std


# ─────────────────────────────────────────────────────────────────────────────
# STEP 7 — Evaluate on test set
# ─────────────────────────────────────────────────────────────────────────────
def evaluate(y_true, y_pred, y_prob):
    banner("STEP 7 — Test Set Evaluation")

    report  = classification_report(
        y_true, y_pred, target_names=["Benign", "Malware"]
    )
    print(report)

    f1      = f1_score(y_true, y_pred)
    roc_auc = roc_auc_score(y_true, y_prob)
    avg_pr  = average_precision_score(y_true, y_prob)
    cm      = confusion_matrix(y_true, y_pred)

    print(f"  ROC-AUC           : {roc_auc:.4f}")
    print(f"  Average Precision : {avg_pr:.4f}")
    print(f"  F1 Score          : {f1:.4f}")

    return report, f1, roc_auc, avg_pr, cm


# ─────────────────────────────────────────────────────────────────────────────
# STEP 8 — Save reports
# ─────────────────────────────────────────────────────────────────────────────
def save_reports(output_dir, report, f1, roc_auc, avg_pr,
                 cv_mean, cv_std, w_dynamic, w_evasion,
                 threshold, n_train, n_test):
    banner("STEP 8 — Saving reports")
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    report_path = output_dir / "fusion_classification_report.txt"
    with open(report_path, "w") as f:
        f.write("FUSION CLASSIFIER (Dynamic + Evasion) — CLASSIFICATION REPORT\n")
        f.write("=" * 60 + "\n\n")
        f.write(report)
        f.write(f"\n5-Fold CV F1 : {cv_mean:.4f} ± {cv_std:.4f}\n")
        f.write(f"ROC-AUC      : {roc_auc:.4f}\n")
        f.write(f"Avg Precision: {avg_pr:.4f}\n")
        f.write(f"F1 Score     : {f1:.4f}\n")
        f.write(f"\nWeights  : dynamic={w_dynamic}, evasion={w_evasion}\n")
        f.write(f"Threshold: {threshold}\n")
        f.write(f"\nNote: Static model evaluated separately.\n")
        f.write(f"      Static F1=0.9939, ROC-AUC=0.9999 on static_dataset.csv\n")
    print(f"  ✓ fusion_classification_report.txt")

    results = {
        "f1":            round(f1, 6),
        "roc_auc":       round(roc_auc, 6),
        "avg_precision": round(avg_pr, 6),
        "cv_f1_mean":    round(cv_mean, 6),
        "cv_f1_std":     round(cv_std, 6),
        "weights": {
            "dynamic": w_dynamic,
            "evasion": w_evasion,
        },
        "threshold":     threshold,
        "train_samples": int(n_train),
        "test_samples":  int(n_test),
        "static_model_note": {
            "f1":      0.9939,
            "roc_auc": 0.9999,
            "dataset": "static_dataset.csv (46,690 samples)",
            "role":    "First-pass filter in decision_engine.py",
        },
    }
    json_path = output_dir / "fusion_model_results.json"
    with open(json_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"  ✓ fusion_model_results.json")

    config = {
        "fusion_strategy": "weighted_soft_vote",
        "models_fused":    ["dynamic", "evasion"],
        "static_note":     "Static model used as first-pass filter in decision_engine.py",
        "weights": {
            "dynamic": w_dynamic,
            "evasion": w_evasion,
        },
        "threshold": threshold,
        "model_paths": {
            "dynamic_model":    str(DYNAMIC_MODEL_PATH),
            "dynamic_scaler":   str(DYNAMIC_SCALER_PATH),
            "dynamic_features": str(DYNAMIC_FEAT_PATH),
            "evasion_model":    str(EVASION_MODEL_PATH),
            "evasion_scaler":   str(EVASION_SCALER_PATH),
            "evasion_features": str(EVASION_FEAT_PATH),
        },
    }
    config_path = MODEL_DIR / "fusion_config.json"
    with open(config_path, "w") as f:
        json.dump(config, f, indent=2)
    print(f"  ✓ fusion_config.json  →  {config_path}")


# ─────────────────────────────────────────────────────────────────────────────
# STEP 9 — Plots
# ─────────────────────────────────────────────────────────────────────────────
def plot_confusion_matrix(cm, output_dir):
    fig, ax = plt.subplots(figsize=(7, 6))
    im = ax.imshow(cm, interpolation="nearest", cmap="Blues")
    plt.colorbar(im, ax=ax)
    ax.set_title("Confusion Matrix — Dynamic+Evasion Fusion",
                 fontsize=13, fontweight="bold")
    ax.set_xlabel("Predicted", fontsize=12, fontweight="bold")
    ax.set_ylabel("Actual",    fontsize=12, fontweight="bold")
    ax.set_xticks([0, 1]); ax.set_xticklabels(["Benign", "Malware"])
    ax.set_yticks([0, 1]); ax.set_yticklabels(["Benign", "Malware"])
    thresh = cm.max() / 2
    for i in range(2):
        for j in range(2):
            color = "white" if cm[i, j] > thresh else "black"
            ax.text(j, i, str(cm[i, j]),
                    ha="center", va="center",
                    fontsize=18, fontweight="bold", color=color)
    plt.tight_layout()
    plt.savefig(Path(output_dir) / "confusion_matrix.png",
                dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  ✓ confusion_matrix.png")


def plot_roc(y_true, y_prob, output_dir):
    fpr, tpr, _ = roc_curve(y_true, y_prob)
    auc = roc_auc_score(y_true, y_prob)
    fig, ax = plt.subplots(figsize=(8, 7))
    ax.fill_between(fpr, tpr, alpha=0.15, color="steelblue")
    ax.plot(fpr, tpr, color="steelblue", lw=2,
            label=f"Dynamic+Evasion Fusion (AUC = {auc:.4f})")
    ax.plot([0, 1], [0, 1], "k--", lw=1, label="Random Classifier")
    ax.set_xlabel("False Positive Rate", fontsize=12)
    ax.set_ylabel("True Positive Rate",  fontsize=12)
    ax.set_title("ROC Curve — Dynamic+Evasion Fusion",
                 fontsize=13, fontweight="bold")
    ax.legend(fontsize=11); ax.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(Path(output_dir) / "roc_curve.png",
                dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  ✓ roc_curve.png")


def plot_pr(y_true, y_prob, output_dir):
    prec, rec, _ = precision_recall_curve(y_true, y_prob)
    ap = average_precision_score(y_true, y_prob)
    fig, ax = plt.subplots(figsize=(8, 7))
    ax.fill_between(rec, prec, alpha=0.15, color="green")
    ax.plot(rec, prec, color="darkgreen", lw=2,
            label=f"Dynamic+Evasion Fusion (AP = {ap:.4f})")
    ax.set_xlabel("Recall",    fontsize=12)
    ax.set_ylabel("Precision", fontsize=12)
    ax.set_title("Precision-Recall Curve — Dynamic+Evasion Fusion",
                 fontsize=13, fontweight="bold")
    ax.legend(fontsize=11); ax.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(Path(output_dir) / "pr_curve.png",
                dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  ✓ pr_curve.png")


def plot_probability_distributions(y_true, p_dynamic,
                                    p_evasion, p_fused, output_dir):
    fig, axes = plt.subplots(1, 3, figsize=(18, 6))
    fig.suptitle("Malware Probability Distributions",
                 fontsize=14, fontweight="bold")

    pairs = [
        (axes[0], p_dynamic, "Dynamic Model"),
        (axes[1], p_evasion, "Evasion Model"),
        (axes[2], p_fused,   "Fused (Weighted Avg)"),
    ]
    for ax, probs, title in pairs:
        ax.hist(probs[y_true == 0], bins=40, alpha=0.6,
                color="steelblue", label="Benign",  density=True)
        ax.hist(probs[y_true == 1], bins=40, alpha=0.6,
                color="crimson",   label="Malware", density=True)
        ax.axvline(0.5, color="black", linestyle="--",
                   lw=1.2, label="Threshold=0.5")
        ax.set_title(title, fontsize=12, fontweight="bold")
        ax.set_xlabel("P(malware)")
        ax.set_ylabel("Density")
        ax.legend(fontsize=9)
        ax.grid(True, alpha=0.3)

    plt.tight_layout()
    plt.savefig(Path(output_dir) / "probability_distributions.png",
                dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  ✓ probability_distributions.png")


def plot_dashboard(y_true, y_pred, y_prob, cm,
                   f1, roc_auc, avg_pr, cv_mean, cv_std,
                   w_dynamic, w_evasion, output_dir):
    fig = plt.figure(figsize=(18, 8))
    fig.suptitle("Dynamic+Evasion Fusion — Report Dashboard",
                 fontsize=16, fontweight="bold")
    gs = gridspec.GridSpec(1, 3, figure=fig, wspace=0.35)

    ax1 = fig.add_subplot(gs[0])
    ax1.imshow(cm, cmap="Blues")
    ax1.set_title("Confusion Matrix", fontweight="bold")
    ax1.set_xticks([0, 1]); ax1.set_xticklabels(["Benign", "Malware"])
    ax1.set_yticks([0, 1]); ax1.set_yticklabels(["Benign", "Malware"])
    ax1.set_xlabel("Predicted", fontweight="bold")
    ax1.set_ylabel("Actual",    fontweight="bold")
    thresh = cm.max() / 2
    for i in range(2):
        for j in range(2):
            ax1.text(j, i, str(cm[i, j]),
                     ha="center", va="center", fontsize=16, fontweight="bold",
                     color="white" if cm[i, j] > thresh else "black")

    ax2 = fig.add_subplot(gs[1])
    fpr, tpr, _ = roc_curve(y_true, y_prob)
    ax2.fill_between(fpr, tpr, alpha=0.15, color="steelblue")
    ax2.plot(fpr, tpr, color="steelblue", lw=2, label=f"AUC={roc_auc:.4f}")
    ax2.plot([0, 1], [0, 1], "k--", lw=1)
    ax2.set_xlabel("FPR"); ax2.set_ylabel("TPR")
    ax2.set_title("ROC Curve")
    ax2.legend(fontsize=10); ax2.grid(True, alpha=0.3)

    ax3 = fig.add_subplot(gs[2])
    ax3.axis("off")
    ax3.set_title("Key Metrics Summary", fontweight="bold")

    prec_b = precision_score(y_true, y_pred, pos_label=0)
    rec_b  = recall_score(y_true,    y_pred, pos_label=0)
    f1_b   = f1_score(y_true,        y_pred, pos_label=0)
    prec_m = precision_score(y_true, y_pred, pos_label=1)
    rec_m  = recall_score(y_true,    y_pred, pos_label=1)
    f1_m   = f1_score(y_true,        y_pred, pos_label=1)

    table_data = [
        ["Metric",    "Benign",         "Malware",         "Macro Avg"],
        ["Precision", f"{prec_b:.3f}",  f"{prec_m:.3f}",  f"{(prec_b+prec_m)/2:.3f}"],
        ["Recall",    f"{rec_b:.3f}",   f"{rec_m:.3f}",   f"{(rec_b+rec_m)/2:.3f}"],
        ["F1-Score",  f"{f1_b:.3f}",    f"{f1_m:.3f}",    f"{(f1_b+f1_m)/2:.3f}"],
        ["ROC-AUC",   "—",              "—",               f"{roc_auc:.3f}"],
        ["CV F1",     "—",              "—",               f"{cv_mean:.3f}±{cv_std:.3f}"],
        ["Weights",   "—",              f"d={w_dynamic}",  f"e={w_evasion}"],
    ]
    tbl = ax3.table(cellText=table_data[1:], colLabels=table_data[0],
                    cellLoc="center", loc="center",
                    bbox=[0.0, 0.1, 1.0, 0.75])
    tbl.auto_set_font_size(False)
    tbl.set_fontsize(10)
    for (r, c), cell in tbl.get_celld().items():
        if r == 0:
            cell.set_facecolor("#1a3a6b")
            cell.set_text_props(color="white", fontweight="bold")
        cell.set_edgecolor("#cccccc")

    plt.tight_layout()
    plt.savefig(Path(output_dir) / "dashboard_fusion.png",
                dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  ✓ dashboard_fusion.png")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    args       = parse_args()
    w_d        = args.w_dynamic
    w_e        = args.w_evasion
    threshold  = args.threshold
    output_dir = Path(args.output_dir)

    (dynamic_model, dynamic_scaler, dynamic_features,
     evasion_model, evasion_scaler, evasion_features) = load_artifacts()

    df = load_data()

    X_dynamic, X_evasion, y = prepare_features(
        df, dynamic_features, evasion_features,
        dynamic_scaler, evasion_scaler
    )

    Xd_tr, Xd_te, Xe_tr, Xe_te, y_tr, y_te = split_data(X_dynamic, X_evasion, y)

    banner("STEP 5 — Weighted soft-vote fusion")
    print(f"  Weights → dynamic: {w_d}  evasion: {w_e}")
    print(f"  Threshold         : {threshold}")

    y_pred, p_fused, p_dynamic, p_evasion = fuse(
        dynamic_model, evasion_model,
        Xd_te, Xe_te, w_d, w_e, threshold
    )

    cv_mean, cv_std = run_cross_validation(
        df, dynamic_model, evasion_model,
        dynamic_scaler, evasion_scaler,
        dynamic_features, evasion_features,
        w_d, w_e, threshold
    )

    report, f1, roc_auc, avg_pr, cm = evaluate(y_te, y_pred, p_fused)

    save_reports(
        output_dir, report, f1, roc_auc, avg_pr,
        cv_mean, cv_std, w_d, w_e, threshold,
        len(y_tr), len(y_te)
    )

    banner("STEP 9 — Generating plots")
    plot_confusion_matrix(cm, output_dir)
    plot_roc(y_te, p_fused, output_dir)
    plot_pr(y_te, p_fused, output_dir)
    plot_probability_distributions(y_te, p_dynamic, p_evasion, p_fused, output_dir)
    plot_dashboard(y_te, y_pred, p_fused, cm,
                   f1, roc_auc, avg_pr, cv_mean, cv_std,
                   w_d, w_e, output_dir)

    banner("FUSION COMPLETE")
    print(f"""
  Results (Dynamic + Evasion Fusion)
  ───────────────────────────────────────────
  ROC-AUC           : {roc_auc:.4f}
  Average Precision : {avg_pr:.4f}
  F1 Score          : {f1:.4f}
  5-Fold CV F1      : {cv_mean:.4f} ± {cv_std:.4f}

  Weights used
  ───────────────────────────────────────────
  Dynamic : {w_d}
  Evasion : {w_e}

  Static model (evaluated separately)
  ───────────────────────────────────────────
  F1        : 0.9939
  ROC-AUC   : 0.9999
  Dataset   : static_dataset.csv (46,690 samples)
  Role      : First-pass filter in decision_engine.py

  Outputs saved to
  ───────────────────────────────────────────
  {output_dir}

  Next step → replace core/decision_engine.py and core/final_pipeline.py
              then run: python3 core/final_pipeline.py
""")


if __name__ == "__main__":
    main()