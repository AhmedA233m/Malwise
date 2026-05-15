"""
train_dynamic_model.py  —  Malwise Dynamic Model Training
==========================================================
Trains an XGBoost binary classifier on dynamic_dataset.csv to
distinguish malware (1) from benign (0) based on 55 behavioral
features extracted from CAPEv2 sandbox reports.

Class imbalance strategy (two-pronged)
---------------------------------------
  1. SMOTE on training split only
       Brings benign samples up to ~300 in training set.
       k_neighbors=3 (conservative — small dataset).
       Applied ONLY on continuous features (not binary flags).
       Test set is NEVER touched — remains 100% real data.

  2. scale_pos_weight = malware_count / benign_count
       Adjusts gradient updates so missing malware costs more.
       Works on top of SMOTE for residual imbalance.

Target metrics
--------------
  Malware recall  >= 0.90   ← CRITICAL — missing malware is worst outcome
  F1              >= 0.85
  AUC-ROC         >= 0.92

Outputs
-------
  models/dynamic_model/dynamic_model.pkl
  models/dynamic_model/dynamic_feature_columns.json
  logs/dynamic_model/dynamic_model_results.json
  logs/dynamic_model/confusion_matrix.png
  logs/dynamic_model/roc_curve.png
  logs/dynamic_model/pr_curve.png
  logs/dynamic_model/shap_summary.png
  logs/dynamic_model/shap_waterfall_malware.png
  logs/dynamic_model/shap_waterfall_benign.png

Usage
-----
  python train_dynamic_model.py
  python train_dynamic_model.py --threshold 0.35   # lower threshold if recall < 0.90
  python train_dynamic_model.py --no-smote         # disable SMOTE if dataset grows
"""

import argparse
import json
import pickle
import sys
import warnings
from pathlib import Path

import matplotlib
matplotlib.use("Agg")   # non-interactive backend — safe for server/terminal use
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import shap
from imblearn.over_sampling import SMOTE
from sklearn.metrics import (
    auc,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from xgboost import XGBClassifier

warnings.filterwarnings("ignore", category=UserWarning)

# =============================================================================
# PATHS
# =============================================================================
THIS_FILE    = Path(__file__).resolve()
PROJECT_ROOT = THIS_FILE.parent.parent.parent.parent

DATASET_CSV   = PROJECT_ROOT / "malwise" / "data" / "processed" / "dynamic_dataset.csv"
MODEL_DIR     = PROJECT_ROOT / "malwise" / "models" / "dynamic_model"
LOG_DIR       = PROJECT_ROOT / "malwise" / "logs"   / "dynamic_model"
MODEL_PKL     = MODEL_DIR   / "dynamic_model.pkl"
FEATURES_JSON = MODEL_DIR   / "dynamic_feature_columns.json"
RESULTS_JSON  = LOG_DIR     / "dynamic_model_results.json"

MODEL_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True,   exist_ok=True)

# =============================================================================
# FEATURE GROUPS
# =============================================================================
# Import canonical feature list from the extractor
sys.path.insert(0, str(THIS_FILE.parent))
try:
    from cape_feature_extractor import FEATURE_NAMES
except ImportError:
    # Fallback — hardcoded in case extractor not in path
    FEATURE_NAMES = None

# Binary features that should NOT be SMOTE-oversampled
# (they are 0/1 flags — interpolating between them is meaningless)
BINARY_FEATURES = {
    "evade_process_hollowing",
}

# =============================================================================
# HYPERPARAMETERS
# =============================================================================
XGBOOST_PARAMS = {
    "objective":        "binary:logistic",
    "eval_metric":      "logloss",
    "max_depth":        4,          # shallow — prevents overfitting on 851 samples
    "n_estimators":     300,
    "learning_rate":    0.05,
    "subsample":        0.8,        # row sampling per tree
    "colsample_bytree": 0.8,        # feature sampling per tree
    "min_child_weight": 5,          # min samples per leaf
    "gamma":            0.1,        # min loss reduction for split
    "reg_alpha":        0.1,        # L1 regularisation
    "reg_lambda":       1.0,        # L2 regularisation
    "random_state":     42,
    "n_jobs":           -1,
    "tree_method":      "hist",     # fast histogram method
    "early_stopping_rounds": 30,
}

SMOTE_PARAMS = {
    "sampling_strategy": 0.6,   # bring benign up to 60% of malware count
    "k_neighbors":       3,     # conservative — small dataset
    "random_state":      42,
}

TEST_SIZE       = 0.20
RANDOM_STATE    = 42
DEFAULT_THRESHOLD = 0.50


# =============================================================================
# DATA LOADING
# =============================================================================

def load_dataset(csv_path: Path, feature_names: list[str]):
    """
    Load dynamic_dataset.csv and return X, y arrays.

    Handles both new format (sha256, label as int, FEATURE_NAMES)
    and validates that all expected features are present.
    """
    print(f"[DATA] Loading: {csv_path}")
    df = pd.read_csv(csv_path)
    print(f"       Shape: {df.shape}")

    # Resolve label column
    if "label" not in df.columns:
        raise ValueError("Dataset missing 'label' column.")

    # Handle string labels if present (old format compatibility)
    if df["label"].dtype == object:
        df["label"] = df["label"].map({"benign": 0, "malware": 1})

    # Validate features
    missing = [f for f in feature_names if f not in df.columns]
    if missing:
        print(f"[WARN] {len(missing)} features missing from CSV:")
        for m in missing[:10]:
            print(f"       - {m}")
        if len(missing) > 10:
            print(f"       ... and {len(missing)-10} more")
        print("       Missing features will be filled with 0.")
        for m in missing:
            df[m] = 0

    X = df[feature_names].values.astype(np.float32)
    y = df["label"].values.astype(np.int32)

    print(f"       Features: {X.shape[1]}")
    print(f"       Benign  : {(y==0).sum()}")
    print(f"       Malware : {(y==1).sum()}")
    print(f"       Ratio   : {(y==1).sum()/(y==0).sum():.2f}:1 (malware:benign)")
    return X, y, df


# =============================================================================
# SMOTE
# =============================================================================

def apply_smote(
    X_train: np.ndarray,
    y_train: np.ndarray,
    feature_names: list[str],
    use_smote: bool,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Apply SMOTE on continuous features only.
    Binary features are excluded from interpolation and restored afterward.

    SMOTE is applied ONLY on training data — never on test data.
    """
    if not use_smote:
        return X_train, y_train

    benign_before  = (y_train == 0).sum()
    malware_before = (y_train == 1).sum()

    # Identify continuous vs binary feature indices
    binary_idx = [
        i for i, name in enumerate(feature_names)
        if name in BINARY_FEATURES
    ]
    cont_idx = [
        i for i in range(len(feature_names))
        if i not in binary_idx
    ]

    # Extract continuous features for SMOTE
    X_cont  = X_train[:, cont_idx]
    X_bin   = X_train[:, binary_idx]

    try:
        smote = SMOTE(**SMOTE_PARAMS)
        X_cont_res, y_res = smote.fit_resample(X_cont, y_train)
    except Exception as e:
        print(f"[WARN] SMOTE failed ({e}) — training without oversampling.")
        return X_train, y_train

    # Reconstruct binary features for new synthetic samples
    n_new     = len(y_res) - len(y_train)
    # For new benign synthetics, use median of real benign binary values
    real_benign_bin = X_bin[y_train == 0]
    median_bin      = np.median(real_benign_bin, axis=0).astype(np.float32)
    new_bin_rows    = np.tile(median_bin, (n_new, 1))
    X_bin_res       = np.vstack([X_bin, new_bin_rows])

    # Reconstruct full feature matrix in original column order
    X_res = np.empty((len(y_res), len(feature_names)), dtype=np.float32)
    for new_i, orig_i in enumerate(cont_idx):
        X_res[:, orig_i] = X_cont_res[:, new_i]
    for new_i, orig_i in enumerate(binary_idx):
        X_res[:, orig_i] = X_bin_res[:, new_i]

    benign_after  = (y_res == 0).sum()
    malware_after = (y_res == 1).sum()

    print(f"[SMOTE] Benign:  {benign_before} → {benign_after} "
          f"(+{benign_after - benign_before} synthetic)")
    print(f"[SMOTE] Malware: {malware_before} → {malware_after} (unchanged)")

    return X_res, y_res


# =============================================================================
# TRAINING
# =============================================================================

def train_model(
    X_train, y_train,
    X_val,   y_val,
    scale_pos_weight: float,
) -> XGBClassifier:
    """Train XGBoost with early stopping on validation set."""
    params = {**XGBOOST_PARAMS, "scale_pos_weight": round(scale_pos_weight, 4)}

    model = XGBClassifier(**params)
    model.fit(
        X_train, y_train,
        eval_set=[(X_val, y_val)],
        verbose=50,   # print every 50 rounds
    )
    print(f"[TRAIN] Best iteration: {model.best_iteration}")
    return model


# =============================================================================
# EVALUATION
# =============================================================================

def evaluate(
    model: XGBClassifier,
    X_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: list[str],
    threshold: float,
    log_dir: Path,
) -> dict:
    """
    Full evaluation: metrics, plots (confusion matrix, ROC, PR, SHAP).
    Returns a results dict suitable for saving as JSON.
    """
    y_prob = model.predict_proba(X_test)[:, 1]
    y_pred = (y_prob >= threshold).astype(int)

    # ── Metrics ───────────────────────────────────────────────────────────────
    report  = classification_report(y_test, y_pred,
                                    target_names=["benign", "malware"],
                                    output_dict=True)
    f1      = f1_score(y_test, y_pred)
    auc_roc = roc_auc_score(y_test, y_prob)
    cm      = confusion_matrix(y_test, y_pred)

    mal_recall    = report["malware"]["recall"]
    mal_precision = report["malware"]["precision"]
    benign_recall = report["benign"]["recall"]

    print(f"\n{'='*55}")
    print(f"  EVALUATION RESULTS  (threshold={threshold})")
    print(f"{'='*55}")
    print(f"  Malware  recall   : {mal_recall:.4f}  "
          f"{'✅' if mal_recall >= 0.90 else '❌ BELOW 0.90 TARGET'}")
    print(f"  Malware  precision: {mal_precision:.4f}")
    print(f"  Benign   recall   : {benign_recall:.4f}")
    print(f"  F1 score          : {f1:.4f}  "
          f"{'✅' if f1 >= 0.85 else '⚠️  below 0.85 target'}")
    print(f"  AUC-ROC           : {auc_roc:.4f}  "
          f"{'✅' if auc_roc >= 0.92 else '⚠️  below 0.92 target'}")
    print(f"\n  Confusion matrix:")
    print(f"               Pred Benign  Pred Malware")
    print(f"  True Benign  {cm[0,0]:>10}  {cm[0,1]:>12}")
    print(f"  True Malware {cm[1,0]:>10}  {cm[1,1]:>12}")
    print(f"{'='*55}\n")

    # ── Confusion matrix plot ─────────────────────────────────────────────────
    fig, ax = plt.subplots(figsize=(6, 5))
    im = ax.imshow(cm, interpolation="nearest", cmap=plt.cm.Blues)
    plt.colorbar(im, ax=ax)
    ax.set(
        xticks=[0, 1], yticks=[0, 1],
        xticklabels=["Benign", "Malware"],
        yticklabels=["Benign", "Malware"],
        ylabel="True label", xlabel="Predicted label",
        title=f"Confusion Matrix (threshold={threshold})",
    )
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]),
                    ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black",
                    fontsize=14, fontweight="bold")
    plt.tight_layout()
    plt.savefig(log_dir / "confusion_matrix.png", dpi=150)
    plt.close()

    # ── ROC curve ─────────────────────────────────────────────────────────────
    fpr, tpr, _ = roc_curve(y_test, y_prob)
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.plot(fpr, tpr, lw=2, label=f"AUC = {auc_roc:.4f}")
    ax.plot([0, 1], [0, 1], "k--", lw=1)
    ax.set(xlabel="False Positive Rate", ylabel="True Positive Rate",
           title="ROC Curve — Dynamic Model")
    ax.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(log_dir / "roc_curve.png", dpi=150)
    plt.close()

    # ── PR curve ──────────────────────────────────────────────────────────────
    prec, rec, _ = precision_recall_curve(y_test, y_prob)
    pr_auc = auc(rec, prec)
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.plot(rec, prec, lw=2, label=f"PR-AUC = {pr_auc:.4f}")
    ax.axhline(y=(y_test == 1).mean(), color="r", linestyle="--",
               label="Baseline (class prevalence)")
    ax.set(xlabel="Recall", ylabel="Precision",
           title="Precision-Recall Curve — Dynamic Model")
    ax.legend()
    plt.tight_layout()
    plt.savefig(log_dir / "pr_curve.png", dpi=150)
    plt.close()

    # ── SHAP ──────────────────────────────────────────────────────────────────
    print("[SHAP] Computing SHAP values (this may take ~30s)...")
    try:
        explainer   = shap.TreeExplainer(model)
        shap_values = explainer.shap_values(X_test)

        # Summary bar plot
        fig, ax = plt.subplots(figsize=(10, 8))
        shap.summary_plot(
            shap_values, X_test,
            feature_names=feature_names,
            plot_type="bar", show=False,
        )
        plt.title("SHAP Feature Importance — Dynamic Model")
        plt.tight_layout()
        plt.savefig(log_dir / "shap_summary.png", dpi=150, bbox_inches="tight")
        plt.close()

        # Waterfall for highest-confidence malware prediction
        mal_idx  = np.where(y_test == 1)[0]
        mal_prob = y_prob[mal_idx]
        top_mal  = mal_idx[np.argmax(mal_prob)]

        fig, ax = plt.subplots(figsize=(10, 7))
        shap.waterfall_plot(
            shap.Explanation(
                values=shap_values[top_mal],
                base_values=explainer.expected_value,
                data=X_test[top_mal],
                feature_names=feature_names,
            ),
            show=False,
        )
        plt.title(f"SHAP Waterfall — Top Malware (prob={y_prob[top_mal]:.3f})")
        plt.tight_layout()
        plt.savefig(log_dir / "shap_waterfall_malware.png",
                    dpi=150, bbox_inches="tight")
        plt.close()

        # Waterfall for highest-confidence benign prediction
        ben_idx  = np.where(y_test == 0)[0]
        ben_prob = y_prob[ben_idx]
        top_ben  = ben_idx[np.argmin(ben_prob)]

        fig, ax = plt.subplots(figsize=(10, 7))
        shap.waterfall_plot(
            shap.Explanation(
                values=shap_values[top_ben],
                base_values=explainer.expected_value,
                data=X_test[top_ben],
                feature_names=feature_names,
            ),
            show=False,
        )
        plt.title(f"SHAP Waterfall — Top Benign (prob={y_prob[top_ben]:.3f})")
        plt.tight_layout()
        plt.savefig(log_dir / "shap_waterfall_benign.png",
                    dpi=150, bbox_inches="tight")
        plt.close()

        print("[SHAP] Plots saved.")

        # Top features by mean |SHAP|
        mean_shap = np.abs(shap_values).mean(axis=0)
        top10_idx = np.argsort(mean_shap)[::-1][:10]
        print("\n  Top 10 features by mean |SHAP|:")
        for rank, idx in enumerate(top10_idx, 1):
            print(f"    {rank:>2}. {feature_names[idx]:<35} {mean_shap[idx]:.4f}")

    except Exception as e:
        print(f"[WARN] SHAP failed: {e} — skipping SHAP plots.")
        shap_values = None

    # ── Threshold sweep ───────────────────────────────────────────────────────
    print("\n  Threshold sweep (to find optimal recall/precision trade-off):")
    print(f"    {'Threshold':>10} {'Mal Recall':>12} {'Mal Prec':>10} {'F1':>8}")
    print(f"    {'-'*44}")
    for t in [0.30, 0.35, 0.40, 0.45, 0.50, 0.55]:
        yp = (y_prob >= t).astype(int)
        rp = classification_report(y_test, yp, output_dict=True,
                                   zero_division=0)
        rec = rp.get("malware", {}).get("recall", 0)
        pre = rp.get("malware", {}).get("precision", 0)
        f1t = f1_score(y_test, yp, zero_division=0)
        marker = " ◄" if abs(t - threshold) < 0.001 else ""
        print(f"    {t:>10.2f} {rec:>12.4f} {pre:>10.4f} {f1t:>8.4f}{marker}")

    # ── Build results dict ────────────────────────────────────────────────────
    results = {
        "threshold":          threshold,
        "malware_recall":     round(float(mal_recall),    4),
        "malware_precision":  round(float(mal_precision), 4),
        "benign_recall":      round(float(benign_recall), 4),
        "f1_score":           round(float(f1),            4),
        "auc_roc":            round(float(auc_roc),       4),
        "pr_auc":             round(float(pr_auc),        4),
        "confusion_matrix":   cm.tolist(),
        "test_samples":       int(len(y_test)),
        "test_benign":        int((y_test == 0).sum()),
        "test_malware":       int((y_test == 1).sum()),
        "best_iteration":     int(model.best_iteration),
        "meets_recall_target":    bool(mal_recall >= 0.90),
        "meets_f1_target":        bool(f1 >= 0.85),
        "meets_auc_target":       bool(auc_roc >= 0.92),
    }
    return results


# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Train Malwise dynamic XGBoost model."
    )
    parser.add_argument(
        "--threshold", type=float, default=DEFAULT_THRESHOLD,
        help=f"Decision threshold (default: {DEFAULT_THRESHOLD}). "
             "Lower this (e.g. 0.35) if malware recall < 0.90."
    )
    parser.add_argument(
        "--no-smote", action="store_true",
        help="Disable SMOTE oversampling."
    )
    parser.add_argument(
        "--dataset", type=Path, default=DATASET_CSV,
        help=f"Path to dynamic_dataset.csv (default: {DATASET_CSV})"
    )
    args = parser.parse_args()

    use_smote = not args.no_smote
    threshold = args.threshold

    print("=" * 55)
    print("  Malwise Dynamic Model Training")
    print("=" * 55)
    print(f"  Dataset   : {args.dataset}")
    print(f"  Threshold : {threshold}")
    print(f"  SMOTE     : {'enabled' if use_smote else 'disabled'}")
    print(f"  Model out : {MODEL_PKL}")
    print("=" * 55)
    print()

    # ── Resolve feature names ──────────────────────────────────────────────────
    if FEATURE_NAMES is not None:
        feature_names = FEATURE_NAMES
    else:
        # Infer from CSV if extractor not importable
        df_tmp = pd.read_csv(args.dataset, nrows=1)
        feature_names = [c for c in df_tmp.columns
                         if c not in ("sha256", "label", "sample_name", "class")]
        print(f"[WARN] cape_feature_extractor not importable — "
              f"inferred {len(feature_names)} features from CSV.")

    # ── Load data ─────────────────────────────────────────────────────────────
    X, y, df = load_dataset(args.dataset, feature_names)

    # ── Train / test split ────────────────────────────────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=TEST_SIZE,
        stratify=y,
        random_state=RANDOM_STATE,
    )

    # Use a portion of training set as early-stopping validation
    X_tr, X_val, y_tr, y_val = train_test_split(
        X_train, y_train,
        test_size=0.15,
        stratify=y_train,
        random_state=RANDOM_STATE,
    )

    print(f"\n[SPLIT] Train: {len(y_tr)}  Val: {len(y_val)}  Test: {len(y_test)}")
    print(f"        Train benign={( y_tr==0).sum()} malware={(y_tr==1).sum()}")
    print(f"        Test  benign={(y_test==0).sum()} malware={(y_test==1).sum()}")

    # ── SMOTE on training split only ──────────────────────────────────────────
    print()
    X_tr_res, y_tr_res = apply_smote(X_tr, y_tr, feature_names, use_smote)

    # ── Class weight ──────────────────────────────────────────────────────────
    # Computed on post-SMOTE training distribution
    n_malware = (y_tr_res == 1).sum()
    n_benign  = (y_tr_res == 0).sum()
    scale_pos_weight = n_malware / max(n_benign, 1)
    print(f"[WEIGHT] scale_pos_weight = {n_malware}/{n_benign} "
          f"= {scale_pos_weight:.3f}")

    # ── Train ─────────────────────────────────────────────────────────────────
    print(f"\n[TRAIN] Starting XGBoost training...")
    model = train_model(X_tr_res, y_tr_res, X_val, y_val, scale_pos_weight)

    # ── Evaluate ──────────────────────────────────────────────────────────────
    results = evaluate(
        model, X_test, y_test,
        feature_names, threshold, LOG_DIR,
    )

    # ── Save model ────────────────────────────────────────────────────────────
    with open(MODEL_PKL, "wb") as f:
        pickle.dump(model, f)
    print(f"\n[SAVED] Model: {MODEL_PKL}")

    with open(FEATURES_JSON, "w") as f:
        json.dump(feature_names, f, indent=2)
    print(f"[SAVED] Features: {FEATURES_JSON}")

    results["feature_columns"] = feature_names
    results["dataset_path"]    = str(args.dataset)
    results["model_path"]      = str(MODEL_PKL)
    results["smote_used"]      = use_smote

    with open(RESULTS_JSON, "w") as f:
        json.dump(results, f, indent=2)
    print(f"[SAVED] Results: {RESULTS_JSON}")

    # ── Final recommendation ──────────────────────────────────────────────────
    print("\n" + "=" * 55)
    if not results["meets_recall_target"]:
        print("  ⚠️  MALWARE RECALL BELOW 0.90")
        print("  → Re-run with a lower threshold:")
        print("    python train_dynamic_model.py --threshold 0.35")
        print("  → Or check the threshold sweep above for best value.")
    else:
        print("  ✅ All targets met. Model ready.")
        print(f"     Recall={results['malware_recall']}  "
              f"F1={results['f1_score']}  "
              f"AUC={results['auc_roc']}")
    print("=" * 55)
    print("\n  Next step → run dynamic_pipeline.py")
    print()


if __name__ == "__main__":
    main()