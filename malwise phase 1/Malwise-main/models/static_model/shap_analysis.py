import os
import warnings
import joblib
import shap
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split

warnings.filterwarnings("ignore")


def load_dataset(csv_path: str) -> pd.DataFrame:
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset not found at: {csv_path}")

    df = pd.read_csv(csv_path)
    print(f"Dataset loaded successfully from: {csv_path}")
    print(f"Dataset shape: {df.shape}")
    return df


def clean_dataset(df: pd.DataFrame):
    """
    Keep feature cleaning exactly aligned with training.
    Also preserve metadata separately for later explanation export.
    """
    print("\n===== CLEANING DATASET =====")

    if "label" not in df.columns:
        raise ValueError("The dataset does not contain a 'label' column.")

    metadata_cols = []
    for col in ["file_path", "file_name", "file_extension"]:
        if col in df.columns:
            metadata_cols.append(col)

    metadata_df = df[metadata_cols].copy() if metadata_cols else pd.DataFrame(index=df.index)

    columns_to_drop = ["file_path", "file_name"]
    existing_drop_cols = [col for col in columns_to_drop if col in df.columns]

    if existing_drop_cols:
        print(f"Dropping non-feature columns: {existing_drop_cols}")
        df = df.drop(columns=existing_drop_cols)

    X = df.drop(columns=["label"])
    y = df["label"]

    bool_cols = X.select_dtypes(include=["bool"]).columns.tolist()
    if bool_cols:
        print(f"Converting {len(bool_cols)} boolean columns to integers.")
        X[bool_cols] = X[bool_cols].astype(int)

    numeric_cols = X.select_dtypes(include=[np.number]).columns.tolist()
    non_numeric_cols = [col for col in X.columns if col not in numeric_cols]

    if non_numeric_cols:
        print(f"Dropping non-numeric columns: {non_numeric_cols}")

    X = X[numeric_cols].copy()

    X.replace([np.inf, -np.inf], np.nan, inplace=True)

    nan_count = X.isna().sum().sum()
    if nan_count > 0:
        print(f"Found {nan_count} NaN values. Filling with 0.")
        X.fillna(0, inplace=True)

    print(f"Final feature matrix shape: {X.shape}")
    print(f"Final label vector shape: {y.shape}")

    return X, y, metadata_df


def split_dataset(X: pd.DataFrame, y: pd.Series, metadata_df: pd.DataFrame):
    """
    Use the same split logic as training, while also splitting metadata.
    """
    print("\n===== SPLITTING DATA =====")

    X_train, X_test, y_train, y_test, meta_train, meta_test = train_test_split(
        X,
        y,
        metadata_df,
        test_size=0.2,
        random_state=42,
        stratify=y
    )

    print(f"Training set shape: {X_train.shape}")
    print(f"Testing set shape:  {X_test.shape}")

    return X_train, X_test, y_train, y_test, meta_train, meta_test


def load_model(model_path: str):
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Trained model not found at: {model_path}")

    model = joblib.load(model_path)
    print(f"Model loaded successfully from: {model_path}")
    return model


def create_output_dirs(base_dir: str):
    plots_dir = os.path.join(base_dir, "plots")
    reports_dir = os.path.join(base_dir, "reports")

    os.makedirs(plots_dir, exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)

    return plots_dir, reports_dir


def compute_shap_values(model, X_sample: pd.DataFrame):
    """
    Compute SHAP values for binary XGBoost classifier.
    """
    print("\n===== COMPUTING SHAP VALUES =====")

    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X_sample)

    if isinstance(shap_values, list):
        shap_values = shap_values[1]

    print(f"SHAP values shape: {np.array(shap_values).shape}")
    return explainer, shap_values


def save_global_feature_importance(X_sample, shap_values, reports_dir: str, top_n: int = 20):
    """
    Save mean absolute SHAP feature importance.
    """
    print("\n===== SAVING GLOBAL FEATURE IMPORTANCE =====")

    mean_abs_shap = np.abs(shap_values).mean(axis=0)

    importance_df = pd.DataFrame({
        "feature": X_sample.columns,
        "mean_abs_shap": mean_abs_shap
    }).sort_values(by="mean_abs_shap", ascending=False)

    full_path = os.path.join(reports_dir, "global_feature_importance.csv")
    top_path = os.path.join(reports_dir, f"top_{top_n}_global_features.csv")

    importance_df.to_csv(full_path, index=False)
    importance_df.head(top_n).to_csv(top_path, index=False)

    print(f"Global feature importance saved to: {full_path}")
    print(f"Top {top_n} global features saved to: {top_path}")

    return importance_df


def save_summary_plots(explainer, shap_values, X_sample, plots_dir: str, max_display: int = 20):
    """
    Save SHAP summary plots.
    """
    print("\n===== SAVING SHAP SUMMARY PLOTS =====")

    # Beeswarm summary plot
    plt.figure()
    shap.summary_plot(shap_values, X_sample, show=False, max_display=max_display)
    beeswarm_path = os.path.join(plots_dir, "shap_summary_beeswarm.png")
    plt.tight_layout()
    plt.savefig(beeswarm_path, dpi=300, bbox_inches="tight")
    plt.close()

    # Bar summary plot
    plt.figure()
    shap.summary_plot(shap_values, X_sample, plot_type="bar", show=False, max_display=max_display)
    bar_path = os.path.join(plots_dir, "shap_summary_bar.png")
    plt.tight_layout()
    plt.savefig(bar_path, dpi=300, bbox_inches="tight")
    plt.close()

    print(f"Beeswarm summary plot saved to: {beeswarm_path}")
    print(f"Bar summary plot saved to: {bar_path}")


def save_local_explanations(X_sample, y_sample, meta_sample, shap_values, reports_dir: str, num_samples: int = 10):
    """
    Save per-sample local explanations for a few test files.
    """
    print("\n===== SAVING LOCAL EXPLANATION REPORTS =====")

    num_samples = min(num_samples, len(X_sample))

    for i in range(num_samples):
        feature_values = X_sample.iloc[i]
        shap_row = shap_values[i]

        local_df = pd.DataFrame({
            "feature": X_sample.columns,
            "feature_value": feature_values.values,
            "shap_value": shap_row
        })

        local_df["abs_shap"] = local_df["shap_value"].abs()
        local_df = local_df.sort_values(by="abs_shap", ascending=False)

        file_info = {}
        if not meta_sample.empty:
            file_info = meta_sample.iloc[i].to_dict()

        label_value = int(y_sample.iloc[i])

        file_prefix = f"sample_{i+1}"

        details_rows = [{
            "sample_id": file_prefix,
            "true_label": label_value,
            **file_info
        }]
        details_df = pd.DataFrame(details_rows)

        details_path = os.path.join(reports_dir, f"{file_prefix}_details.csv")
        local_path = os.path.join(reports_dir, f"{file_prefix}_local_explanation.csv")

        details_df.to_csv(details_path, index=False)
        local_df.to_csv(local_path, index=False)

    print(f"Saved local explanation files for {num_samples} samples.")


def save_top_malware_benign_examples(model, X_sample, y_sample, meta_sample, shap_values, reports_dir: str):
    """
    Save example reports for:
    - highest-confidence malware sample
    - highest-confidence benign sample
    """
    print("\n===== SAVING TOP MALWARE / BENIGN EXAMPLES =====")

    probs = model.predict_proba(X_sample)[:, 1]

    malware_indices = np.where(y_sample.values == 1)[0]
    benign_indices = np.where(y_sample.values == 0)[0]

    if len(malware_indices) > 0:
        top_mal_idx = malware_indices[np.argmax(probs[malware_indices])]
        save_single_case_report(
            X_sample, y_sample, meta_sample, shap_values, probs,
            top_mal_idx, "highest_confidence_malware", reports_dir
        )

    if len(benign_indices) > 0:
        top_ben_idx = benign_indices[np.argmin(probs[benign_indices])]
        save_single_case_report(
            X_sample, y_sample, meta_sample, shap_values, probs,
            top_ben_idx, "highest_confidence_benign", reports_dir
        )


def save_single_case_report(X_sample, y_sample, meta_sample, shap_values, probs, idx, case_name, reports_dir):
    """
    Save a detailed case report for one selected sample.
    """
    feature_values = X_sample.iloc[idx]
    shap_row = shap_values[idx]

    local_df = pd.DataFrame({
        "feature": X_sample.columns,
        "feature_value": feature_values.values,
        "shap_value": shap_row
    })

    local_df["abs_shap"] = local_df["shap_value"].abs()
    local_df = local_df.sort_values(by="abs_shap", ascending=False)

    file_info = {}
    if not meta_sample.empty:
        file_info = meta_sample.iloc[idx].to_dict()

    summary_df = pd.DataFrame([{
        "case_name": case_name,
        "true_label": int(y_sample.iloc[idx]),
        "malware_probability": float(probs[idx]),
        **file_info
    }])

    summary_path = os.path.join(reports_dir, f"{case_name}_summary.csv")
    explanation_path = os.path.join(reports_dir, f"{case_name}_explanation.csv")

    summary_df.to_csv(summary_path, index=False)
    local_df.to_csv(explanation_path, index=False)

    print(f"Saved case report: {case_name}")


def main():
    print("===== SHAP ANALYSIS STARTED =====")

    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    dataset_path = os.path.join(project_root, "data", "processed", "static_dataset.csv")
    model_path = os.path.join(project_root, "models", "static_model", "static_xgboost_model.pkl")
    output_base_dir = os.path.join(project_root, "models", "static_model", "shap_results")

    plots_dir, reports_dir = create_output_dirs(output_base_dir)

    # Load data and model
    df = load_dataset(dataset_path)
    X, y, metadata_df = clean_dataset(df)
    _, X_test, _, y_test, _, meta_test = split_dataset(X, y, metadata_df)
    model = load_model(model_path)

    # Sample a manageable subset for SHAP
    sample_size = min(1000, len(X_test))
    X_sample = X_test.iloc[:sample_size].copy()
    y_sample = y_test.iloc[:sample_size].copy()
    meta_sample = meta_test.iloc[:sample_size].copy()

    print(f"\nUsing {sample_size} test samples for SHAP analysis.")

    # SHAP
    explainer, shap_values = compute_shap_values(model, X_sample)

    # Save results
    importance_df = save_global_feature_importance(X_sample, shap_values, reports_dir, top_n=20)
    save_summary_plots(explainer, shap_values, X_sample, plots_dir, max_display=20)
    save_local_explanations(X_sample, y_sample, meta_sample, shap_values, reports_dir, num_samples=10)
    save_top_malware_benign_examples(model, X_sample, y_sample, meta_sample, shap_values, reports_dir)

    print("\nTop 20 global features by mean |SHAP|:")
    print(importance_df.head(20).to_string(index=False))

    print("\n===== SHAP ANALYSIS COMPLETED =====")


if __name__ == "__main__":
    main()