"""
SHAP-specific analysis module for malware detection explainability.

This module handles:
- Creating SHAP explainers for tree-based models
- Computing SHAP values for sample inputs
- Extracting and sorting feature contributions
- Returning structured feature importance results
"""

import shap
import pandas as pd
import numpy as np


def create_explainer(model):
    """
    Create a SHAP explainer for a tree-based model.

    Args:
        model: A trained tree-based model (RandomForest, XGBoost, etc.)

    Returns:
        A SHAP TreeExplainer object
    """
    return shap.TreeExplainer(model)


def compute_shap_values(explainer, sample_df):
    """
    Compute SHAP values for a single sample or batch of samples.

    Args:
        explainer: A SHAP explainer object
        sample_df: A pandas DataFrame containing the sample(s)

    Returns:
        SHAP values (shape depends on model output)
    """
    return explainer.shap_values(sample_df)


def _select_class_shap_array(shap_values, predicted_class=None):
    """
    Normalize SHAP outputs to a 2D array: (n_samples, n_features)

    Handles:
    - list output: one array per class
    - ndarray output: 2D or 3D depending on SHAP/model version

    Args:
        shap_values: output of explainer.shap_values(...)
        predicted_class: optional class index (0 or 1 for binary classification)

    Returns:
        np.ndarray of shape (n_samples, n_features)
    """
    # Old-style binary/multiclass output: list of arrays, one per class
    if isinstance(shap_values, list):
        if len(shap_values) == 0:
            raise ValueError("Received empty SHAP values list.")

        class_idx = predicted_class if predicted_class is not None else 1
        class_idx = max(0, min(class_idx, len(shap_values) - 1))
        return np.asarray(shap_values[class_idx])

    # Newer-style ndarray outputs
    shap_array = np.asarray(shap_values)

    if shap_array.ndim == 3:
        # Shape often: (n_samples, n_features, n_classes)
        class_idx = predicted_class if predicted_class is not None else 1
        class_idx = max(0, min(class_idx, shap_array.shape[2] - 1))
        return shap_array[:, :, class_idx]

    if shap_array.ndim == 2:
        # Already (n_samples, n_features)
        return shap_array

    if shap_array.ndim == 1:
        # Single sample edge case
        return shap_array.reshape(1, -1)

    raise ValueError(f"Unsupported SHAP output shape: {shap_array.shape}")


def _safe_to_float(value):
    """
    Convert numpy / scalar / small arrays safely to Python float.
    """
    try:
        if isinstance(value, np.ndarray):
            if value.size == 0:
                return 0.0
            return float(value.reshape(-1)[0])
        return float(value)
    except (ValueError, TypeError, IndexError):
        return 0.0


def extract_top_features(sample_df, shap_values, feature_names, top_n=5, predicted_class=None):
    """
    Extract and sort the top N features by absolute SHAP value.

    Args:
        sample_df: The sample DataFrame (must contain at least one row)
        shap_values: SHAP values for the sample
        feature_names: List of feature column names
        top_n: Number of top features to return
        predicted_class: Optional predicted class index. If provided, SHAP values
                         are selected for that class. For binary classification,
                         1 = malware, 0 = benign.

    Returns:
        A list of dictionaries containing feature contributions,
        sorted by absolute SHAP value in descending order.

        Example output:
        [
            {
                "feature": "entropy",
                "value": 7.5,
                "shap_value": -0.42,
                "abs_shap": 0.42
            },
            ...
        ]
    """
    if not isinstance(sample_df, pd.DataFrame):
        raise ValueError("sample_df must be a pandas DataFrame")

    if len(sample_df) == 0:
        raise ValueError("sample_df must contain at least one row")

    if len(feature_names) != len(sample_df.columns):
        raise ValueError("feature_names length must match number of columns in sample_df")

    shap_array = _select_class_shap_array(shap_values, predicted_class=predicted_class)

    # First sample only
    shap_vals = np.asarray(shap_array[0]).reshape(-1)
    feature_values = sample_df.iloc[0].values

    features_list = []
    for feature_name, feature_value, shap_val in zip(feature_names, feature_values, shap_vals):
        shap_scalar = _safe_to_float(shap_val)
        value_scalar = _safe_to_float(feature_value)

        features_list.append({
            "feature": str(feature_name),
            "value": value_scalar,
            "shap_value": shap_scalar,           # keep original sign
            "abs_shap": abs(shap_scalar)         # use only for ranking
        })

    features_list.sort(key=lambda x: x["abs_shap"], reverse=True)
    return features_list[:top_n]


def get_all_feature_contributions(sample_df, shap_values, feature_names, predicted_class=None):
    """
    Get ALL features with their SHAP contributions (not just top N).

    Useful for debugging or detailed analysis.

    Args:
        sample_df: The sample DataFrame
        shap_values: SHAP values for the sample
        feature_names: List of feature column names
        predicted_class: Optional predicted class index

    Returns:
        A list of all feature contributions sorted by absolute SHAP value
    """
    if not isinstance(sample_df, pd.DataFrame):
        raise ValueError("sample_df must be a pandas DataFrame")

    if len(sample_df) == 0:
        raise ValueError("sample_df must contain at least one row")

    if len(feature_names) != len(sample_df.columns):
        raise ValueError("feature_names length must match number of columns in sample_df")

    shap_array = _select_class_shap_array(shap_values, predicted_class=predicted_class)

    shap_vals = np.asarray(shap_array[0]).reshape(-1)
    feature_values = sample_df.iloc[0].values

    features_list = []
    for feature_name, feature_value, shap_val in zip(feature_names, feature_values, shap_vals):
        shap_scalar = _safe_to_float(shap_val)
        value_scalar = _safe_to_float(feature_value)

        features_list.append({
            "feature": str(feature_name),
            "value": value_scalar,
            "shap_value": shap_scalar,
            "abs_shap": abs(shap_scalar)
        })

    features_list.sort(key=lambda x: x["abs_shap"], reverse=True)
    return features_list