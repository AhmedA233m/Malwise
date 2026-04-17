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
    shap_values = explainer.shap_values(sample_df)
    return shap_values


def extract_top_features(sample_df, shap_values, feature_names, top_n=5):
    """
    Extract and sort the top N features by absolute SHAP value.
    
    Args:
        sample_df: The sample DataFrame (contains feature values)
        shap_values: SHAP values for the sample
        feature_names: List of feature column names
        top_n: Number of top features to return
        
    Returns:
        A list of dictionaries containing feature contributions,
        sorted by absolute SHAP value in descending order.
        
        Example output:
        [
            {
                "feature": "entropy",
                "value": 7.5,
                "shap_value": 0.42,
                "abs_shap": 0.42
            },
            ...
        ]
    """
    
    # Handle binary classification (shap_values is a list of two arrays)
    if isinstance(shap_values, list):
        # Use SHAP values for the positive class (class 1 - malware)
        shap_array = shap_values[1]
    else:
        # For other cases, use values directly
        shap_array = shap_values
    
    # Ensure we extract the first sample if it's a 2D array
    if shap_array.ndim > 1:
        shap_vals = shap_array[0]
    else:
        shap_vals = shap_array
    
    # Get feature values from the sample
    feature_values = sample_df.values[0]
    
    # Create a list of feature contributions
    features_list = []
    for feature_name, feature_value, shap_val in zip(feature_names, feature_values, shap_vals):
        # Convert numpy types to Python native types
        # Handle various array/scalar types
        try:
            if isinstance(shap_val, np.ndarray):
                if shap_val.size == 1:
                    shap_scalar = float(shap_val.flat[0])
                else:
                    shap_scalar = float(shap_val[0])
            else:
                shap_scalar = float(shap_val)
        except (ValueError, IndexError, TypeError):
            # Fallback: just convert to float
            shap_scalar = float(shap_val)
            
        features_list.append({
            "feature": str(feature_name),
            "value": float(feature_value),
            "shap_value": shap_scalar,
            "abs_shap": float(abs(shap_scalar))
        })
    
    # Sort by absolute SHAP value (descending)
    features_list.sort(key=lambda x: x["abs_shap"], reverse=True)
    
    # Return top N features
    return features_list[:top_n]


def get_all_feature_contributions(sample_df, shap_values, feature_names):
    """
    Get ALL features with their SHAP contributions (not just top N).
    
    Useful for debugging or detailed analysis.
    
    Args:
        sample_df: The sample DataFrame
        shap_values: SHAP values for the sample
        feature_names: List of feature column names
        
    Returns:
        A list of all feature contributions sorted by absolute SHAP value
    """
    
    # Handle binary classification
    if isinstance(shap_values, list):
        shap_array = shap_values[1]
    else:
        shap_array = shap_values
    
    # Ensure we extract the first sample if it's a 2D array
    if shap_array.ndim > 1:
        shap_vals = shap_array[0]
    else:
        shap_vals = shap_array
    
    # Get feature values
    feature_values = sample_df.values[0]
    
    # Create a list of all feature contributions
    features_list = []
    for feature_name, feature_value, shap_val in zip(feature_names, feature_values, shap_vals):
        # Convert numpy types to Python native types
        # Handle various array/scalar types
        try:
            if isinstance(shap_val, np.ndarray):
                if shap_val.size == 1:
                    shap_scalar = float(shap_val.flat[0])
                else:
                    shap_scalar = float(shap_val[0])
            else:
                shap_scalar = float(shap_val)
        except (ValueError, IndexError, TypeError):
            # Fallback: just convert to float
            shap_scalar = float(shap_val)
            
        features_list.append({
            "feature": str(feature_name),
            "value": float(feature_value),
            "shap_value": shap_scalar,
            "abs_shap": float(abs(shap_scalar))
        })
    
    # Sort by absolute SHAP value (descending)
    features_list.sort(key=lambda x: x["abs_shap"], reverse=True)
    
    return features_list
