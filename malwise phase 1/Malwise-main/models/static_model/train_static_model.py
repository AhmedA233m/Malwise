import os
import warnings
import joblib
import numpy as np
import pandas as pd
import xgboost as xgb

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)

warnings.filterwarnings("ignore")


def load_dataset(csv_path: str) -> pd.DataFrame:
    """
    Load dataset from CSV file.
    """
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset not found at: {csv_path}")

    df = pd.read_csv(csv_path)
    print(f"Dataset loaded successfully from: {csv_path}")
    print(f"Dataset shape: {df.shape}")
    return df


def clean_dataset(df: pd.DataFrame):
    """
    Clean dataset for machine learning:
    - Drop non-feature columns
    - Separate features and label
    - Convert booleans to integers
    - Keep only numeric columns
    - Replace inf/-inf
    - Fill NaN with 0
    """
    print("\n===== CLEANING DATASET =====")

    if "label" not in df.columns:
        raise ValueError("The dataset does not contain a 'label' column.")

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

    return X, y


def split_dataset(X: pd.DataFrame, y: pd.Series):
    """
    Split dataset into training and testing sets.
    """
    print("\n===== SPLITTING DATA =====")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y
    )

    print(f"Training set shape: {X_train.shape}")
    print(f"Testing set shape:  {X_test.shape}")

    print("\nTraining label distribution:")
    print(y_train.value_counts())

    print("\nTesting label distribution:")
    print(y_test.value_counts())

    return X_train, X_test, y_train, y_test


def train_xgboost_model(X_train, y_train, X_test, y_test):
    """
    Train XGBoost classifier and show progress during training.
    """
    print("\n===== TRAINING XGBOOST MODEL =====")

    model = xgb.XGBClassifier(
        n_estimators=300,
        max_depth=8,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1
    )

    model.fit(
        X_train,
        y_train,
        eval_set=[(X_train, y_train), (X_test, y_test)],
        verbose=True
    )

    print("Training completed successfully.")
    return model


def evaluate_model(model, X_test, y_test):
    """
    Evaluate trained model using standard metrics.
    """
    print("\n===== EVALUATING MODEL =====")

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    roc_auc = roc_auc_score(y_test, y_prob)
    cm = confusion_matrix(y_test, y_pred)

    print(f"Accuracy : {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall   : {recall:.4f}")
    print(f"F1 Score : {f1:.4f}")
    print(f"ROC AUC  : {roc_auc:.4f}")

    print("\nConfusion Matrix:")
    print(cm)

    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, digits=4))

    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "roc_auc": roc_auc,
        "confusion_matrix": cm
    }


def save_model(model, model_path: str):
    """
    Save trained model to disk.
    """
    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    joblib.dump(model, model_path)
    print(f"\nModel saved successfully to: {model_path}")


def main():
    print("===== STATIC MALWARE MODEL TRAINING STARTED =====")

    # Go from models/static_model/train_static_model.py -> project root
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    dataset_path = os.path.join(project_root, "data", "processed", "static_dataset.csv")
    model_output_path = os.path.join(project_root, "models", "static_model", "static_xgboost_model.pkl")

    # Step 1: Load dataset
    df = load_dataset(dataset_path)

    # Step 2: Clean dataset
    X, y = clean_dataset(df)

    # Step 3: Split data
    X_train, X_test, y_train, y_test = split_dataset(X, y)

    # Step 4: Train model
    model = train_xgboost_model(X_train, y_train, X_test, y_test)

    # Step 5: Evaluate model
    evaluate_model(model, X_test, y_test)

    # Step 6: Save model
    save_model(model, model_output_path)

    print("\n===== STATIC MALWARE MODEL TRAINING COMPLETED =====")


if __name__ == "__main__":
    main()