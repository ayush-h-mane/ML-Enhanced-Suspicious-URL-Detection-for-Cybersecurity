# train_advanced.py
import os, joblib, argparse
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from features import extract_basic_features
from utils import expand_url_safe

# 🚀 DEFAULT DATASET PATH (your provided CSV)
DEFAULT_DATASET = r"C:\College code\Project 2\url_dataset_1M.csv"
DEFAULT_OUT = "models/advanced_model.joblib"


def featurize_urls(urls, use_network=False):
    rows = []
    for u in urls:
        final = expand_url_safe(u)
        feats = extract_basic_features(final, use_network=use_network)
        rows.append({k: v for k, v in feats.items() if k != "url"})
    df = pd.DataFrame(rows)
    return df


def build_and_save(dataset_csv: str, out_path=DEFAULT_OUT):
    print(f"[+] Loading dataset: {dataset_csv}")
    df = pd.read_csv(dataset_csv)

    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset must contain 'url' and 'label' columns.")

    urls = df["url"].astype(str).tolist()
    y = np.array(df["label"].astype(int).values, dtype=int)
    print("[+] Extracting features (this may take a while)...")
    X_df = featurize_urls(urls, use_network=False)
    X = np.array(X_df.fillna(0).astype(float).values, dtype=float)

    print("[+] Training RandomForest classifier...")
    clf = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
    clf.fit(X, y)

    bundle = {"model": clf, "feature_columns": list(X_df.columns)}
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    joblib.dump(bundle, out_path)

    print("======================================")
    print("[✓] Training complete!")
    print("[✓] Saved model to:", out_path)
    print("======================================")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        default=DEFAULT_DATASET,
        help="Path to dataset CSV (default is your 1M dataset)."
    )

    parser.add_argument(
        "--out",
        default=DEFAULT_OUT,
        help="Where to save the trained model."
    )

    args = parser.parse_args()

    build_and_save(args.dataset, args.out)