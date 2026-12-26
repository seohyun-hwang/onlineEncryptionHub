import argparse
import os
import shutil
import sys
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CSV_PATH = os.getenv("CSV_PATH", os.path.join(BASE_DIR, "honeypot_telemetry.csv"))
MODEL_DIR = os.getenv("MODEL_DIR", BASE_DIR)
KEEP_RELEASES = int(os.getenv("KEEP_RELEASES", "3"))

FEATURE_COLUMNS = [
    "request_rate",
    "time_variance",
    "invalid_path_ratio",
    "payload_entropy",
]


def generate_bootstrap_csv(n_per_class: int = 500, seed: int = 42):
    rng = np.random.default_rng(seed)

    humans = pd.DataFrame({
        "request_rate": np.clip(rng.normal(loc=1.2, scale=0.8, size=n_per_class), 0.05, 6.0),
        "time_variance": np.clip(rng.lognormal(mean=0.4, sigma=0.7, size=n_per_class), 0.15, 15.0),
        "invalid_path_ratio": np.clip(rng.beta(a=1.0, b=18.0, size=n_per_class), 0.0, 0.4),
        "payload_entropy": np.clip(rng.normal(loc=3.5, scale=0.7, size=n_per_class), 0.0, 5.5),
        "is_bot": False,
    })

    bots = pd.DataFrame({
        "request_rate": np.clip(rng.normal(loc=8.5, scale=3.5, size=n_per_class), 1.5, 40.0),
        "time_variance": np.clip(rng.exponential(scale=0.08, size=n_per_class), 0.0, 1.5),
        "invalid_path_ratio": np.clip(rng.beta(a=4.0, b=2.5, size=n_per_class), 0.05, 1.0),
        "payload_entropy": np.clip(rng.normal(loc=5.2, scale=0.9, size=n_per_class), 1.5, 7.8),
        "is_bot": True,
    })

    df = pd.concat([humans, bots], ignore_index=True).sample(frac=1.0, random_state=seed)
    df.to_csv(CSV_PATH, index=False)
    print(f"Generated {len(df)} synthetic bootstrap rows at {CSV_PATH}")


def save_artifacts(model, scaler, atomic_release: bool):
    os.makedirs(MODEL_DIR, exist_ok=True)

    if not atomic_release:
        model_path = os.path.join(MODEL_DIR, "bot_model.pkl")
        scaler_path = os.path.join(MODEL_DIR, "scaler.pkl")
        joblib.dump(model, model_path)
        joblib.dump(scaler, scaler_path)
        print(f"Saved model to {model_path} and scaler to {scaler_path}")
        return

    releases_root = os.path.join(MODEL_DIR, "releases")
    release_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    release_dir = os.path.join(releases_root, release_id)
    os.makedirs(release_dir, exist_ok=True)

    joblib.dump(model, os.path.join(release_dir, "bot_model.pkl"))
    joblib.dump(scaler, os.path.join(release_dir, "scaler.pkl"))

    # Atomic symlink swap via POSIX rename(2)
    current_link = os.path.join(MODEL_DIR, "current")
    tmp_link = os.path.join(MODEL_DIR, f".current.{os.getpid()}.tmp")
    if os.path.lexists(tmp_link):
        os.unlink(tmp_link)
    os.symlink(os.path.join("releases", release_id), tmp_link)
    os.replace(tmp_link, current_link)
    print(f"Published atomic release {release_dir} -> {current_link}")

    # Prune old releases beyond KEEP_RELEASES
    releases = sorted(
        d for d in os.listdir(releases_root)
        if os.path.isdir(os.path.join(releases_root, d))
    )
    for old in releases[:-KEEP_RELEASES]:
        shutil.rmtree(os.path.join(releases_root, old), ignore_errors=True)


def train(skip_if_missing: bool = False, atomic_release: bool = False):
    if not os.path.exists(CSV_PATH):
        if skip_if_missing:
            print(f"No CSV at {CSV_PATH} (skipped by initContainer); keeping existing model.")
            return
        print(f"Training CSV not found at {CSV_PATH}.")
        sys.exit(1)

    df = pd.read_csv(CSV_PATH)
    df["is_bot"] = (
        df["is_bot"]
        .astype(str)
        .str.strip()
        .str.lower()
        .map({"true": 1, "t": 1, "1": 1, "false": 0, "f": 0, "0": 0})
    )
    df = df.dropna(subset=FEATURE_COLUMNS + ["is_bot"])

    if df.empty or df["is_bot"].nunique() < 2:
        print("Need labeled rows for BOTH human and bot traffic to train.")
        sys.exit(0 if skip_if_missing else 1)

    X = df[FEATURE_COLUMNS].to_numpy(dtype=float)
    y = df["is_bot"].astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    model = LogisticRegression(class_weight="balanced", max_iter=1000, random_state=42)
    model.fit(X_train_scaled, y_train)

    y_pred = model.predict(X_test_scaled)
    print(classification_report(y_test, y_pred, target_names=["Human", "Bot"]))

    save_artifacts(model, scaler, atomic_release=atomic_release)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the honeypot bot classifier.")
    parser.add_argument("--bootstrap", action="store_true", help="Generate synthetic CSV before training.")
    parser.add_argument("--skip-if-missing", action="store_true", help="Exit 0 if CSV was not exported.")
    parser.add_argument("--atomic-release", action="store_true", help="Write timestamped release and swap symlink.")
    args = parser.parse_args()

    if args.bootstrap:
        generate_bootstrap_csv()
    train(skip_if_missing=args.skip_if_missing, atomic_release=args.atomic_release)