"""Train the Random Forest model.

    python train.py --demo                 small made-up data, only to try the app
    python train.py dataset.csv            real data with columns URL and label
"""
import argparse
import csv
import os
import random

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit

from ml_model import FEATURE_NAMES, domain_of, extract_features

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "instance", "model.joblib")


def demo_rows(n=1500, seed=42):
    """Made-up URLs. The patterns are chosen by us, so the accuracy proves nothing."""
    rng = random.Random(seed)
    words = ["river", "cloud", "market", "study", "garden", "media", "tech", "travel", "food", "book"]
    rows = []
    for i in range(n):
        name = rng.choice(words) + rng.choice(words) + str(i)
        good = f"https://{rng.choice(['', 'www.', 'docs.'])}{name}.{rng.choice(['com', 'org', 'in', 'net'])}"
        good += rng.choice(["", "/about", "/products/item", "/blog/news-today", "/login", "/search?q=a"])
        rows.append((good, 0))
        bad = rng.choice([
            f"http://secure-{name}-verify.{rng.choice(['xyz', 'top', 'com'])}/login",
            f"http://{rng.randint(1, 223)}.{rng.randint(0, 255)}.{i % 256}.{rng.randint(1, 254)}/account/update",
            f"http://login.account.{name}.{rng.choice(['click', 'info', 'com'])}/confirm?id={rng.randint(10**6, 10**9)}",
            f"https://{name}-{rng.randint(100, 99999)}.{rng.choice(['tk', 'icu', 'net'])}/wallet",
        ])
        rows.append((bad, 1))
    return rows


def csv_rows(path, url_column, label_column, phishing_value):
    """Return (url, 1 for phishing / 0 for genuine) pairs."""
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.DictReader(f)
        missing = {url_column, label_column} - set(reader.fieldnames or [])
        if missing:
            raise SystemExit(f"Missing column(s) {missing}. Found: {reader.fieldnames}")
        return [(r[url_column], int(r[label_column].strip().lower() == phishing_value.lower()))
                for r in reader if r[url_column] and r[label_column]]


def train(rows, model_path=MODEL_PATH, demo=False):
    features, labels, groups, seen = [], [], [], set()
    for url, label in rows:
        if url in seen:
            continue
        seen.add(url)
        try:
            row, group = extract_features(url), domain_of(url)
        except ValueError:
            continue  # skip broken URLs
        features.append(row)
        labels.append(label)
        groups.append(group)
    if len(set(labels)) != 2:
        raise SystemExit("Need both phishing and genuine URLs. Check --phishing-label.")

    # One domain never appears in both training and testing.
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(splitter.split(features, labels, groups))
    model = RandomForestClassifier(n_estimators=100, min_samples_leaf=2, max_depth=25,
                                   class_weight="balanced", random_state=42, n_jobs=-1)
    model.fit([features[i] for i in train_idx], [labels[i] for i in train_idx])
    actual = [labels[i] for i in test_idx]
    predicted = model.predict([features[i] for i in test_idx])
    model.n_jobs = 1  # faster for single predictions in the web app

    print(f"Trained on {len(train_idx)} URLs, tested on {len(test_idx)}")
    print(classification_report(actual, predicted, labels=[0, 1],
                                target_names=["genuine", "phishing"], zero_division=0))
    print("Confusion matrix (rows = actual, columns = predicted):")
    print(confusion_matrix(actual, predicted, labels=[0, 1]))
    print("\nMost important features:")
    for score, name in sorted(zip(model.feature_importances_, FEATURE_NAMES), reverse=True)[:5]:
        print(f"  {name:18s} {score:.3f}")
    if demo:
        print("\nDEMO DATA: these results do not measure real-world accuracy.")

    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    joblib.dump({"model": model, "demo": demo}, model_path)
    print(f"Model saved to {model_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the phishing URL model.")
    parser.add_argument("dataset", nargs="?", help="CSV file")
    parser.add_argument("--demo", action="store_true", help="use made-up data")
    parser.add_argument("--url-column", default="URL")
    parser.add_argument("--label-column", default="label")
    parser.add_argument("--phishing-label", default="0",
                        help="value that means phishing (0 in PhiUSIIL)")
    args = parser.parse_args()
    if bool(args.dataset) == args.demo:
        parser.error("give either a CSV file or --demo")
    train(demo_rows() if args.demo else
          csv_rows(args.dataset, args.url_column, args.label_column, args.phishing_label),
          demo=args.demo)
