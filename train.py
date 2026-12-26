"""Train the spam model:  python train.py [your_dataset.csv]
CSV columns: label (spam/ham), text"""
import os
import sys
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

HERE = os.path.dirname(os.path.abspath(__file__))

def train(path=os.path.join(HERE, "data", "emails.csv")):
    df = pd.read_csv(path).dropna()
    X_train, X_test, y_train, y_test = train_test_split(
        df.text, df.label, test_size=0.2, stratify=df.label, random_state=42)
    model = make_pipeline(
        TfidfVectorizer(stop_words="english", ngram_range=(1, 2), sublinear_tf=True),
        LogisticRegression(C=10, class_weight="balanced", max_iter=1000))
    model.fit(X_train, y_train)
    print(classification_report(y_test, model.predict(X_test), zero_division=0))
    model.fit(df.text, df.label)  # final model uses all rows
    joblib.dump(model, os.path.join(HERE, "model.joblib"))
    return model

if __name__ == "__main__":
    train(*sys.argv[1:2])
