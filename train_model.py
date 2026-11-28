import pandas as pd
import joblib
import os

from urllib.parse import urlparse
from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# 1. Define URL features
FEATURE_COLUMNS = [
    "url_length",
    "has_ip_address",
    "dot_count",
    "https_flag",
    "url_entropy",
    "token_count",
    "subdomain_count",
    "query_param_count",
    "tld_length",
    "path_length",
    "has_hyphen_in_domain",
    "number_of_digits",
    "tld_popularity",
    "suspicious_file_extension",
    "domain_name_length",
    "percentage_numeric_chars"
]

# 2. Load dataset
data = pd.read_csv("dataset/cleaned_url_features.csv")

data = data.dropna(subset=["URL", "ClassLabel"])
data = data.drop_duplicates(subset=["URL"])

# 3. Separate features and labels
X = data[FEATURE_COLUMNS]
y = data["ClassLabel"].astype(int)

# 4. Extract hostname for grouped splitting
def get_hostname(url):
    try:
        url = str(url)

        if "://" not in url:
            url = "//" + url

        return urlparse(url).hostname or url

    except ValueError:
        return str(url)


groups = data["URL"].apply(get_hostname)

# 5. Split training and testing data
splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.2,
    random_state=42
)

train_idx, test_idx = next(
    splitter.split(X, y, groups)
)

X_train = X.iloc[train_idx]
X_test = X.iloc[test_idx]

y_train = y.iloc[train_idx]
y_test = y.iloc[test_idx]

print("Training records:", len(X_train))
print("Testing records:", len(X_test))

# 6. Create Random Forest model
model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    class_weight="balanced",
    n_jobs=1
)

# 7. Train model
print("\nTraining model...")

model.fit(X_train, y_train)

# 8. Predict test data
y_pred = model.predict(X_test)

# 9. Evaluate model
print("\nAccuracy:", accuracy_score(y_test, y_pred))

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

print("\nModel Classes:")
print(model.classes_)

# 10. Save trained model
os.makedirs("models", exist_ok=True)

joblib.dump(
    model,
    "models/phishing_model.pkl"
)

print("\nModel saved successfully!")
