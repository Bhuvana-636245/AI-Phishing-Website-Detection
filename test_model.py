import pandas as pd
import joblib

from feature_extraction import extract_url_features

model = joblib.load("models/phishing_model.pkl")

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

data = pd.read_csv("dataset/cleaned_url_features.csv")

samples = data.sample(5, random_state=42)

for _, row in samples.iterrows():

    url = row["URL"]

    features = extract_url_features(url)

    input_data = pd.DataFrame(
        [features],
        columns=FEATURE_COLUMNS
    )

    prediction = model.predict(input_data)[0]

    print("\nURL:", url)
    print("Actual label:", row["ClassLabel"])
    print("Predicted label:", prediction)
    print("Prediction:", "MATCH" if prediction == row["ClassLabel"] else "MISMATCH")