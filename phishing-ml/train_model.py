import pandas as pd
import numpy as np
import re
import os
import joblib
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.utils.class_weight import compute_class_weight
from datetime import datetime
import whois


csv_path = "dataset/phishing_site_urls.csv"
data = pd.read_csv(csv_path)


data.columns = [col.strip().lower() for col in data.columns]


data["label"] = data["label"].apply(lambda x: 0 if str(x).strip().lower() == "good" else 1)


def get_domain_age_days(domain):
    """Get domain age in days"""
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        
        if creation_date:
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            
            age_days = (datetime.now() - creation_date).days
            return age_days
        else:
            return -1
    except:
        return -1

def extract_original_features(url):
    """Extract original features from URL for phishing detection (30 features)"""
    features = {}
    parsed_url = urlparse(url)
    domain = parsed_url.netloc.replace("www.", "")
    
    # 1. Having IP Address
    features["having_ip_address"] = 1 if re.search(r"\d+\.\d+\.\d+\.\d+", url) else 0
    
    # 2. URL Length
    features["url_length"] = len(url)
    
    # 3. Shortening Service
    shorteners = ["bit.ly", "tinyurl", "goo.gl", "t.co", "ow.ly", "buff.ly", "is.gd", "adf.ly"]
    features["shortining_service"] = 1 if any(shortener in url for shortener in shorteners) else 0
    
    # 4. Having @ Symbol
    features["having_at_symbol"] = 1 if "@" in url else 0
    
    # 5. Double Slash Redirecting
    features["double_slash_redirecting"] = 1 if url.count("//") > 1 else 0
    
    # 6. Prefix/Suffix in Domain
    features["prefix_suffix"] = 1 if "-" in domain else 0
    
    # 7. Having Sub Domain
    domain_parts = domain.split(".")
    features["having_sub_domain"] = 1 if len(domain_parts) > 2 else 0
    
    # 8. SSL Final State (placeholder)
    features["sslfinal_state"] = 1 if parsed_url.scheme == "https" else 0
    
    # 9. Domain Registration Length (binary for now)
    domain_age = get_domain_age_days(domain)
    features["domain_registration_length"] = 1 if domain_age > 365 else 0  # More than 1 year
    
    # 10. Favicon (placeholder)
    features["favicon"] = 1
    
    # 11. Port
    features["port"] = 1 if ":" in parsed_url.netloc and not parsed_url.netloc.startswith(("http", "https")) else 0
    
    # 12. Request URL (placeholder)
    features["request_url"] = 1
    
    # 13. URL of Anchor (placeholder)
    features["url_of_anchor"] = 1
    
    # 14. Links in Tags (placeholder)
    features["links_in_tags"] = 1
    
    # 15. SFH (Server Form Handler) (placeholder)
    features["sfh"] = 1
    
    # 16. Submitting to Email
    features["submitting_to_email"] = 1 if "mailto:" in url else 0
    
    # 17. Abnormal URL
    features["abnormal_url"] = 1 if "@" in url or "//" in parsed_url.path else 0
    
    # 18. Redirect
    features["redirect"] = 1 if "//" in parsed_url.path else 0
    
    # 19. On Mouseover (placeholder)
    features["on_mouseover"] = 0
    
    # 20. Right Click (placeholder)
    features["rightclick"] = 1
    
    # 21. Pop-up Window (placeholder)
    features["popupwindow"] = 0
    
    # 22. Iframe (placeholder)
    features["iframe"] = 0
    
    # 23. Age of Domain (binary)
    features["age_of_domain"] = 1 if domain_age > 180 else 0  # More than 6 months
    
    # 24. DNS Record (placeholder)
    features["dnsrecord"] = 1
    
    # 25. Web Traffic (placeholder)
    features["web_traffic"] = 1
    
    # 26. Page Rank (placeholder)
    features["page_rank"] = 1
    
    # 27. Google Index (placeholder)
    features["google_index"] = 1
    
    # 28. Links Pointing to Page (placeholder)
    features["links_pointing_to_page"] = 1
    
    # 29. Statistical Report (placeholder)
    features["statistical_report"] = 0
    
    # 30. HTTPS Token in Domain
    features["https_token"] = 1 if "https" in domain.lower() or "http" in domain.lower() else 0
    
    return features


print("Extracting features...")

sample_size = min(50000, len(data))  
sample_data = data.sample(n=sample_size, random_state=42)
feature_data = sample_data["url"].apply(extract_original_features)
X = pd.DataFrame(feature_data.tolist())
y = sample_data["label"]

print(f"Dataset shape: {X.shape}")
print(f"Feature names: {list(X.columns)}")
print(f"Label distribution:\n{y.value_counts()}")


X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)



scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)


classes = np.unique(y_train)
class_weights = compute_class_weight('balanced', classes=classes, y=y_train)
class_weight_dict = dict(zip(classes, class_weights))

print(f"Class weights: {class_weight_dict}")


print("Training Logistic Regression model...")
model = LogisticRegression(
    max_iter=2000,
    solver="liblinear",
    class_weight=class_weight_dict,
    random_state=42
)
model.fit(X_train_scaled, y_train)


y_pred = model.predict(X_test_scaled)

print("Accuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:\n")
print(classification_report(y_test, y_pred))



feature_coefficients = pd.DataFrame({
    'feature': X.columns,
    'coefficient': model.coef_[0]
}).sort_values('coefficient', key=abs, ascending=False)

print("\nTop 10 Most Important Features (by coefficient magnitude):")
print(feature_coefficients.head(10))


os.makedirs("model", exist_ok=True)

joblib.dump(model, "model/phishing_model.pkl")
joblib.dump(scaler, "model/scaler.pkl")

print("\n Model and scaler saved successfully in 'model/' folder")