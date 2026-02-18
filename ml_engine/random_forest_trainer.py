import pandas as pd
import numpy as np
import joblib
import json
import onnxruntime as ort

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split

from skl2onnx import to_onnx, convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

# =====================================================
# 1. LOAD DATA
# =====================================================
print("Loading parquet datasets...")

train_df = pd.read_parquet(
    r"CICDDoS2019-ALL-TRAINING-BINARY-20F.parquet"
)

test_df = pd.read_parquet(
    r"CICDDoS2019-ALL-TESTING-BINARY-20F.parquet"
)

# Separate features and labels
X_train = train_df.drop(columns=["binary_label"])
y_train = train_df["binary_label"]

X_test = test_df.drop(columns=["binary_label"])
y_test = test_df["binary_label"]

# IMPORTANT: Convert to float32 for ONNX compatibility
X_train = X_train.astype("float32")
X_test = X_test.astype("float32")

print("Train shape:", X_train.shape)
print("Test shape:", X_test.shape)


# =====================================================
# 2. SAMPLE (FASTER TRAINING)
# =====================================================
print("Sampling training data...")
X_train_small = X_train.sample(n=60000, random_state=42)
y_train_small = y_train.loc[X_train_small.index]


# =====================================================
# 3. TRAIN MODEL
# =====================================================
print("Training RandomForest...")

rf = RandomForestClassifier(
    n_estimators=300,
    max_depth=18,
    min_samples_leaf=2,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

rf.fit(X_train_small, y_train_small)


# =====================================================
# 4. FEATURE IMPORTANCE
# =====================================================
importance = pd.Series(
    rf.feature_importances_,
    index=X_train.columns
).sort_values(ascending=False)

print("\n=== Feature Importances ===")
print(importance)


# =====================================================
# 5. EVALUATION
# =====================================================
print("\nEvaluating model...")

y_proba = rf.predict_proba(X_test)[:, 1]

def evaluate(threshold):
    y_pred = (y_proba >= threshold).astype(int)
    print(f"\n=== Threshold {threshold} ===")
    print(classification_report(y_test, y_pred))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

evaluate(0.5)
evaluate(0.3)
evaluate(0.2)

print("\nROC-AUC:", roc_auc_score(y_test, y_proba))


# =====================================================
# 6. SAVE SKLEARN MODEL
# =====================================================
joblib.dump(rf, "ddos_rf_model.pkl")
print("\nSaved: ddos_rf_model.pkl")


# =====================================================
# 7. EXPORT TO ONNX (CORRECT WAY)
# =====================================================
print("\nExporting to ONNX...")

n_features = X_train.shape[1]

# CRITICAL: declare ONE tensor input instead of dataframe columns
initial_type = [('input', FloatTensorType([None, n_features]))]

# disable zipmap -> C++ friendly probability tensor
options = {id(rf): {"zipmap": False}}

onnx_model = convert_sklearn(
    rf,
    initial_types=initial_type,
    target_opset=12,
    options=options
)

with open("ddos_rf_model.onnx", "wb") as f:
    f.write(onnx_model.SerializeToString())

print("Saved: ddos_rf_model.onnx")


# =====================================================
# 8. SAVE FEATURE ORDER (CRITICAL FOR C++)
# =====================================================
feature_list = X_train.columns.tolist()

with open("feature_order.json", "w") as f:
    json.dump(feature_list, f)

print("Saved: feature_order.json")


# =====================================================
# 9. VERIFY ONNX MATCHES SKLEARN
# =====================================================
print("\nVerifying ONNX vs Sklearn predictions...")

sess = ort.InferenceSession("ddos_rf_model.onnx")

input_name = sess.get_inputs()[0].name
onnx_pred = sess.run(None, {input_name: X_test.values[:20]})

onnx_prob = onnx_pred[1][:, 1]
sk_prob = rf.predict_proba(X_test.iloc[:20])[:, 1]

print("\nSklearn probabilities:")
print(sk_prob)

print("\nONNX probabilities:")
print(onnx_prob)

diff = np.abs(sk_prob - onnx_prob).mean()
print("\nMean difference:", diff)

if diff < 1e-5:
    print("SUCCESS: ONNX model matches sklearn")
else:
    print("WARNING: mismatch detected")
