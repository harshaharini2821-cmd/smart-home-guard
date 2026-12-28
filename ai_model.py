
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

# Normal IoT activity training data
rng = np.random.default_rng(42)

normal_data = np.column_stack([
    rng.integers(0, 3, 500),       # Failed attempts
    rng.integers(1, 21, 500),      # Requests per minute
    rng.choice([0, 1], 500, p=[0.9, 0.1]),  # Unusual hour
    rng.choice([0, 1], 500, p=[0.98, 0.02]), # Unknown device
    rng.choice([0, 1], 500, p=[0.98, 0.02])  # Critical device access
])

# Build and train AI model
model = Pipeline([
    ("scaler", StandardScaler()),
    ("detector", IsolationForest(
        contamination=0.05,
        random_state=42
    ))
])

model.fit(normal_data)

def detect_threat(failed_attempts, requests_per_minute,
                  unusual_hour, unknown_device,
                  critical_device_access):

    activity = np.array([[
        failed_attempts,
        requests_per_minute,
        unusual_hour,
        unknown_device,
        critical_device_access
    ]])

    prediction = model.predict(activity)
    anomaly_score = model.decision_function(activity)

    if (failed_attempts >= 5 or
        (unknown_device == 1 and critical_device_access == 1)):
        severity = "High"
    elif prediction[0] == -1:
        severity = "Medium"
    else:
        severity = "Low"

    return {
        "status": "Suspicious" if severity != "Low" else "Normal",
        "severity": severity,
        "anomaly_score": round(float(anomaly_score[0]), 4)
    }


if __name__ == "__main__":
    result = detect_threat(6, 90, 1, 1, 1)
    print("AI Detection Result:", result)
