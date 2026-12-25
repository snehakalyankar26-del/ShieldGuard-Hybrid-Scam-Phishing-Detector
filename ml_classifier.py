"""
ml_classifier.py
----------------
Lightweight Hybrid Machine Learning Scam Classifier (TF-IDF + LogisticRegression)
using scikit-learn. Trained on a balanced built-in dataset of English, Hinglish,
and Marathi safe vs. scam messages (and supports optional custom CSV training).

Model artifacts are saved to database/scam_ml_model.joblib.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "database" / "scam_ml_model.joblib"
METRICS_PATH = BASE_DIR / "database" / "scam_ml_metrics.json"

# Balanced labeled dataset: (message_text, label) -> 1 = scam, 0 = safe
TRAINING_SAMPLES: list[tuple[str, int]] = [
    # --- SCAM MESSAGES (English, Hinglish, Marathi) ---
    ("URGENT! Your SBI bank account will be blocked today. Update KYC immediately at http://sbi-kyc.top and share OTP.", 1),
    ("Dear customer, your PAN card is not linked with Aadhaar. Account suspended in 24 hours. Click http://pan-update.xyz", 1),
    ("Congratulations! You have won Rs. 25,00,000 in KBC lucky draw. Pay processing fee to claim your prize now.", 1),
    ("Final notice from CBI and Customs. Your parcel contains illegal drugs. Digital arrest warrant issued! Pay fine on WhatsApp.", 1),
    ("Your electricity power will be disconnected tonight at 9 PM because previous bill is unpaid. Call 9876543210 immediately.", 1),
    ("Part-time work from home job! Earn Rs. 5000 daily by liking YouTube videos and rating hotels. Join our Telegram group now.", 1),
    ("Plz share ur 0tp and cvv immediately to v3r1fy your b4nk account or it will be frozen.", 1),
    ("Scan this QR code and enter your UPI PIN to receive Rs. 10,000 cashback refund directly in your account.", 1),
    ("Download AnyDesk app and share the 9-digit support code so our bank executive can unblock your YONO account.", 1),
    ("Instant pre-approved loan of Rs. 5 lakh without documents or CIBIL score! Pay Rs. 999 registration fee to unlock.", 1),
    ("FREE iPhone 15 winner! You are our lucky customer. Claim your gift voucher before it expires: https://bit.ly/win-free", 1),
    ("Aapka bank khata aaj band ho jayega! Turant KYC update karo aur OTP bhejo warna account block ho jayega.", 1),
    ("Badhai ho! Aapne Rs. 50,000 ka inaam jeeta hai. Paise pane ke liye abhi link par click kare aur UPI PIN dale.", 1),
    ("Police case aur digital giraftari se bachne ke liye turant sampark kare. Aapke naam se illegal parcel pakda gaya hai.", 1),
    ("Bijli ka bill jama nahi hua hai, aaj raat line kat jayegi. Turant diye gaye number par call karein.", 1),
    ("Ghar baithe roz 3000 kamaye! Telegram join karo aur crypto double investment plan me paisa lagao.", 1),
    ("Tumcha bank khate aaj band honar aahe. Tattkal KYC update kara ani OTP pathva nahi tar khate block hoil.", 1),
    ("Abhinandan! Tumhala 25000 rupayanche cashback milale aahe. Paise ghenyasaathi QR scan kara ani PIN taka.", 1),
    ("Aadhaar card update pending! Download apk file http://update-aadhaar.xyz/app.apk to avoid SIM deactivation.", 1),
    ("Unauthorized login detected on your HDFC NetBanking account. Confirm password at http://hdfc-verify.online", 1),
    ("Your Paytm wallet is suspended. Enter debit card number, expiry date, and ATM PIN to reactivate immediately.", 1),
    ("FedEx parcel held at customs. Pay clearance fee via gift card or wire transfer to avoid legal action.", 1),
    ("Income tax refund of Rs. 18,450 approved! Verify bank details at http://it-refund-claim.click within 2 hours.", 1),
    ("You have an unpaid e-challan court notice. Pay penalty now using http://echallan-pay.top/fine", 1),
    ("Double your money in 7 days! Guaranteed crypto profit returns. Send Rs. 2000 to get started today.", 1),
    ("SIM card will be deactivated in 24 hrs! Share OTP received on your mobile to complete urgent eKYC.", 1),
    ("Amazon order refund failed. Install TeamViewer QuickSupport and call customer care number 9123456789.", 1),
    ("Strict confidential business proposal: unclaimed funds of 5 million dollars waiting for transfer fee.", 1),
    ("Claim festival bonus voucher Rs. 5000 free! Click here now before tonight: https://tinyurl.com/free-bonus", 1),
    ("Urgent password reset required for Microsoft Office 365 account. Verify credentials at http://ms-login.icu", 1),
    ("Mere dost urgent paisa bhejo hospital emergency hai, Google Pay number par abhi 5000 transfer karo.", 1),
    ("Lottery jackpot winner notification! Submit Aadhaar copy, bank account number, and advance fee.", 1),

    # --- SAFE MESSAGES (English, Hinglish, Marathi) ---
    ("Hi Rahul, are we meeting in the library at 4 PM to review our MSBTE project slides?", 0),
    ("Hello students, please submit your final-year report draft by Friday at 10:30 AM in Seminar Hall 2.", 0),
    ("Good morning! Can you share the notes from today's computer networks lecture?", 0),
    ("Your appointment with Dr. Kulkarni is confirmed for tomorrow at 11:00 AM at City Clinic.", 0),
    ("Mom asked if you will reach home for dinner by 8 PM tonight.", 0),
    ("Happy birthday! Wishing you great health, success, and happiness this year.", 0),
    ("The college coding club meeting is rescheduled to Wednesday afternoon in Lab 3.", 0),
    ("Thanks for helping me debug the Flask database script yesterday, it works cleanly now.", 0),
    ("Please bring your practical journal and ID card for tomorrow's external viva exam.", 0),
    ("Reminder: Library book 'Operating System Concepts' is due for return next Monday.", 0),
    ("Your train ticket PNR is booked. Departure from Pune station is at 6:15 AM.", 0),
    ("Let's grab tea outside the canteen after the lecture finishes.", 0),
    ("Hey, I uploaded the updated PowerPoint slides to our shared college Google Drive folder.", 0),
    ("Aaj shaam ko cricket khelne ground par milte hain 5 baje.", 0),
    ("Kal college me practical submission hai, apna file aur journal leke aana.", 0),
    ("Bhai notes bhej de kal ke DBMS class ke, mera notebook ghar reh gaya.", 0),
    ("Aaj dopahar ko assignment complete karke group me photo bhej dunga.", 0),
    ("Udya sakali 9 vajta college la bhetuya project discussion sathi.", 0),
    ("Mi PPT slides update kelya aahet, ekda check karun sang kasha vattat.", 0),
    ("Ghari yetana doodh ani bhaji gheun ye, aai ne sangitle aahe.", 0),
    ("Please find the agenda for our weekly team sync attached for tomorrow morning.", 0),
    ("Congratulations on completing your internship! Let's celebrate this weekend.", 0),
    ("The cafeteria menu today includes poha, samosa, and masala chai.", 0),
    ("Can you check if my laptop charger is still in the seminar room?", 0),
    ("Semester exam timetable has been posted on the official college notice board.", 0),
    ("Thanks for the payment of Rs. 250 for your share of the lunch bill.", 0),
    ("Weather forecast shows light rain tomorrow evening, carry an umbrella.", 0),
    ("Don't forget to push your latest commits to the project repository before tonight.", 0),
    ("Good luck for your presentation today! You prepared really well.", 0),
    ("I will call you back in ten minutes after finishing this phone call.", 0),
    ("Our electricity meter reading will be taken during normal office hours on Thursday.", 0),
    ("Please review section 3 of the project black book and fix any spelling typos.", 0),
]

_cached_model = None
_cached_metrics = None


def train_and_save_model(save_path: Path = MODEL_PATH) -> tuple[Any, dict[str, Any]]:
    """Train TF-IDF + LogisticRegression classifier and evaluate via 5-fold CV."""
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import make_scorer, precision_score, recall_score, f1_score, accuracy_score
    from sklearn.model_selection import StratifiedKFold, cross_validate
    from sklearn.pipeline import Pipeline

    texts = [t for t, _ in TRAINING_SAMPLES]
    labels = [y for _, y in TRAINING_SAMPLES]

    pipeline = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    min_df=1,
                ),
            ),
            ("clf", LogisticRegression(C=2.0, max_iter=1000, random_state=42)),
        ]
    )

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    scoring = {
        "accuracy": make_scorer(accuracy_score),
        "precision": make_scorer(precision_score, zero_division=0),
        "recall": make_scorer(recall_score, zero_division=0),
        "f1": make_scorer(f1_score, zero_division=0),
    }
    cv_res = cross_validate(pipeline, texts, labels, cv=cv, scoring=scoring)

    # Fit final model on full dataset
    pipeline.fit(texts, labels)

    metrics = {
        "model_name": "TF-IDF + LogisticRegression",
        "training_samples": len(texts),
        "scam_samples": sum(labels),
        "safe_samples": len(labels) - sum(labels),
        "cv_folds": 5,
        "accuracy": round(float(cv_res["test_accuracy"].mean()) * 100, 1),
        "precision": round(float(cv_res["test_precision"].mean()) * 100, 1),
        "recall": round(float(cv_res["test_recall"].mean()) * 100, 1),
        "f1": round(float(cv_res["test_f1"].mean()) * 100, 1),
    }

    save_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, save_path)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return pipeline, metrics


def get_model_and_metrics() -> tuple[Any | None, dict[str, Any]]:
    """Load cached ML model (training once if missing)."""
    global _cached_model, _cached_metrics
    if _cached_model is not None and _cached_metrics is not None:
        return _cached_model, _cached_metrics

    try:
        if MODEL_PATH.exists() and METRICS_PATH.exists():
            _cached_model = joblib.load(MODEL_PATH)
            _cached_metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        else:
            _cached_model, _cached_metrics = train_and_save_model()
        return _cached_model, _cached_metrics
    except Exception:
        return None, {"available": False}


def predict_scam_probability(text: str) -> dict[str, Any]:
    """Return hybrid ML scam probability estimate for a message."""
    cleaned = (text or "").strip()
    if not cleaned:
        return {"available": False, "scam_probability_pct": 0}

    model, metrics = get_model_and_metrics()
    if model is None:
        return {"available": False, "scam_probability_pct": 0}

    try:
        prob = float(model.predict_proba([cleaned])[0][1])
        pct = round(prob * 100, 1)
        label = "Likely Scam" if prob >= 0.65 else ("Uncertain / Suspicious" if prob >= 0.42 else "Likely Safe")
        return {
            "available": True,
            "model_name": metrics.get("model_name", "TF-IDF + LogisticRegression"),
            "scam_probability": round(prob, 4),
            "scam_probability_pct": pct,
            "prediction": label,
            "metrics": metrics,
        }
    except Exception:
        return {"available": False, "scam_probability_pct": 0}


if __name__ == "__main__":
    _, stats = train_and_save_model()
    print("Trained & saved ML model:")
    print(json.dumps(stats, indent=2))
