# ScamShield AI (Node.js / Render Edition)

A lightweight, web-based **Scam & Phishing Detection System** built in **Node.js + Express + EJS** with a pure JavaScript **TF-IDF + Multinomial Naive Bayes / Logistic Regression** classifier and a 10-category rule-based pattern detector. Designed for one-click deployment on **Render** with zero Python runtime, zero external AI APIs, and zero database required.

## Evaluation Results (UCI SMS Spam Collection)

Evaluated on a 20% stratified holdout test set (1,114 messages: 965 ham, 149 spam):

| Model | Accuracy | Precision (Spam) | Recall (Spam) | F1-Score | False Negatives (Missed Scams) | False Positives |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Multinomial Naive Bayes (Selected)** | **98.74%** | **99.27%** | **91.28%** | **95.10%** | **13** | **1** |
| Logistic Regression | 98.65% | 95.27% | 94.63% | 94.95% | 8 | 7 |

## Deploy on Render

### Option 1: Blueprint (`render.yaml`) — Recommended
1. Push this folder (`ScamShield-Node`) to a GitHub repository.
2. In the [Render Dashboard](https://dashboard.render.com/), click **New +** → **Blueprint**.
3. Connect your repository — Render automatically reads `render.yaml`, runs `npm install`, starts `npm start`, and monitors `/health`.

### Option 2: Manual Web Service on Render
- **Environment**: Node
- **Build Command**: `npm install`
- **Start Command**: `npm start`
- **Health Check Path**: `/health`
- **Environment Variable**: `NODE_ENV=production`

The pre-trained `model/model.json` and `model/model_metadata.json` are already included, so Render deploys immediately without needing to retrain during startup.

## Local Development & Verification

```bash
npm install
npm start          # Starts server at http://localhost:5000
npm test           # Runs all unit and HTTP integration tests
npm run train      # Retrains model/model.json from dataset/SMSSpamCollection
npm run evaluate   # Evaluates saved model on the 20% holdout test set
```

## Privacy & Security

- **Zero External AI APIs**: All TF-IDF vectorization, ML inference, and pattern detection run locally inside Node.js.
- **Zero Storage / Logging**: Submitted messages are processed in memory and discarded immediately.
- **XSS & Abuse Protection**: Strict `Content-Security-Policy`, `X-Frame-Options: DENY`, HTML escaping before `<mark>` highlighting, 5,000-character limit, and per-IP rate limiting (with `trust proxy` enabled for Render).
"# ScamShield-Multinomial-Naive-Bayes-model" 
