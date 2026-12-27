/**
 * Local ML classifier & hybrid analysis coordinator for ScamShield AI (Node.js).
 *
 * Loads model/model.json locally (zero external APIs, zero Python runtime needed),
 * runs TF-IDF + linear model inference, merges with the 10-category rule engine,
 * and falls back transparently to rule-only mode if model files are missing.
 */

const fs = require("fs");
const config = require("../config");
const { cleanText } = require("../preprocess");
const { vectorizeDocument, predictProb } = require("../train_model");
const { detectPatterns, highlightMessageSafe } = require("./patternDetector");
const { generateRecommendations } = require("./recommendations");

const CONFIDENCE_DISCLAIMER =
  "Model confidence reflects how closely this text resembles patterns in the " +
  "local training dataset. It is not a guarantee and is not the true mathematical " +
  "probability that a message is genuinely fraudulent.";

class ScamClassifier {
  constructor(options = {}) {
    this.modelPath = options.modelPath || config.MODEL_PATH;
    this.metadataPath = options.metadataPath || config.METADATA_PATH;
    this.model = null;
    this.metadata = {};
    this.modelLoaded = false;
    this.loadError = null;
    this.loadArtifacts();
  }

  loadArtifacts() {
    this.model = null;
    this.metadata = {};
    this.modelLoaded = false;
    this.loadError = null;

    if (!fs.existsSync(this.modelPath)) {
      this.loadError =
        "Trained machine learning model file (model/model.json) is missing. " +
        "Run 'npm run train' to train and save the local model. " +
        "ScamShield AI is currently running in Rule-Based Fallback Mode only.";
      return;
    }

    try {
      this.model = JSON.parse(fs.readFileSync(this.modelPath, "utf8"));
      this.modelLoaded = true;
    } catch (err) {
      this.loadError =
        `Failed to load local model file (${err.name}). ` +
        "Re-run 'npm run train' to regenerate it. Running in Rule-Based Fallback Mode only.";
      return;
    }

    if (fs.existsSync(this.metadataPath)) {
      try {
        this.metadata = JSON.parse(fs.readFileSync(this.metadataPath, "utf8"));
      } catch (_err) {
        this.metadata = {};
      }
    }
  }

  predictSpamProbability(message) {
    if (!this.modelLoaded || !this.model) return null;
    const cleaned = cleanText(message);
    if (!cleaned) return 0.0;
    const vec = vectorizeDocument(cleaned, this.model.vocab, this.model.idf);
    return predictProb(this.model, vec);
  }

  analyze(message) {
    const patternResult = detectPatterns(message);
    const ruleScore = patternResult.totalScore;
    const spamProb = this.predictSpamProbability(message);

    let classification;
    let riskLevel;
    let statusCode;
    let confidencePercent = null;

    if (spamProb !== null) {
      if (
        spamProb >= config.SCAM_PROBABILITY_THRESHOLD ||
        ruleScore >= config.RULE_SCAM_SCORE_THRESHOLD ||
        (spamProb >= config.SUSPICIOUS_PROBABILITY_THRESHOLD && ruleScore >= 3)
      ) {
        classification = "SPAM / SCAM";
        riskLevel = "High";
        statusCode = "scam";
        confidencePercent = Number(
          (Math.max(spamProb, Math.min(0.95, 0.55 + ruleScore * 0.06)) * 100).toFixed(1)
        );
      } else if (
        spamProb >= config.SUSPICIOUS_PROBABILITY_THRESHOLD ||
        ruleScore >= config.RULE_SUSPICIOUS_SCORE_THRESHOLD
      ) {
        classification = "SUSPICIOUS";
        riskLevel = "Moderate";
        statusCode = "suspicious";
        confidencePercent = Number(
          (Math.max(spamProb, Math.min(0.75, 0.45 + ruleScore * 0.07)) * 100).toFixed(1)
        );
      } else {
        classification = "SAFE / LIKELY LEGITIMATE";
        riskLevel = "Low";
        statusCode = "safe";
        confidencePercent = Number(((1.0 - spamProb) * 100).toFixed(1));
      }
    } else {
      if (ruleScore >= config.RULE_SCAM_SCORE_THRESHOLD) {
        classification = "SPAM / SCAM";
        riskLevel = "High";
        statusCode = "scam";
      } else if (ruleScore >= config.RULE_SUSPICIOUS_SCORE_THRESHOLD) {
        classification = "SUSPICIOUS";
        riskLevel = "Moderate";
        statusCode = "suspicious";
      } else {
        classification = "SAFE / LIKELY LEGITIMATE";
        riskLevel = "Low";
        statusCode = "safe";
      }
    }

    const explanation = this._buildExplanation(classification, patternResult);
    const recommendations = generateRecommendations(
      classification,
      patternResult.matchedRules
    );
    const highlightedMessage = highlightMessageSafe(message, patternResult.spans);

    return {
      classification,
      risk_level: riskLevel,
      status_code: statusCode,
      confidence_percent: confidencePercent,
      ml_spam_probability: spamProb !== null ? Number((spamProb * 100).toFixed(1)) : null,
      model_loaded: this.modelLoaded,
      model_warning: this.loadError,
      matched_rules: patternResult.matchedRules,
      matched_phrases: patternResult.matchedPhrases,
      highlighted_message: highlightedMessage,
      explanation,
      recommendations,
      rule_score: ruleScore,
      disclaimer: CONFIDENCE_DISCLAIMER,
    };
  }

  _buildExplanation(classification, patternResult) {
    const categories = patternResult.matchedRules.map((r) => r.category);

    if (!this.modelLoaded) {
      if (categories.length > 0) {
        return (
          `The local ML model is not loaded, so only rule-based checks were run. ` +
          `This message matched known scam warning signs: ${categories.slice(0, 3).join(", ")}. ` +
          `Treat it with caution.`
        );
      }
      return (
        "The local ML model is not loaded, so only rule-based checks were run. " +
        "No common scam phrases were detected, but please still verify unfamiliar senders."
      );
    }

    if (classification === "SPAM / SCAM") {
      if (categories.length > 0) {
        return (
          `This message strongly resembles known scam or spam messages and triggered ` +
          `high-risk warning signs (${categories.slice(0, 3).join(", ")}). Do not follow ` +
          `its instructions or share personal information.`
        );
      }
      return (
        "The wording and structure of this message closely match spam and scam " +
        "messages seen in the local training dataset. Verify the sender before taking any action."
      );
    }

    if (classification === "SUSPICIOUS") {
      if (categories.length > 0) {
        return (
          `This message contains warning signs commonly used in scams (${categories.slice(0, 3).join(", ")}). ` +
          `It may be fraudulent or an aggressive marketing message—verify it through an official channel before responding.`
        );
      }
      return (
        "The local classifier detected language patterns similar to spam messages. " +
        "Double-check who sent it before clicking links or replying."
      );
    }

    return (
      "This message did not match common scam tactics and its wording is consistent " +
      "with normal, everyday communication. Even so, never share passwords or OTPs " +
      "if you were not expecting the message."
    );
  }
}

module.exports = {
  ScamClassifier,
  CONFIDENCE_DISCLAIMER,
};
