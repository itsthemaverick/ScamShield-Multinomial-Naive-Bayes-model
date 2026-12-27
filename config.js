/**
 * Configuration settings for ScamShield AI (Node.js / Render edition).
 */

const path = require("path");

const BASE_DIR = __dirname;

module.exports = {
  APP_NAME: "ScamShield AI",
  APP_VERSION: "1.0.0",

  BASE_DIR,
  MODEL_DIR: path.join(BASE_DIR, "model"),
  MODEL_PATH: path.join(BASE_DIR, "model", "model.json"),
  METADATA_PATH: path.join(BASE_DIR, "model", "model_metadata.json"),
  DATASET_PATH: path.join(BASE_DIR, "dataset", "SMSSpamCollection"),

  // Render automatically injects process.env.PORT and requires binding to 0.0.0.0
  HOST: process.env.HOST || "0.0.0.0",
  PORT: parseInt(process.env.PORT || "5000", 10),
  NODE_ENV: process.env.NODE_ENV || "development",

  // Input validation & rate limiting
  MAX_MESSAGE_LENGTH: 5000,
  MIN_MESSAGE_LENGTH: 2,
  RATE_LIMIT_MAX_REQUESTS: 60,
  RATE_LIMIT_WINDOW_MS: 60 * 1000,

  // Hybrid classification thresholds (matched to Python edition)
  SCAM_PROBABILITY_THRESHOLD: 0.72,
  SUSPICIOUS_PROBABILITY_THRESHOLD: 0.40,
  RULE_SCAM_SCORE_THRESHOLD: 6,
  RULE_SUSPICIOUS_SCORE_THRESHOLD: 2,
};
