/**
 * Express web server for ScamShield AI (Node.js / Render Edition).
 *
 * Designed for zero-config deployment on Render (reads process.env.PORT,
 * binds to 0.0.0.0, exposes /health, trusts Render's reverse proxy for rate limiting)
 * while preserving strict privacy (no message storage or logging, XSS protection).
 */

const path = require("path");
const express = require("express");
const config = require("./config");
const { ScamClassifier } = require("./detection/classifier");

class SimpleRateLimiter {
  constructor(maxRequests, windowMs) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.hits = new Map();
  }

  allow(clientIp) {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    let bucket = this.hits.get(clientIp);
    if (!bucket) {
      bucket = [];
      this.hits.set(clientIp, bucket);
    }
    while (bucket.length > 0 && bucket[0] < cutoff) {
      bucket.shift();
    }
    if (bucket.length >= this.maxRequests) {
      return false;
    }
    bucket.push(now);
    return true;
  }
}

function validateMessage(rawText) {
  if (typeof rawText !== "string" || !rawText.trim()) {
    return "Please paste or enter a message before clicking Analyze Message.";
  }
  if (rawText.trim().length < config.MIN_MESSAGE_LENGTH) {
    return "The message is too short to analyze. Please paste the full message.";
  }
  if (rawText.length > config.MAX_MESSAGE_LENGTH) {
    return `Message exceeds the maximum allowed length of ${config.MAX_MESSAGE_LENGTH.toLocaleString()} characters.`;
  }
  return null;
}

function createApp(options = {}) {
  const app = express();
  const classifier = options.classifier || new ScamClassifier();
  const rateLimiter = new SimpleRateLimiter(
    config.RATE_LIMIT_MAX_REQUESTS,
    config.RATE_LIMIT_WINDOW_MS
  );

  // Trust Render's reverse proxy so req.ip reflects the client IP
  app.set("trust proxy", 1);
  app.disable("x-powered-by");

  app.set("view engine", "ejs");
  app.set("views", path.join(config.BASE_DIR, "views"));

  // Strict request body limits (64 KB)
  app.use(express.urlencoded({ extended: false, limit: "64kb" }));
  app.use(express.json({ limit: "64kb" }));
  app.use(express.static(path.join(config.BASE_DIR, "public")));

  // Security headers
  app.use((req, res, next) => {
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    );
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cache-Control", "no-store");
    next();
  });

  // Shared template locals
  app.use((req, res, next) => {
    res.locals.appName = config.APP_NAME;
    res.locals.appVersion = config.APP_VERSION;
    res.locals.modelLoaded = classifier.modelLoaded;
    res.locals.modelWarning = classifier.loadError;
    res.locals.modelVersion = classifier.modelLoaded
      ? classifier.metadata.model_version || "1.0.0"
      : "Not Loaded";
    res.locals.maxMessageLength = config.MAX_MESSAGE_LENGTH;
    res.locals.runtimeEnv = config.NODE_ENV;
    next();
  });

  app.get("/health", (_req, res) => {
    res.status(200).json({
      status: "ok",
      model_loaded: classifier.modelLoaded,
      version: config.APP_VERSION,
    });
  });

  app.get("/", (_req, res) => {
    res.render("index", {
      activePage: "home",
      result: null,
      errorMessage: null,
      submittedText: "",
    });
  });

  app.post("/", (req, res) => {
    const clientIp = req.ip || "local";
    if (!rateLimiter.allow(clientIp)) {
      return res.status(429).render("index", {
        activePage: "home",
        result: null,
        errorMessage: "Too many requests in a short period. Please wait a moment and try again.",
        submittedText: "",
      });
    }

    const submittedText = typeof req.body.message === "string" ? req.body.message : "";
    const errorMessage = validateMessage(submittedText);
    const result = errorMessage ? null : classifier.analyze(submittedText);

    return res.render("index", {
      activePage: "home",
      result,
      errorMessage,
      submittedText,
    });
  });

  app.post("/api/analyze", (req, res) => {
    const clientIp = req.ip || "local";
    if (!rateLimiter.allow(clientIp)) {
      return res.status(429).json({ error: "Rate limit exceeded. Please wait a moment." });
    }

    const message = req.body ? req.body.message : undefined;
    if (typeof message !== "string") {
      return res.status(400).json({ error: "Field 'message' must be a string." });
    }

    const validationError = validateMessage(message);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }

    const analysis = classifier.analyze(message);
    return res.json({
      classification: analysis.classification,
      risk_level: analysis.risk_level,
      status_code: analysis.status_code,
      confidence_percent: analysis.confidence_percent,
      ml_spam_probability: analysis.ml_spam_probability,
      model_loaded: analysis.model_loaded,
      model_warning: analysis.model_warning,
      matched_rules: analysis.matched_rules,
      matched_phrases: analysis.matched_phrases,
      explanation: analysis.explanation,
      recommendations: analysis.recommendations,
      disclaimer: analysis.disclaimer,
    });
  });

  app.get("/safety", (_req, res) => {
    res.render("safety", { activePage: "safety" });
  });

  app.get("/model-info", (_req, res) => {
    res.render("model_info", {
      activePage: "model_info",
      metadata: classifier.metadata,
    });
  });

  app.get("/about", (_req, res) => {
    res.render("about", { activePage: "about" });
  });

  // Handle oversized payloads cleanly
  app.use((err, _req, res, next) => {
    if (err && err.type === "entity.too.large") {
      return res.status(413).render("index", {
        activePage: "home",
        result: null,
        errorMessage: "Submitted payload is too large. Please paste a shorter message.",
        submittedText: "",
      });
    }
    return next(err);
  });

  return app;
}

const app = createApp();
app.createApp = createApp;

if (require.main === module) {
  const server = app.listen(config.PORT, config.HOST, () => {
    console.log("================================================================");
    console.log(`  ${config.APP_NAME} v${config.APP_VERSION} (Node.js / Express)`);
    console.log("================================================================");
    console.log(`  Listening on : http://${config.HOST}:${config.PORT}`);
    console.log(`  Environment  : ${config.NODE_ENV}`);
    console.log("  Privacy      : In-memory inference only. Messages are never stored.");
    console.log("================================================================");
  });

  const shutdown = () => {
    console.log("\nShutting down ScamShield AI cleanly...");
    server.close(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

module.exports = app;
