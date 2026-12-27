/**
 * Standalone evaluation script for ScamShield AI (Node.js).
 */

const fs = require("fs");
const config = require("./config");
const {
  loadDataset,
  stratifiedSplit,
  vectorizeDocument,
  evaluateModel,
} = require("./train_model");

function runEvaluation() {
  if (!fs.existsSync(config.MODEL_PATH)) {
    console.error("Error: Trained model file not found at model/model.json.");
    console.error("Run 'npm run train' first.");
    process.exit(1);
  }

  const model = JSON.parse(fs.readFileSync(config.MODEL_PATH, "utf8"));
  const rows = loadDataset(config.DATASET_PATH);
  const { test } = stratifiedSplit(rows, 0.2, 42);

  const XTest = test.map((r) => vectorizeDocument(r.cleanMessage, model.vocab, model.idf));
  const yTest = test.map((r) => r.target);

  const metrics = evaluateModel(model, XTest, yTest);
  const cm = metrics.confusion_matrix;
  const totalSpam = cm.true_positive + cm.false_negative;
  const fnRate = totalSpam ? ((cm.false_negative / totalSpam) * 100).toFixed(2) : "0.00";

  console.log("=== ScamShield AI (Node.js) — Saved Model Evaluation ===");
  console.log(`Model type       : ${model.model_type}`);
  console.log(`Test set size    : ${yTest.length} messages (${totalSpam} spam)`);
  console.log(`Accuracy         : ${(metrics.accuracy * 100).toFixed(2)}%`);
  console.log(`Precision (Spam) : ${(metrics.precision * 100).toFixed(2)}%`);
  console.log(`Recall (Spam)    : ${(metrics.recall * 100).toFixed(2)}%`);
  console.log(`F1-Score (Spam)  : ${(metrics.f1_score * 100).toFixed(2)}%`);
  console.log(`False Negatives  : ${cm.false_negative} (${fnRate}% of actual spam missed)`);
  console.log(`False Positives  : ${cm.false_positive} (legitimate messages flagged)`);
  console.log(
    `Confusion Matrix : [[${cm.true_negative}, ${cm.false_positive}], [${cm.false_negative}, ${cm.true_positive}]]`
  );
}

if (require.main === module) {
  runEvaluation();
}
