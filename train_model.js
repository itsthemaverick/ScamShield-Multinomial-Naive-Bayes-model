/**
 * Pure Node.js ML training pipeline for ScamShield AI.
 *
 * Loads the UCI SMS Spam Collection, performs a deterministic 80/20 stratified
 * split, builds sublinear L2-normalized TF-IDF features (unigrams + bigrams),
 * trains Multinomial Naive Bayes (primary) and L2-regularized Logistic Regression
 * (comparison with balanced class weights), evaluates both with special attention
 * to false negatives, and saves the best model to model/model.json.
 */

const fs = require("fs");
const config = require("./config");
const { cleanText, tokenizeNgrams } = require("./preprocess");

function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function shuffleInPlace(arr, rng) {
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
}

function loadDataset(datasetPath) {
  if (!fs.existsSync(datasetPath)) {
    throw new Error(
      `Dataset not found at ${datasetPath}. Place 'SMSSpamCollection' inside dataset/.`
    );
  }
  const raw = fs.readFileSync(datasetPath, "utf8");
  const lines = raw.split(/\r?\n/);
  const rows = [];

  for (const line of lines) {
    if (!line.trim()) continue;
    const tabIdx = line.indexOf("\t");
    if (tabIdx === -1) continue;
    const label = line.slice(0, tabIdx).trim().toLowerCase();
    const message = line.slice(tabIdx + 1);
    if (label !== "ham" && label !== "spam") continue;
    const cleaned = cleanText(message);
    if (!cleaned) continue;
    rows.push({
      target: label === "spam" ? 1 : 0,
      cleanMessage: cleaned,
    });
  }
  return rows;
}

function stratifiedSplit(rows, testRatio = 0.2, seed = 42) {
  const ham = rows.filter((r) => r.target === 0);
  const spam = rows.filter((r) => r.target === 1);
  const rng = mulberry32(seed);
  shuffleInPlace(ham, rng);
  shuffleInPlace(spam, rng);

  const hamTestCount = Math.round(ham.length * testRatio);
  const spamTestCount = Math.round(spam.length * testRatio);

  const test = [...ham.slice(0, hamTestCount), ...spam.slice(0, spamTestCount)];
  const train = [...ham.slice(hamTestCount), ...spam.slice(spamTestCount)];

  shuffleInPlace(train, rng);
  shuffleInPlace(test, rng);
  return { train, test };
}

function fitTfidf(trainRows, minDf = 2, maxFeatures = 12000) {
  const dfMap = new Map();
  const tfTotal = new Map();

  for (const row of trainRows) {
    const tokens = tokenizeNgrams(row.cleanMessage);
    const seen = new Set();
    for (const tok of tokens) {
      tfTotal.set(tok, (tfTotal.get(tok) || 0) + 1);
      if (!seen.has(tok)) {
        seen.add(tok);
        dfMap.set(tok, (dfMap.get(tok) || 0) + 1);
      }
    }
  }

  const candidates = [];
  for (const [term, df] of dfMap.entries()) {
    if (df >= minDf) {
      candidates.push({ term, df, tf: tfTotal.get(term) || 0 });
    }
  }

  candidates.sort((a, b) => b.tf - a.tf || a.term.localeCompare(b.term));
  const selected = candidates.slice(0, maxFeatures);

  const nDocs = trainRows.length;
  const vocab = {};
  const idf = new Array(selected.length);

  for (let i = 0; i < selected.length; i += 1) {
    vocab[selected[i].term] = i;
    // Smooth IDF matching scikit-learn: log((1 + n) / (1 + df)) + 1
    idf[i] = Math.log((1 + nDocs) / (1 + selected[i].df)) + 1.0;
  }

  return { vocab, idf };
}

function vectorizeDocument(cleanedText, vocab, idf) {
  const tokens = tokenizeNgrams(cleanedText);
  const counts = new Map();

  for (const tok of tokens) {
    const idx = vocab[tok];
    if (idx !== undefined) {
      counts.set(idx, (counts.get(idx) || 0) + 1);
    }
  }

  const indices = [];
  const values = [];
  let normSq = 0;

  for (const [idx, count] of counts.entries()) {
    const val = (1.0 + Math.log(count)) * idf[idx]; // sublinear_tf = true
    indices.push(idx);
    values.push(val);
    normSq += val * val;
  }

  if (normSq > 0) {
    const invNorm = 1.0 / Math.sqrt(normSq);
    for (let i = 0; i < values.length; i += 1) {
      values[i] *= invNorm;
    }
  }

  return { indices, values };
}

function trainMultinomialNB(X, y, vocabSize, alpha = 0.3) {
  const sum0 = new Float64Array(vocabSize);
  const sum1 = new Float64Array(vocabSize);
  let total0 = 0;
  let total1 = 0;
  let count0 = 0;
  let count1 = 0;

  for (let i = 0; i < X.length; i += 1) {
    const { indices, values } = X[i];
    if (y[i] === 1) {
      count1 += 1;
      for (let j = 0; j < indices.length; j += 1) {
        sum1[indices[j]] += values[j];
        total1 += values[j];
      }
    } else {
      count0 += 1;
      for (let j = 0; j < indices.length; j += 1) {
        sum0[indices[j]] += values[j];
        total0 += values[j];
      }
    }
  }

  const logPrior0 = Math.log(count0 / (count0 + count1));
  const logPrior1 = Math.log(count1 / (count0 + count1));
  const denom0 = total0 + alpha * vocabSize;
  const denom1 = total1 + alpha * vocabSize;

  // Equivalent linear decision form: log P(spam|x) - log P(ham|x) = w . x + b
  const weights = new Array(vocabSize);
  for (let k = 0; k < vocabSize; k += 1) {
    weights[k] = Math.log((sum1[k] + alpha) / denom1) - Math.log((sum0[k] + alpha) / denom0);
  }
  const intercept = logPrior1 - logPrior0;

  return { type: "Multinomial Naive Bayes", weights, intercept };
}

function sigmoid(z) {
  if (z >= 0) {
    const ez = Math.exp(-z);
    return 1.0 / (1.0 + ez);
  }
  const ez = Math.exp(z);
  return ez / (1.0 + ez);
}

/**
 * Train L2-regularized Logistic Regression with balanced class weights
 * using Adam optimization on sparse TF-IDF vectors.
 */
function trainLogisticRegression(X, y, vocabSize, options = {}) {
  const epochs = options.epochs || 60;
  const lr = options.lr || 0.08;
  const l2Lambda = options.l2Lambda || 1e-4;

  const n = X.length;
  let nSpam = 0;
  for (let i = 0; i < n; i += 1) if (y[i] === 1) nSpam += 1;
  const nHam = n - nSpam;

  const wSpam = n / (2.0 * nSpam);
  const wHam = n / (2.0 * nHam);

  const weights = new Float64Array(vocabSize);
  let intercept = 0.0;

  const mW = new Float64Array(vocabSize);
  const vW = new Float64Array(vocabSize);
  let mB = 0.0;
  let vB = 0.0;

  const beta1 = 0.9;
  const beta2 = 0.999;
  const eps = 1e-8;

  for (let epoch = 1; epoch <= epochs; epoch += 1) {
    const gradW = new Float64Array(vocabSize);
    let gradB = 0.0;

    for (let i = 0; i < n; i += 1) {
      const { indices, values } = X[i];
      let z = intercept;
      for (let j = 0; j < indices.length; j += 1) {
        z += weights[indices[j]] * values[j];
      }
      const p = sigmoid(z);
      const sampleWeight = y[i] === 1 ? wSpam : wHam;
      const diff = (p - y[i]) * sampleWeight;
      gradB += diff;
      for (let j = 0; j < indices.length; j += 1) {
        gradW[indices[j]] += diff * values[j];
      }
    }

    const invN = 1.0 / n;
    const biasCorr1 = 1.0 - Math.pow(beta1, epoch);
    const biasCorr2 = 1.0 - Math.pow(beta2, epoch);

    // Update intercept
    const gB = gradB * invN;
    mB = beta1 * mB + (1 - beta1) * gB;
    vB = beta2 * vB + (1 - beta2) * gB * gB;
    intercept -= (lr * (mB / biasCorr1)) / (Math.sqrt(vB / biasCorr2) + eps);

    // Update weights with L2 penalty
    for (let k = 0; k < vocabSize; k += 1) {
      const g = gradW[k] * invN + l2Lambda * weights[k];
      mW[k] = beta1 * mW[k] + (1 - beta1) * g;
      vW[k] = beta2 * vW[k] + (1 - beta2) * g * g;
      weights[k] -= (lr * (mW[k] / biasCorr1)) / (Math.sqrt(vW[k] / biasCorr2) + eps);
    }
  }

  return {
    type: "Logistic Regression",
    weights: Array.from(weights, (v) => Number(v.toFixed(6))),
    intercept: Number(intercept.toFixed(6)),
  };
}

function predictProb(model, vec) {
  let z = model.intercept;
  const { indices, values } = vec;
  for (let j = 0; j < indices.length; j += 1) {
    z += model.weights[indices[j]] * values[j];
  }
  return sigmoid(z);
}

function evaluateModel(model, XTest, yTest) {
  let tn = 0;
  let fp = 0;
  let fn = 0;
  let tp = 0;

  for (let i = 0; i < XTest.length; i += 1) {
    const pred = predictProb(model, XTest[i]) >= 0.5 ? 1 : 0;
    const actual = yTest[i];
    if (actual === 0 && pred === 0) tn += 1;
    else if (actual === 0 && pred === 1) fp += 1;
    else if (actual === 1 && pred === 0) fn += 1;
    else tp += 1;
  }

  const total = tn + fp + fn + tp;
  const accuracy = total ? (tp + tn) / total : 0;
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;

  return {
    accuracy: Number(accuracy.toFixed(4)),
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1_score: Number(f1.toFixed(4)),
    confusion_matrix: {
      true_negative: tn,
      false_positive: fp,
      false_negative: fn,
      true_positive: tp,
    },
  };
}

function trainAndSave() {
  console.log(`Loading dataset from: ${config.DATASET_PATH}`);
  const rows = loadDataset(config.DATASET_PATH);
  const spamCount = rows.filter((r) => r.target === 1).length;
  const hamCount = rows.length - spamCount;
  console.log(`Loaded ${rows.length} valid messages (${hamCount} ham, ${spamCount} spam).`);

  const { train, test } = stratifiedSplit(rows, 0.2, 42);
  const { vocab, idf } = fitTfidf(train, 2, 12000);
  const vocabSize = idf.length;

  const XTrain = train.map((r) => vectorizeDocument(r.cleanMessage, vocab, idf));
  const yTrain = train.map((r) => r.target);
  const XTest = test.map((r) => vectorizeDocument(r.cleanMessage, vocab, idf));
  const yTest = test.map((r) => r.target);

  const nbModel = trainMultinomialNB(XTrain, yTrain, vocabSize, 0.3);
  const nbMetrics = evaluateModel(nbModel, XTest, yTest);

  const lrModel = trainLogisticRegression(XTrain, yTrain, vocabSize, {
    epochs: 65,
    lr: 0.08,
    l2Lambda: 1.5e-4,
  });
  const lrMetrics = evaluateModel(lrModel, XTest, yTest);

  console.log("\n--- Model Comparison (20% Stratified Holdout Test Set) ---");
  for (const [name, m] of [
    ["Multinomial Naive Bayes", nbMetrics],
    ["Logistic Regression", lrMetrics],
  ]) {
    const cm = m.confusion_matrix;
    console.log(
      `${name.padEnd(25)} | Acc: ${m.accuracy.toFixed(4)} | Prec: ${m.precision.toFixed(4)} | ` +
        `Rec: ${m.recall.toFixed(4)} | F1: ${m.f1_score.toFixed(4)} | ` +
        `FN (missed scams): ${cm.false_negative} | FP: ${cm.false_positive}`
    );
  }

  // Select best model by F1-score, breaking ties in favor of fewer false negatives
  const lrBetter =
    lrMetrics.f1_score > nbMetrics.f1_score ||
    (lrMetrics.f1_score === nbMetrics.f1_score &&
      lrMetrics.confusion_matrix.false_negative < nbMetrics.confusion_matrix.false_negative);

  const selectedModel = lrBetter ? lrModel : nbModel;
  const selectedMetrics = lrBetter ? lrMetrics : nbMetrics;

  fs.mkdirSync(config.MODEL_DIR, { recursive: true });

  const modelArtifact = {
    model_version: "1.0.0",
    model_type: selectedModel.type,
    vocab,
    idf: idf.map((v) => Number(v.toFixed(6))),
    weights: selectedModel.weights.map((v) => Number(v.toFixed(6))),
    intercept: Number(selectedModel.intercept.toFixed(6)),
  };

  const metadata = {
    model_version: "1.0.0",
    trained_at_utc: new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC",
    selected_model: selectedModel.type,
    dataset: {
      name: "UCI SMS Spam Collection",
      total_messages: rows.length,
      ham_messages: hamCount,
      spam_messages: spamCount,
      train_size: train.length,
      test_size: test.length,
      split_strategy: "80/20 stratified (seed=42)",
    },
    vectorizer: {
      type: "TF-IDF (Pure Node.js)",
      vocabulary_size: vocabSize,
      ngram_range: [1, 2],
      sublinear_tf: true,
    },
    selected_metrics: selectedMetrics,
    comparison: {
      "Multinomial Naive Bayes": nbMetrics,
      "Logistic Regression": lrMetrics,
    },
    limitations: [
      "Trained primarily on historical English SMS messages from the UCI SMS Spam Collection.",
      "Modern phishing lures (regional banking/UPI scripts or new phrasing) may differ from older SMS spam, so the 10-category rule engine always runs alongside the ML classifier.",
      "Class imbalance (~13.4% spam vs ~86.6% ham) means accuracy alone is insufficient; spam recall and false negatives are tracked explicitly.",
    ],
  };

  fs.writeFileSync(config.MODEL_PATH, JSON.stringify(modelArtifact), "utf8");
  fs.writeFileSync(config.METADATA_PATH, JSON.stringify(metadata, null, 2), "utf8");

  console.log(`\nSelected & saved model: ${selectedModel.type}`);
  console.log(`Saved model    to: ${config.MODEL_PATH}`);
  console.log(`Saved metadata to: ${config.METADATA_PATH}`);
}

if (require.main === module) {
  trainAndSave();
}

module.exports = {
  loadDataset,
  stratifiedSplit,
  vectorizeDocument,
  predictProb,
  evaluateModel,
  trainAndSave,
};
