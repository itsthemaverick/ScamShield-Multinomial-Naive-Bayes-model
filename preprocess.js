/**
 * Text preprocessing and n-gram tokenization for ScamShield AI (Node.js).
 * Mirrors preprocess.py so training, evaluation, and live inference stay identical.
 */

const ENGLISH_STOP_WORDS = new Set([
  "a", "about", "above", "after", "again", "against", "all", "am", "an", "and",
  "any", "are", "as", "at", "be", "because", "been", "before", "being", "below",
  "between", "both", "but", "by", "can", "could", "did", "do", "does", "doing",
  "down", "during", "each", "few", "for", "from", "further", "had", "has", "have",
  "having", "he", "her", "here", "hers", "herself", "him", "himself", "his", "how",
  "i", "if", "in", "into", "is", "it", "its", "itself", "just", "me", "more",
  "most", "my", "myself", "no", "nor", "not", "now", "of", "off", "on", "once",
  "only", "or", "other", "our", "ours", "ourselves", "out", "over", "own", "same",
  "she", "should", "so", "some", "such", "than", "that", "the", "their", "theirs",
  "them", "themselves", "then", "there", "these", "they", "this", "those", "through",
  "to", "too", "under", "until", "up", "very", "was", "we", "were", "what", "when",
  "where", "which", "while", "who", "whom", "why", "will", "with", "would", "you",
  "your", "yours", "yourself", "yourselves"
]);

function cleanText(text) {
  if (typeof text !== "string" || !text) {
    return "";
  }

  let normalized = text.normalize("NFKC").toLowerCase().trim();
  normalized = normalized.replace(/(https?:\/\/\S+|www\.\S+)/gi, " __url__ ");
  normalized = normalized.replace(/\b[\w.+-]+@[\w-]+\.[\w.-]+\b/gi, " __email__ ");
  normalized = normalized.replace(/[$£€₹]\s?\d[\d,]*(?:\.\d+)?/g, " __money__ ");
  normalized = normalized.replace(/\b\d{4,}\b/g, " __number__ ");
  normalized = normalized.replace(/[^a-z0-9\s_]/g, " ");
  normalized = normalized.replace(/\s+/g, " ").trim();
  return normalized;
}

/**
 * Extract unigrams and bigrams matching scikit-learn's token pattern (?u)\b\w\w+\b.
 */
function tokenizeNgrams(cleanedText) {
  if (!cleanedText) return [];
  const rawTokens = cleanedText.match(/[a-z0-9_]{2,}/g) || [];
  const tokens = rawTokens.filter((tok) => !ENGLISH_STOP_WORDS.has(tok));
  const ngrams = [];

  for (let i = 0; i < tokens.length; i += 1) {
    ngrams.push(tokens[i]);
    if (i + 1 < tokens.length) {
      ngrams.push(`${tokens[i]} ${tokens[i + 1]}`);
    }
  }
  return ngrams;
}

module.exports = {
  cleanText,
  tokenizeNgrams,
};
