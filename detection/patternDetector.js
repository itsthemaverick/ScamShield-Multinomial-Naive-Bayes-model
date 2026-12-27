/**
 * Rule-based suspicious pattern detector and XSS-safe highlighter (Node.js).
 */

const PATTERN_RULES = [
  {
    rule_id: "otp_pin_request",
    category: "OTP / PIN Request",
    severity: "high",
    weight: 4,
    description:
      "Asks you to share a one-time password (OTP), PIN, CVV, or verification code.",
    patterns: [
      /\b(?:share|send|provide|enter|confirm|tell|give)\b.{0,25}\b(?:otp|one[\s-]?time\s+password|pin|cvv|passcode|verification\s+code|security\s+code)\b/gi,
      /\b(?:otp|one[\s-]?time\s+password|atm\s+pin|upi\s+pin|cvv)\b.{0,25}\b(?:required|needed|verify|confirm|share|send)\b/gi,
    ],
  },
  {
    rule_id: "bank_credentials",
    category: "Bank Credential Harvesting",
    severity: "high",
    weight: 4,
    description:
      "Requests sensitive banking details such as account numbers, card numbers, passwords, or KYC updates.",
    patterns: [
      /\b(?:update|verify|confirm|submit|re-?verify)\b.{0,25}\b(?:kyc|pan\s+card|aadhaar|bank\s+details|card\s+number|net\s?banking|login\s+credentials|password)\b/gi,
      /\b(?:credit|debit)\s+card\s+(?:number|details|pin|cvv)\b/gi,
      /\b(?:bank\s+account|routing\s+number|ifsc|ssn|social\s+security)\b.{0,20}\b(?:verify|update|confirm|send|provide)\b/gi,
    ],
  },
  {
    rule_id: "account_suspension",
    category: "Account Suspension Threat",
    severity: "high",
    weight: 3,
    description:
      "Threatens that your bank, SIM, utility, or online account will be blocked or suspended.",
    patterns: [
      /\b(?:account|card|sim|service|access|wallet|number)\b.{0,25}\b(?:suspended|blocked|deactivated|frozen|terminated|closed|restricted|disconnected)\b/gi,
      /\b(?:avoid|prevent)\s+(?:suspension|blocking|deactivation|disconnection|closure)\b/gi,
      /\b(?:permanently\s+blocked|temporarily\s+suspended|will\s+be\s+blocked)\b/gi,
    ],
  },
  {
    rule_id: "shortened_url",
    category: "Suspicious Shortened or Obfuscated Link",
    severity: "medium",
    weight: 2,
    description:
      "Contains a shortened URL or raw IP link that hides the real destination website.",
    patterns: [
      /\bhttps?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|cutt\.ly|rb\.gy|shorturl\.at|tiny\.cc|rebrand\.ly)\/\S+/gi,
      /\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|shorturl\.at)\/\S+/gi,
      /\bhttps?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:\/\S*)?/gi,
    ],
  },
  {
    rule_id: "urgency_pressure",
    category: "Urgent Action Pressure",
    severity: "medium",
    weight: 2,
    description:
      "Creates artificial urgency to rush you into acting before you can verify the message.",
    patterns: [
      /\b(?:urgent|immediately|act\s+now|final\s+warning|final\s+notice|last\s+chance|expire[sd]?\s+today|within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?))\b/gi,
      /\b(?:respond\s+immediately|verify\s+immediately|click\s+immediately|action\s+required\s+immediately)\b/gi,
    ],
  },
  {
    rule_id: "lottery_prize",
    category: "Fake Lottery or Prize Claim",
    severity: "high",
    weight: 3,
    description:
      "Claims you have won an unexpected lottery, sweepstakes, cashback, or free gift.",
    patterns: [
      /\b(?:congratulations|you\s+have\s+won|you(?:'ve|\s+have)\s+been\s+selected|lucky\s+winner|prize\s+winner|jackpot|lottery)\b/gi,
      /\b(?:claim\s+your\s+(?:prize|reward|winnings|gift|bonus|cashback)|free\s+(?:iphone|gift\s+card|voucher|cash))\b/gi,
    ],
  },
  {
    rule_id: "payment_instruction",
    category: "Suspicious Payment Instruction",
    severity: "high",
    weight: 3,
    description:
      "Asks for upfront fees, gift cards, cryptocurrency, or urgent money transfers.",
    patterns: [
      /\b(?:pay|send|transfer|deposit)\b.{0,25}\b(?:processing\s+fee|registration\s+fee|delivery\s+fee|customs\s+fee|gift\s+card|bitcoin|crypto|usdt|upi)\b/gi,
      /\b(?:wire\s+transfer|western\s+union|moneygram|gift\s+cards?\s+only|pay\s+to\s+claim)\b/gi,
    ],
  },
  {
    rule_id: "institution_impersonation",
    category: "Bank or Government Impersonation",
    severity: "medium",
    weight: 2,
    description:
      "Claims to be from a bank, tax authority, police, courier, or government department.",
    patterns: [
      /\b(?:irs|income\s+tax\s+department|rbi|reserve\s+bank|federal\s+reserve|customs\s+department|cyber\s+crime\s+police|ministry\s+of)\b/gi,
      /\b(?:dear\s+(?:customer|valued\s+customer|account\s+holder|sbi|hdfc|icici|axis|chase|wellsfargo)\s+user)\b/gi,
      /\b(?:official\s+notice\s+from|legal\s+action\s+will\s+be\s+taken|arrest\s+warrant)\b/gi,
    ],
  },
  {
    rule_id: "unsolicited_job",
    category: "Unsolicited Job Offer",
    severity: "medium",
    weight: 2,
    description:
      "Offers easy remote or part-time work with unusually high daily pay.",
    patterns: [
      /\b(?:work\s+from\s+home|part[\s-]?time\s+job|remote\s+job|online\s+job)\b.{0,35}\b(?:earn|salary|daily|per\s+day|weekly|no\s+experience)\b/gi,
      /\b(?:earn\s+[$£€₹]?\s?\d[\d,]*(?:\s*[-–]\s*[$£€₹]?\s?\d[\d,]*)?\s*(?:daily|per\s+day|per\s+hour|weekly))\b/gi,
    ],
  },
  {
    rule_id: "unrealistic_returns",
    category: "Unrealistic Financial Returns",
    severity: "high",
    weight: 3,
    description:
      "Promises guaranteed profits, doubled money, or risk-free investment returns.",
    patterns: [
      /\b(?:guaranteed\s+(?:returns?|profits?|income)|risk[\s-]?free\s+(?:investment|profit)|double\s+your\s+money|100%\s+guaranteed)\b/gi,
      /\b(?:instant\s+loan\s+approved|pre-?approved\s+loan|zero\s+interest\s+loan)\b/gi,
    ],
  },
];

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function detectPatterns(message) {
  if (typeof message !== "string" || !message) {
    return { totalScore: 0, matchedRules: [], matchedPhrases: [], spans: [] };
  }

  const matchedRules = [];
  const seenPhrases = new Set();
  const spans = [];
  let totalScore = 0;

  for (const rule of PATTERN_RULES) {
    const ruleMatches = [];
    for (const regex of rule.patterns) {
      regex.lastIndex = 0;
      let match;
      while ((match = regex.exec(message)) !== null) {
        const phrase = match[0].trim();
        if (!phrase) continue;
        spans.push([match.index, match.index + match[0].length, rule.severity]);
        if (!ruleMatches.includes(phrase)) {
          ruleMatches.push(phrase);
        }
        seenPhrases.add(phrase);
        if (match.index === regex.lastIndex) regex.lastIndex += 1;
      }
    }

    if (ruleMatches.length > 0) {
      totalScore += rule.weight;
      matchedRules.push({
        rule_id: rule.rule_id,
        category: rule.category,
        severity: rule.severity,
        weight: rule.weight,
        description: rule.description,
        matches: ruleMatches,
      });
    }
  }

  matchedRules.sort((a, b) => b.weight - a.weight);

  return {
    totalScore,
    matchedRules,
    matchedPhrases: Array.from(seenPhrases),
    spans,
  };
}

function highlightMessageSafe(message, spans) {
  if (!message) return "";
  if (!spans || spans.length === 0) return escapeHtml(message);

  const severityRank = { high: 3, medium: 2, low: 1 };
  const sorted = [...spans].sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged = [];

  for (const [start, end, severity] of sorted) {
    if (merged.length === 0 || start > merged[merged.length - 1][1]) {
      merged.push([start, end, severity]);
    } else {
      const prev = merged[merged.length - 1];
      prev[1] = Math.max(prev[1], end);
      if ((severityRank[severity] || 0) > (severityRank[prev[2]] || 0)) {
        prev[2] = severity;
      }
    }
  }

  const parts = [];
  let cursor = 0;
  for (const [start, end, severity] of merged) {
    if (start > cursor) {
      parts.push(escapeHtml(message.slice(cursor, start)));
    }
    const cls = severity === "high" ? "hl-high" : "hl-medium";
    parts.push(`<mark class="${cls}">${escapeHtml(message.slice(start, end))}</mark>`);
    cursor = end;
  }
  if (cursor < message.length) {
    parts.push(escapeHtml(message.slice(cursor)));
  }
  return parts.join("");
}

module.exports = {
  detectPatterns,
  highlightMessageSafe,
  escapeHtml,
};
