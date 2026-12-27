/**
 * Deterministic, rule-based safety recommendation engine (Node.js).
 */

const RULE_RECOMMENDATIONS = {
  otp_pin_request:
    "Never share OTPs, banking PINs, CVVs, or verification codes with anyone — legitimate banks and support staff will never ask for them.",
  bank_credentials:
    "Do not enter your bank login, card number, or KYC details through links in an unsolicited message. Open your bank's official app or website directly.",
  account_suspension:
    "Ignore threats of immediate account suspension. Check your account status by calling the official number printed on the back of your card or statement.",
  shortened_url:
    "Do not click shortened or unfamiliar links, as they can hide phishing sites or malware downloads.",
  urgency_pressure:
    "Pause before acting. Scammers use countdowns and 'final warning' language to stop you from verifying the request.",
  lottery_prize:
    "Never pay a fee or share personal details to claim an unexpected prize or lottery — you cannot win a contest you never entered.",
  payment_instruction:
    "Verify any payment, gift card, or money transfer request through a trusted, independent channel before sending funds.",
  institution_impersonation:
    "Contact the named bank, courier, or government agency only through its verified official website or phone number — not the contact details in the message.",
  unsolicited_job:
    "Be cautious of unsolicited job offers promising high daily earnings for minimal work, and never pay a registration or training fee to get hired.",
  unrealistic_returns:
    "Treat promises of guaranteed profits or risk-free returns as a major red flag and consult a licensed financial advisor before investing.",
};

function generateRecommendations(classification, matchedRules) {
  const recommendations = [];

  for (const rule of matchedRules) {
    const advice = RULE_RECOMMENDATIONS[rule.rule_id];
    if (advice && !recommendations.includes(advice)) {
      recommendations.push(advice);
    }
  }

  if (classification === "SPAM / SCAM") {
    for (const item of [
      "Do not reply to this message, call numbers listed inside it, or click any links.",
      "Block the sender and delete the message. If you already shared sensitive details, contact your bank immediately.",
    ]) {
      if (!recommendations.includes(item)) recommendations.push(item);
    }
  } else if (classification === "SUSPICIOUS") {
    for (const item of [
      "Verify the sender's identity independently using an official website or phone number before taking action.",
      "Avoid sharing personal, financial, or login information until you are certain the request is genuine.",
    ]) {
      if (!recommendations.includes(item)) recommendations.push(item);
    }
  } else {
    recommendations.push(
      "No common scam indicators were found, but always double-check unexpected requests for money or personal details."
    );
    recommendations.push(
      "If the message contains a link or attachment from an unknown sender, verify it before opening."
    );
  }

  return recommendations.slice(0, 6);
}

module.exports = {
  generateRecommendations,
};
