/**
 * Automated unit & HTTP integration tests for ScamShield AI (Node.js).
 * Uses Node's built-in node:test and node:assert modules (zero dev dependencies).
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const path = require("node:path");
const os = require("node:os");

const { detectPatterns, highlightMessageSafe } = require("../detection/patternDetector");
const { ScamClassifier } = require("../detection/classifier");
const { createApp } = require("../server");

function request(server, method, urlPath, body = null, contentType = "application/json") {
  return new Promise((resolve, reject) => {
    const addr = server.address();
    const payload =
      body === null
        ? null
        : contentType === "application/json"
        ? JSON.stringify(body)
        : body;

    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: addr.port,
        path: urlPath,
        method,
        headers: payload
          ? {
              "Content-Type": contentType,
              "Content-Length": Buffer.byteLength(payload),
            }
          : {},
      },
      (res) => {
        let data = "";
        res.on("data", (chunk) => {
          data += chunk;
        });
        res.on("end", () => {
          resolve({ status: res.statusCode, headers: res.headers, body: data });
        });
      }
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

test("Pattern detector flags OTP, suspension, urgency, and shortened URL", () => {
  const msg =
    "URGENT: Your bank account will be blocked today. Share your OTP at https://bit.ly/fix-now immediately.";
  const res = detectPatterns(msg);
  const ids = new Set(res.matchedRules.map((r) => r.rule_id));
  assert.ok(ids.has("otp_pin_request"));
  assert.ok(ids.has("account_suspension"));
  assert.ok(ids.has("shortened_url"));
  assert.ok(ids.has("urgency_pressure"));
  assert.ok(res.totalScore >= 6);
});

test("Highlighter escapes raw HTML to prevent XSS", () => {
  const malicious = "<script>alert('xss')</script> Share your OTP now!";
  const res = detectPatterns(malicious);
  const html = highlightMessageSafe(malicious, res.spans);
  assert.ok(!html.includes("<script>"));
  assert.ok(html.includes("&lt;script&gt;"));
  assert.ok(html.includes("<mark "));
});

test("Trained classifier flags obvious scam and allows normal message", () => {
  const clf = new ScamClassifier();
  assert.equal(clf.modelLoaded, true);

  const scamRes = clf.analyze(
    "URGENT: Your bank account will be permanently blocked today. Update your KYC and share your OTP at https://bit.ly/bank-kyc"
  );
  assert.equal(scamRes.classification, "SPAM / SCAM");
  assert.equal(scamRes.risk_level, "High");
  assert.ok(scamRes.confidence_percent !== null);

  const safeRes = clf.analyze(
    "Hi Mom, I reached college safely. Will call you after my evening lecture."
  );
  assert.equal(safeRes.classification, "SAFE / LIKELY LEGITIMATE");
  assert.equal(safeRes.risk_level, "Low");
});

test("Missing model falls back transparently to rule-only mode", () => {
  const clf = new ScamClassifier({
    modelPath: path.join(os.tmpdir(), "nonexistent_scamshield_model.json"),
  });
  assert.equal(clf.modelLoaded, false);
  assert.ok(clf.loadError.includes("npm run train"));

  const res = clf.analyze(
    "URGENT: Your account will be blocked. Share your OTP and update your KYC immediately."
  );
  assert.equal(res.model_loaded, false);
  assert.equal(res.confidence_percent, null);
  assert.equal(res.classification, "SPAM / SCAM");
});

test("Express routes, /health, /api/analyze, XSS safety, and input validation", async () => {
  const app = createApp();
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });

  try {
    for (const route of ["/", "/safety", "/model-info", "/about", "/health"]) {
      const res = await request(server, "GET", route);
      assert.equal(res.status, 200);
      assert.ok(res.headers["content-security-policy"]);
      assert.equal(res.headers["x-frame-options"], "DENY");
    }

    const postRes = await request(
      server,
      "POST",
      "/",
      "message=" +
        encodeURIComponent(
          "<b>URGENT</b>: Share your OTP now at https://bit.ly/xyz or your bank account will be blocked!"
        ),
      "application/x-www-form-urlencoded"
    );
    assert.equal(postRes.status, 200);
    assert.ok(postRes.body.includes("SPAM / SCAM"));
    assert.ok(!postRes.body.includes("<b>URGENT</b>"));
    assert.ok(postRes.body.includes("&lt;b&gt;"));

    const apiRes = await request(server, "POST", "/api/analyze", {
      message: "Congratulations! You have won a free lottery prize. Claim now!",
    });
    assert.equal(apiRes.status, 200);
    const json = JSON.parse(apiRes.body);
    assert.ok(["SUSPICIOUS", "SPAM / SCAM"].includes(json.classification));
    assert.ok(Array.isArray(json.recommendations));

    const badRes = await request(server, "POST", "/api/analyze", { message: "   " });
    assert.equal(badRes.status, 400);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
