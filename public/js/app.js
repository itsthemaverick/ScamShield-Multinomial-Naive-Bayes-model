/*
 * ScamShield AI — Lightweight Vanilla JS helpers
 * Handles live character count, clearing the input, and optional sample
 * messages for academic demonstrations. No external libraries or requests.
 */

(function () {
  "use strict";

  var textarea = document.getElementById("message-input");
  var counter = document.getElementById("char-count");
  var clearBtn = document.getElementById("clear-btn");

  if (!textarea) {
    return;
  }

  var maxLen = parseInt(textarea.getAttribute("maxlength") || "5000", 10);

  function updateCounter() {
    if (!counter) {
      return;
    }
    var len = textarea.value.length;
    counter.textContent = len.toLocaleString() + " / " + maxLen.toLocaleString() + " characters";
  }

  textarea.addEventListener("input", updateCounter);
  updateCounter();

  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      textarea.value = "";
      updateCounter();
      textarea.focus();
    });
  }

  var samples = {
    scam: "URGENT: Your bank account will be permanently blocked today. Update your KYC immediately and share your OTP at https://bit.ly/verify-kyc-now to avoid suspension.",
    suspicious: "Congratulations! You have been selected for a part-time remote job. Earn $300 daily with no experience. Reply immediately to claim your slot.",
    safe: "Hi Rahul, just checking if we are still meeting at 4 PM near the library to review our computer networks lab notes."
  };

  var sampleButtons = document.querySelectorAll("[data-sample]");
  sampleButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var key = btn.getAttribute("data-sample");
      if (samples[key]) {
        textarea.value = samples[key];
        updateCounter();
        textarea.focus();
      }
    });
  });
})();
