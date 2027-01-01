(function () {
  var parts = window.location.pathname.split("/").filter(Boolean);
  var draftId = parts[parts.length - 1] || "";
  var statusEl = document.getElementById("status");
  var authBox = document.getElementById("auth-box");
  var draftBox = document.getElementById("draft-box");
  var tokenInput = document.getElementById("token-input");
  var loadBtn = document.getElementById("load-btn");
  var confirmBtn = document.getElementById("confirm-btn");
  var cancelBtn = document.getElementById("cancel-btn");
  var codeBox = document.getElementById("code-approval-box");
  var codeCheckbox = document.getElementById("code-consent-checkbox");

  var activeToken = "";
  var currentDraft = null;

  function findSupabaseSessionToken() {
    try {
      for (var i = 0; i < localStorage.length; i++) {
        var key = localStorage.key(i);
        if (key && key.startsWith("sb-") && key.endsWith("-auth-token")) {
          var raw = JSON.parse(localStorage.getItem(key) || "null");
          if (raw && typeof raw.access_token === "string" && raw.access_token) {
            return raw.access_token;
          }
        }
      }
    } catch (_err) {}
    return "";
  }

  async function fetchDraft(token) {
    statusEl.textContent = "Loading draft...";
    var resp = await fetch("/research/drafts/" + encodeURIComponent(draftId), {
      headers: { Authorization: "Bearer " + token },
      cache: "no-store",
    });
    if (resp.status === 401) {
      authBox.hidden = false;
      draftBox.hidden = true;
      statusEl.textContent = "Sign in or provide a valid Bearer token to inspect this draft.";
      return;
    }
    var data = await resp.json();
    if (!resp.ok) {
      draftBox.hidden = true;
      statusEl.textContent = "Unable to load draft: " + (data.error || resp.status);
      return;
    }
    activeToken = token;
    currentDraft = data;
    authBox.hidden = true;
    draftBox.hidden = false;
    statusEl.textContent = "Review the exact payload below before confirming.";
    document.getElementById("meta-type").textContent = data.submission_type || "";
    document.getElementById("meta-version").textContent = data.consent_version || "";
    document.getElementById("meta-provenance").textContent = data.provenance || "";
    document.getElementById("meta-sha").textContent = data.payload_sha256 || "";
    document.getElementById("meta-expires").textContent = data.expires_at || "";
    document.getElementById("payload-preview").textContent = JSON.stringify(data.payload, null, 2);
    codeBox.hidden = !data.contains_code_context;
    codeCheckbox.checked = false;
  }

  loadBtn.addEventListener("click", function () {
    var t = (tokenInput.value || "").trim();
    if (t) fetchDraft(t);
  });

  confirmBtn.addEventListener("click", async function () {
    if (!currentDraft || !activeToken) return;
    if (currentDraft.contains_code_context && !codeCheckbox.checked) {
      statusEl.textContent = "Check the explicit code_context approval box before confirming.";
      return;
    }
    confirmBtn.disabled = true;
    cancelBtn.disabled = true;
    var resp = await fetch("/research/drafts/" + encodeURIComponent(draftId) + "/confirm", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + activeToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        confirm: true,
        payload_sha256: currentDraft.payload_sha256,
        confirm_code_context: Boolean(codeCheckbox.checked),
      }),
    });
    var data = await resp.json();
    if (!resp.ok) {
      confirmBtn.disabled = false;
      cancelBtn.disabled = false;
      statusEl.textContent = "Confirmation failed: " + ((data.error && data.error.code) || data.error || resp.status);
      return;
    }
    draftBox.hidden = true;
    statusEl.textContent = "Confirmed and queued for private research storage (submission ID: " + data.submission_id + ").";
  });

  cancelBtn.addEventListener("click", async function () {
    if (!currentDraft || !activeToken) return;
    confirmBtn.disabled = true;
    cancelBtn.disabled = true;
    var resp = await fetch("/research/drafts/" + encodeURIComponent(draftId), {
      method: "DELETE",
      headers: { Authorization: "Bearer " + activeToken },
    });
    if (resp.ok) {
      draftBox.hidden = true;
      statusEl.textContent = "Draft deleted and never submitted.";
    } else {
      confirmBtn.disabled = false;
      cancelBtn.disabled = false;
      statusEl.textContent = "Could not delete draft.";
    }
  });

  var existing = findSupabaseSessionToken();
  if (existing && draftId) {
    fetchDraft(existing);
  } else {
    authBox.hidden = false;
  }
})();
