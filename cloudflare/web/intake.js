const form = document.querySelector("#intake-form");
const sections = [...form.querySelectorAll("[data-step]")];
const steps = [...document.querySelectorAll(".steps li")];
const byId = id => document.getElementById(id);

let step = 0;
let notice;
let withdrawal;
let configuration;
let turnstileLoad;
let widget;
let challenge;
let busy = false;
let completed = false;

const text = (value, message) => {
  const error = byId("status");
  error.textContent = message;
  error.hidden = !value;
};

function giftQuestions() {
  const gift = byId("ownership").value === "gift";
  byId("gift-questions").hidden = !gift;
  byId("gift-agreement-question").hidden = !gift || byId("texas").value !== "yes";
}

function updateActions() {
  byId("back").hidden = step === 0 || completed;
  byId("back").disabled = busy;
  byId("next").hidden = step === 2;
  byId("send").hidden = step !== 2 || completed;
  byId("send").disabled = busy || completed || !challenge || !byId("confirm").checked;
  byId("send").firstChild.textContent = busy ? "Sending… " : "Send report ";
}

function show(next) {
  step = next;
  for (const [index, section] of sections.entries()) {
    section.hidden = index !== next;
    if (index === next) steps[index].setAttribute("aria-current", "step");
    else steps[index].removeAttribute("aria-current");
  }
  text(false, "");
  giftQuestions();
  updateActions();
  sections[step].querySelector("h2").focus();
}

function checkedFields() {
  return [...sections[step].querySelectorAll("select[required]")]
    .filter(field => !field.closest("[hidden]")).every(field => field.reportValidity());
}

function withdrawalDraft() {
  const context = {
    yes: "I am aware there may be an agreement relevant to this device. Please identify the provision you rely on.",
    no: "I am unaware of any agreement authorizing this management. Please provide any record you rely on.",
    unsure: "I am unsure whether any agreement applies. Please provide the relevant documents.",
  }[byId("agreement").value];
  return [
    "Subject: Request to review device management and withdrawal of any consent relied on",
    "",
    "Hello,",
    "",
    "I believe I own the device identified below. I did not expect or authorize the management I am reporting. " + context,
    "",
    "To the extent you rely on my consent for device management or related data processing, I withdraw that consent. Please confirm receipt and explain who manages the device, when the relationship began, what authority or agreement you rely on, and what information you hold about it.",
    "",
    "Please preserve the related records and explain how to resolve or remove the management safely. Please do not remotely wipe or reset the device.",
    "",
    "[Your name]", "[Device reference you choose to share privately]", "[Reply contact]",
  ].join("\n");
}

function viewNotice() {
  if (!notice) {
    notice = {
      schema_version: 1,
      case_id: crypto.randomUUID().replaceAll("-", ""),
      report_date_utc: new Date().toISOString().slice(0, 10),
      status: "reported_unauthorized_device_management",
      statement: "A person reporting ownership stated that the device management was unexpected and unauthorized.",
      technical_observation: "management_status_unresolved",
      legal_determination: "not_assessed",
    };
  }
  byId("notice").textContent = JSON.stringify(notice, null, 2);
  withdrawal = byId("draft").checked ? withdrawalDraft() : "";
  byId("draft-block").hidden = !withdrawal;
  byId("draft-preview").textContent = withdrawal;
}

function fetchConfiguration() {
  if (!configuration) {
    configuration = fetch("/v1/web/config", { credentials: "same-origin" })
      .then(response => {
        if (!response.ok) throw new Error("Configuration unavailable");
        return response.json();
      })
      .catch(error => {
        configuration = undefined;
        throw error;
      });
  }
  return configuration;
}

function loadTurnstile() {
  if (!turnstileLoad) {
    turnstileLoad = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
      script.async = true;
      script.onload = () => resolve(globalThis.turnstile);
      script.onerror = () => {
        script.remove();
        reject(new Error("Verification unavailable"));
      };
      document.head.append(script);
    }).catch(error => {
      turnstileLoad = undefined;
      throw error;
    });
  }
  return turnstileLoad;
}

function resetVerification() {
  challenge = undefined;
  if (widget !== undefined) globalThis.turnstile.reset(widget);
  updateActions();
}

async function showVerification() {
  if (!byId("confirm").checked || completed) {
    updateActions();
    return;
  }
  text(false, "");
  if (widget !== undefined) return;
  try {
    const config = await fetchConfiguration();
    if (!config.sitekey) throw new Error("Verification unavailable");
    const turnstile = await loadTurnstile();
    if (!byId("confirm").checked || step !== 2 || widget !== undefined) return;
    widget = turnstile.render("#verification", {
      sitekey: config.sitekey,
      action: config.action,
      size: "flexible",
      callback(token) {
        challenge = token;
        updateActions();
      },
      "expired-callback"() {
        challenge = undefined;
        updateActions();
      },
      "error-callback"() {
        challenge = undefined;
        text(true, "Verification could not finish. You can download the notice or try again.");
        updateActions();
      },
    });
  } catch {
    text(true, "Online verification is unavailable. You can still download the notice or draft.");
    updateActions();
  }
}

function download(body, filename, contentType) {
  const url = URL.createObjectURL(new Blob([body], { type: contentType }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

byId("ownership").addEventListener("change", giftQuestions);
byId("texas").addEventListener("change", giftQuestions);
byId("next").addEventListener("click", () => {
  if (!checkedFields()) return;
  if (step === 0) {
    if (!["purchase", "gift"].includes(byId("ownership").value)
        || byId("expected").value !== "no" || byId("authorized").value !== "no") {
      text(true, "This report is for device owners who say the management was both unexpected and unauthorized.");
      return;
    }
  } else {
    viewNotice();
  }
  show(step + 1);
});
byId("back").addEventListener("click", () => {
  byId("confirm").checked = false;
  resetVerification();
  show(step - 1);
});
byId("confirm").addEventListener("change", () => {
  updateActions();
  if (byId("confirm").checked) void showVerification();
});
byId("download-notice").addEventListener("click", () => {
  download(JSON.stringify(notice, null, 2), `netdiag-${notice.case_id}.json`, "application/json");
});
byId("download-draft").addEventListener("click", () => {
  download(withdrawal, "device-management-withdrawal.txt", "text/plain;charset=utf-8");
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (step !== 2 || !notice || !byId("confirm").checked || !challenge || busy || completed) return;
  busy = true;
  text(false, "");
  updateActions();
  try {
    const response = await fetch("/v1/web/incidents", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ notice, confirmed: true, challenge }),
    });
    const receipt = await response.json();
    if (!response.ok || receipt.status !== "accepted" || receipt.case_id !== notice.case_id) {
      if (receipt.status === "verification_failed") {
        text(true, "Verification expired or could not be confirmed. Please verify and try again.");
      } else {
        text(true, "We couldn’t confirm delivery. You can try again or download the notice.");
      }
      resetVerification();
      return;
    }
    completed = true;
    byId("confirm").closest("label").hidden = true;
    byId("verification").hidden = true;
    byId("receipt-id").textContent = receipt.case_id;
    byId("receipt").hidden = false;
    byId("receipt").focus();
  } catch {
    text(true, "We couldn’t confirm delivery. You can try again or download the notice.");
    resetVerification();
  } finally {
    busy = false;
    updateActions();
  }
});
form.noValidate = true;
