// FraudShield "Report" task pane for Outlook.
// Reads the open email (read-only), sends it to the FraudShield API on the same
// server that serves this file, and shows the plain answer. All text from the
// email or the server is shown with textContent, never as HTML.

const KEY_SETTING = "fraudshieldApiKey";
const COLOURS = { "Malicious": "red", "Suspicious": "orange", "Needs review": "gray", "No threats found": "green" };

function $(id) { return document.getElementById(id); }

function savedKey() { return Office.context.roamingSettings.get(KEY_SETTING) || ""; }

function show(section) {
  $("setup").hidden = section !== "setup";
  $("main").hidden = section !== "main";
}

function getBody(item) {
  return new Promise((resolve) => {
    item.body.getAsync(Office.CoercionType.Text, (result) => {
      resolve(result.status === Office.AsyncResultStatus.Succeeded ? result.value : "");
    });
  });
}

function getHeaders(item) {
  // Mailbox 1.8+: the real Authentication-Results headers make the sender check stronger.
  return new Promise((resolve) => {
    if (typeof item.getAllInternetHeadersAsync !== "function") { resolve(""); return; }
    item.getAllInternetHeadersAsync((result) => {
      resolve(result.status === Office.AsyncResultStatus.Succeeded ? result.value : "");
    });
  });
}

function sender(from) {
  if (!from) return "";
  return from.displayName ? `${from.displayName} <${from.emailAddress}>` : from.emailAddress;
}

function showResult(colour, headline, lines, list) {
  const box = $("result");
  box.className = `card ${colour}`;
  box.replaceChildren();
  const title = document.createElement("div");
  title.className = "headline";
  title.textContent = headline;
  box.appendChild(title);
  for (const line of lines.filter(Boolean)) {
    const p = document.createElement("p");
    p.textContent = line;
    box.appendChild(p);
  }
  if (list && list.length) {
    const ul = document.createElement("ul");
    for (const item of list) {
      const li = document.createElement("li");
      li.textContent = item;
      ul.appendChild(li);
    }
    box.appendChild(ul);
  }
  box.hidden = false;
}

async function report() {
  const item = Office.context.mailbox.item;
  const button = $("report");
  button.disabled = true;
  button.textContent = "Checking...";
  try {
    const [body, headers] = await Promise.all([getBody(item), getHeaders(item)]);
    const profile = Office.context.mailbox.userProfile;
    const response = await fetch("/fraudshield/addin/report", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-FraudShield-API-Key": savedKey() },
      body: JSON.stringify({
        source: "outlook",
        subject: item.subject || "",
        sender: sender(item.from),
        body: body,
        raw_headers: headers,
        reporter: profile ? profile.displayName : "",
      }),
    });
    if (response.status === 401) {
      showResult("gray", "Connection key not accepted", ["Ask IT for the current key, then change it below."]);
      return;
    }
    if (!response.ok) {
      showResult("gray", "Couldn't report this email", [`The server answered ${response.status}. Try again later.`]);
      return;
    }
    const answer = await response.json();
    const lines = [answer.message, answer.scam_type ? `Looks like: ${answer.scam_type}.` : "", answer.advice];
    showResult(COLOURS[answer.verdict] || "gray", answer.headline, lines, answer.warning_signs);
  } catch (error) {
    showResult("gray", "Couldn't reach FraudShield", ["Check your connection and try again."]);
  } finally {
    button.disabled = false;
    button.textContent = "Report this email";
  }
}

Office.onReady(() => {
  $("saveKey").addEventListener("click", () => {
    const key = $("key").value.trim();
    if (!key) return;
    Office.context.roamingSettings.set(KEY_SETTING, key);
    Office.context.roamingSettings.saveAsync(() => show("main"));
  });
  $("changeKey").addEventListener("click", () => { $("key").value = ""; show("setup"); });
  $("report").addEventListener("click", report);
  show(savedKey() ? "main" : "setup");
});
