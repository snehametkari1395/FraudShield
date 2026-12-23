/**
 * FraudShield "Report scam" add-on for Gmail (Google Apps Script).
 *
 * Shows a "Report this email" button next to any open message. The message's
 * subject, sender, plain text and authentication headers are sent to your
 * FraudShield server, and the plain answer is shown in the side panel.
 *
 * Setup: Project Settings -> Script properties:
 *   FRAUDSHIELD_URL = https://your-fraudshield-server.example   (no trailing slash)
 *   FRAUDSHIELD_KEY = the server's FRAUDSHIELD_API_KEY
 * and put the same server address in appsscript.json (urlFetchWhitelist, logoUrl).
 */

var COLOURS = { "Malicious": "#c62828", "Suspicious": "#ef6c00", "Needs review": "#616161", "No threats found": "#616161" };

function onGmailMessageOpen(e) {
  var message = currentMessage_(e);
  var card = CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle("FraudShield").setSubtitle("Not sure about this email?"))
    .addSection(CardService.newCardSection()
      .addWidget(CardService.newTextParagraph().setText(
        "Report it to your security team and get a plain answer. Nothing is clicked or opened."))
      .addWidget(CardService.newTextParagraph().setText("<b>" + escape_(message.getSubject() || "(no subject)") + "</b>"))
      .addWidget(CardService.newTextButton()
        .setText("Report this email")
        .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
        .setOnClickAction(CardService.newAction().setFunctionName("reportMessage"))))
    .build();
  return [card];
}

function reportMessage(e) {
  var props = PropertiesService.getScriptProperties();
  var url = props.getProperty("FRAUDSHIELD_URL");
  var key = props.getProperty("FRAUDSHIELD_KEY");
  if (!url || !key) {
    return resultCard_("#616161", "Not set up yet", ["Ask IT to add FRAUDSHIELD_URL and FRAUDSHIELD_KEY."], []);
  }
  var message = currentMessage_(e);
  var headers = ["Authentication-Results", "Return-Path", "Received-SPF"]
    .map(function (name) { var value = message.getHeader(name); return value ? name + ": " + value : ""; })
    .filter(String)
    .join("\n");
  var response = UrlFetchApp.fetch(url + "/fraudshield/addin/report", {
    method: "post",
    contentType: "application/json",
    headers: { "X-FraudShield-API-Key": key },
    payload: JSON.stringify({
      source: "gmail",
      subject: message.getSubject() || "",
      sender: message.getFrom() || "",
      reply_to: message.getReplyTo() || "",
      body: (message.getPlainBody() || "").slice(0, 100000),
      raw_headers: headers,
      reporter: Session.getActiveUser().getEmail() || ""
    }),
    muteHttpExceptions: true
  });
  var status = response.getResponseCode();
  if (status === 401) {
    return resultCard_("#616161", "Connection key not accepted", ["Ask IT for the current key."], []);
  }
  if (status !== 200) {
    return resultCard_("#616161", "Couldn't report this email", ["The server answered " + status + ". Try again later."], []);
  }
  var answer = JSON.parse(response.getContentText());
  var lines = [answer.message, answer.scam_type ? "Looks like: " + answer.scam_type + "." : "", answer.advice];
  return resultCard_(COLOURS[answer.verdict] || "#616161", answer.headline, lines, answer.warning_signs || []);
}

function currentMessage_(e) {
  GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
  return GmailApp.getMessageById(e.gmail.messageId);
}

function resultCard_(colour, headline, lines, signs) {
  var section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText('<font color="' + colour + '"><b>' + escape_(headline) + "</b></font>"));
  lines.filter(String).forEach(function (line) {
    section.addWidget(CardService.newTextParagraph().setText(escape_(line)));
  });
  if (signs.length) {
    section.addWidget(CardService.newTextParagraph().setText(
      "<b>Warning signs</b><br>" + signs.map(function (s) { return "• " + escape_(s); }).join("<br>")));
  }
  var card = CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle("FraudShield"))
    .addSection(section)
    .build();
  return CardService.newActionResponseBuilder().setNavigation(CardService.newNavigation().pushCard(card)).build();
}

// Card text accepts a little HTML; email text must never be read as markup.
function escape_(text) {
  return String(text || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
