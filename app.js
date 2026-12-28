"use strict";
let state = null;

connectFiles(SAMPLES, WINDOWS_DEFAULTS, (text, settings, name) => {
  const { events, notes } = readEvents(text, settings.dates);
  state = { events, ...analyzeEvents(events, settings) };
  const count = (...ids) => events.filter((e) => ids.includes(e.id)).length;
  const involved = new Set(state.findings.flatMap((f) => f.events));
  fill("overview", cards([
    ["Events", events.length.toLocaleString("en")], ["Successful logons", count(4624)], ["Failed logons", count(4625)], ["Accounts created", count(4720)],
    ["Group changes", count(4728, 4732)], ["Logs cleared", count(1102)], ["Processes started", count(4688)], ["Events to investigate", involved.size]]));
  const top = state.findings[0]?.severity;
  $("level").textContent = top ? `${top} priority` : "Nothing stands out";
  $("level").style.color = `var(--${(top || "low").toLowerCase()})`;
  fill("receipt", receipt("Investigation score", state.score, String(state.total), "Each reason counts once. This helps you decide what to look at first. It is not a chance of compromise."));
  fill("charts", bars("Accounts with the most events", countBy(events, (e) => e.account).slice(0, 8)), bars("Accounts with failed logons", countBy(events.filter((e) => e.id === 4625), (e) => e.account).slice(0, 8)),
    bars("Most common events", countBy(events, (e) => `${e.id} ${e.name}`).slice(0, 8)));
  const values = (key) => countBy(events, (e) => String(e[key] || "")).map(([k]) => k);
  options("f-id", values("id")); options("f-account", values("account")); options("f-ip", values("ip")); options("f-type", values("type")); options("f-sev", ["High", "Medium", "Low"]);
  fill("admin", state.admin.length ? table("Events", [["Time", (e) => e.when], ["Event", (e) => `${e.id} ${e.name}`, true], ["Account", (e) => e.account || e.service], ["Done by", (e) => e.actor], ["Group", (e) => e.group]], state.admin) : el("p", { text: "None in this file." }));
  filter();
  return [`${name}: ${events.length.toLocaleString("en")} events loaded.`, ...notes].join(" ");
});

function detail(e) {
  return [e.logonType && `logon type ${e.logonType}`, e.workstation && `from ${e.workstation}`, e.group && `group ${e.group}`, e.process, e.command && `command: ${e.command}`, e.parent && `started by ${e.parent}`, e.service, e.path].filter(Boolean).join(", ").slice(0, 400);
}
function filter() {
  if (!state) return;
  const [id, account, sev, ip, type, text] = ["f-id", "f-account", "f-sev", "f-ip", "f-type", "f-text"].map((x) => $(x).value);
  const fits = (e) => (!id || String(e.id) === id) && (!account || e.account === account) && (!ip || e.ip === ip) && (!type || e.type === type)
    && `${e.id} ${e.name} ${e.account} ${e.actor} ${e.ip} ${detail(e)}`.toLowerCase().includes(text.toLowerCase());
  const findings = state.findings.filter((f) => (!sev || f.severity === sev) && f.events.some(fits));
  fill("findings", ...(findings.length ? findings.map(findingCard) : [el("p", { text: state.findings.length ? "No findings match these filters." : "No rule matched. For an ordinary day, that is what you want to see." })]));
  fill("events-table", table("Events", [["Time", (e) => e.when], ["Event", (e) => `${e.id} ${e.name}`, true], ["Account", (e) => e.account], ["Source IP", (e) => e.ip], ["Details", detail, true]], state.events.filter(fits)));
}
for (const id of ["f-id", "f-account", "f-sev", "f-ip", "f-type", "f-text"]) $(id).addEventListener("input", filter);

fill("learn", el("dl", { class: "cards" }, ...Object.entries({
  4624: "Someone logged on. Normal alone, important after many failures.", 4625: "A logon failed. One is a typo, many are a pattern.",
  4688: "A program started.", 4720: "A user account was created.", 4726: "A user account was deleted.", 4728: "Someone joined a global security group.",
  4732: "Someone joined a local security group, such as Administrators.", 1102: "The security log was emptied.", 4104: "PowerShell recorded a script it ran.", 7045: "A new service was installed.",
}).map(([id, words]) => el("div", {}, el("dt", { text: words }), el("dd", { text: id })))));
