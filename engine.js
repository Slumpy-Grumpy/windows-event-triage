"use strict";
// Rules for Windows events saved as CSV from Event Viewer or PowerShell.
if (typeof module !== "undefined") Object.assign(globalThis, require("./csv.js"));

const EVENT_FIELDS = {
  id: ["Event ID", "EventID", "event_id", "Id", "InstanceId"],
  time: ["Date and Time", "TimeCreated", "Date", "Time", "Timestamp", "TimeGenerated"],
  provider: ["Source", "ProviderName", "Provider"],
  computer: ["Computer", "MachineName", "ComputerName"],
  user: ["User", "Account", "Account Name", "UserId"],
  message: ["Message", "Description", "Details"],
};
const EVENT_NAMES = {
  4624: ["Successful logon", "Logon"], 4625: ["Failed logon", "Logon"], 4688: ["Process created", "Process"],
  4720: ["User account created", "Account"], 4726: ["User account deleted", "Account"],
  4728: ["Added to a global security group", "Group"], 4732: ["Added to a local security group", "Group"],
  1102: ["Security audit log cleared", "Log"], 4104: ["PowerShell script block logged", "PowerShell"], 7045: ["Service installed", "Service"],
};
const WINDOWS_DEFAULTS = { failures: 5, minutes: 10, dates: "auto" };
const PRIVILEGED = /admin|backup operators|remote desktop users|account operators|server operators|print operators|remote management users|dnsadmins|hyper-v|group policy creator/i;
const EVERYDAY = /^(?:users|none|domain users|)$/i; // Windows adds every new account to these by itself

// ---- Reading -----------------------------------------------------------------------------------

function dateOrder(texts) {
  for (const t of texts) {
    const m = /^(\d{1,2})[/.-](\d{1,2})[/.-]\d{4}/.exec(t);
    if (m && Number(m[1]) > 12) return "day";
    if (m && Number(m[2]) > 12) return "month";
  }
  return null;
}
function readTime(text, order) {
  let m = /^(\d{4})-(\d\d?)-(\d\d?)[T ](\d\d?):(\d\d)(?::(\d\d))?/.exec(text);
  if (m) return Date.UTC(m[1], m[2] - 1, m[3], m[4], m[5], m[6] || 0);
  m = /^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4}),?\s+(\d{1,2}):(\d\d)(?::(\d\d))?\s*([AaPp])?/.exec(text);
  if (!m) return null;
  const [day, month] = order === "day" ? [m[1], m[2]] : [m[2], m[1]];
  const hour = m[7] ? (m[4] % 12) + (/p/i.test(m[7]) ? 12 : 0) : Number(m[4]);
  return month >= 1 && month <= 12 && day <= 31 && hour <= 23 ? Date.UTC(m[3], month - 1, day, hour, m[5], m[6] || 0) : null;
}

// Event messages are "Section:" lines followed by "Name:<tab>value" lines. Returns {"section|name": value}.
function readMessage(message) {
  const found = {};
  let section = "";
  for (const line of message.split(/\r?\n/)) {
    const m = /^\s*([A-Za-z][A-Za-z0-9 ()/-]{1,45}):\s*(.*)$/.exec(line);
    if (!m) continue;
    const name = m[1].trim().toLowerCase(), value = m[2].trim();
    if (!value && !/^\s/.test(line)) section = name;
    else if (!(`${section}|${name}` in found)) found[`${section}|${name}`] = value;
    if (value && !(name in found)) found[name] = value;
  }
  return found;
}
const clean = (v) => (!v || v === "-" || /^NULL SID$/i.test(v) ? "" : v.trim());
const shortName = (v) => clean(v).split("\\").pop();

function readEvents(text, dates = "auto") {
  const { rows, missing } = readTable(text, EVENT_FIELDS, { id: "an Event ID" });
  const notes = [];
  const guess = dateOrder(rows.map((r) => r.time));
  const order = dates === "auto" ? guess || "month" : dates;
  if (dates === "auto" && !guess && rows.some((r) => /^\d{1,2}[/.-]\d{1,2}[/.-]\d{4}/.test(r.time))) notes.push("The dates could be day first or month first. Month first was used. Change it in the settings if that is wrong.");
  const events = rows.filter((r) => /^\d+$/.test(r.id)).map((r, row) => {
    const f = readMessage(r.message), get = (...names) => names.map((n) => clean(f[n])).find(Boolean) || "";
    const id = Number(r.id), e = { id, row, time: readTime(r.time, order), when: r.time, computer: r.computer, name: (EVENT_NAMES[id] || ["Other event"])[0], type: (EVENT_NAMES[id] || ["", "Other"])[1] };
    e.actor = shortName(get("subject|account name", "creator subject|account name"));
    e.account = shortName({
      4624: get("new logon|account name"), 4625: get("account for which logon failed|account name"),
      4720: get("new account|account name"), 4726: get("target account|account name"),
      4728: get("member|account name", "member|security id"), 4732: get("member|account name", "member|security id"),
      4688: get("creator subject|account name", "subject|account name"), 1102: get("subject|account name"), 7045: get("service account"),
    }[id] || get("account name") || r.user);
    if (/^CN=/i.test(e.account)) e.account = e.account.slice(3).split(",")[0];
    e.sid = { 4720: get("new account|security id"), 4728: get("member|security id"), 4732: get("member|security id") }[id] || "";
    e.group = [4728, 4732].includes(id) ? get("group|group name", "group|account name") : "";
    e.ip = get("network information|source network address", "source network address", "source ip").replace(/^::ffff:/, "");
    e.workstation = get("network information|workstation name", "workstation name");
    e.logonType = get("logon information|logon type", "logon type");
    e.process = get("process information|new process name", "new process name");
    e.parent = get("creator process name");
    e.command = get("process command line", "process information|process command line");
    e.service = get("service name");
    e.path = get("service file name");
    e.script = id === 4104 ? r.message : "";
    return e;
  });
  if (!events.length) throw new Error("The Event ID column has no numbers in it. Is this a Windows event export?");
  if (missing.includes("message")) notes.push("There is no message column, so accounts and addresses may be missing. Most rules need it.");
  const undated = events.filter((e) => e.time === null).length;
  if (undated) notes.push(`${undated} events have no readable time. Rules that need a time ignore them.`);
  events.sort((a, b) => (a.time ?? Infinity) - (b.time ?? Infinity) || b.row - a.row); // Event Viewer lists the newest first
  return { events, notes };
}

// ---- Rules -------------------------------------------------------------------------------------

function analyzeEvents(events, settings) {
  const findings = [];
  const range = (list) => (list.length > 1 && list[0].when !== list.at(-1).when ? `${list[0].when} to ${list.at(-1).when}` : list[0].when);
  const uniq = (list, key) => [...new Set(list.map((e) => e[key]).filter(Boolean))].join(", ");
  const add = (points, severity, name, list, seen, words, account = uniq(list, "account")) => findings.push({
    points, severity, name, events: list, ...words,
    facts: [["Event IDs", eventChain(list)], ["Account", account], ["Computer", uniq(list, "computer")], ["Time", range(list)], ["Source IP", uniq(list, "ip")], ["Workstation", uniq(list, "workstation")], ["Observed", seen]],
  });
  const window = settings.minutes * 60000;
  const used = new Set();

  // Rules 1 and 2: failed logons, and whether one finally worked. Grouped by account and computer.
  const logons = new Map();
  for (const e of events) {
    if (e.id !== 4624 && e.id !== 4625 || !e.account || e.time === null) continue;
    const key = `${e.account.toLowerCase()}|${e.computer.toLowerCase()}`;
    logons.has(key) ? logons.get(key).push(e) : logons.set(key, [e]);
  }
  for (const list of logons.values()) {
    let burst = [], best = [], done = false;
    const keep = () => { if (burst.length > best.length) best = [...burst]; };
    for (const e of list) {
      if (e.id === 4625) {
        while (burst.length && e.time - burst[0].time > window) burst.shift();
        burst.push(e);
        keep();
        continue;
      }
      const recent = burst.filter((f) => e.time - f.time <= window);
      if (recent.length >= settings.failures) {
        add(30, "High", "Possible password guessing followed by success", [...recent, e], `${recent.length} failed logons, then one that worked`, {
          parts: [["Repeated failed logons", 10], ["Successful logon after the failures", 20]],
          why: "Many failures and then a success can mean that someone guessed the password.",
          benign: "The real user may have mistyped the password several times and then got it right.",
          next: ["Check whether the source IP and device belong to this user.", "Ask the user whether it was them.", "Look at what the account did after the logon.", "See whether the same source tried other accounts.", "Check MFA and endpoint records if you have them."],
        });
        done = true;
      }
      burst = [];
    }
    if (!done && best.length >= settings.failures) add(10, "Medium", "Repeated failed logons", best, `${best.length} failed logons within ${settings.minutes} minutes`, {
      why: "Repeated failures can mean password guessing. No successful logon followed in this file.",
      benign: "A forgotten password, or a program that still uses an old one.",
      next: ["Find the source computer.", "Check whether other accounts were tried from there.", "Look for a success later, outside this file.", "If the timing is perfectly regular, look for a program with an old password."],
    });
  }

  // Rule 3: a new account that then joins a powerful group. The same account, by name or security ID.
  const joins = events.filter((e) => e.id === 4728 || e.id === 4732);
  for (const made of events.filter((e) => e.id === 4720)) {
    const same = (e) => (made.account && e.account.toLowerCase() === made.account.toLowerCase()) || (made.sid && [e.sid, e.account].includes(made.sid));
    const later = joins.filter((e) => same(e) && PRIVILEGED.test(e.group) && (e.time === null || made.time === null || e.time >= made.time));
    if (later.length) {
      add(40, "High", "New account granted privileges", [made, ...later], `Created by ${made.actor || "an unknown user"}, then added to ${uniq(later, "group")}`, {
        parts: [["New account created", 15], ["Privileged group change", 25]],
        why: "Attackers create an account and give it power so they can come back later.",
        benign: "This is also exactly how an administrator sets up a new administrator.",
        next: ["Confirm that someone approved the new account.", `Ask ${made.actor || "whoever created it"} about it, using a contact you trust.`, "Look at what the new account has done.", "Remove it if nobody needs it."],
      }, made.account);
      for (const e of [made, ...later]) used.add(e);
    }
  }
  for (const e of joins) {
    if (used.has(e) || !PRIVILEGED.test(e.group)) continue;
    add(25, "High", "Added to a privileged group", [e], `Added to ${e.group} by ${e.actor || "an unknown user"}`, {
      why: "Members of this group can change important settings or reach other computers.",
      benign: "Normal administration, such as a new job role.",
      next: ["Check that the change was approved.", "Confirm who made it.", "Look at what the account did next."],
    });
  }
  for (const e of joins) {
    if (used.has(e) || PRIVILEGED.test(e.group) || EVERYDAY.test(e.group)) continue;
    add(5, "Medium", "Added to a security group", [e], `Added to ${e.group} by ${e.actor || "an unknown user"}`, {
      why: "Group membership decides what an account can open or change.",
      benign: "Usually everyday administration.", next: ["Find out what the group gives access to.", "Check that the change was expected."],
    });
  }
  for (const e of events) {
    if (used.has(e)) continue;
    if (e.id === 4720) add(15, "Medium", "User account created", [e], `Created by ${e.actor || "an unknown user"}`, {
      why: "A new account is a way to come back later.", benign: "New staff, or software that makes its own account.",
      next: ["Check that it was requested.", "Look for group changes and logons by the new account."] });
    if (e.id === 4726) add(5, "Low", "User account deleted", [e], `Deleted by ${e.actor || "an unknown user"}`, {
      why: "Someone may delete an account to hide what it was used for.", benign: "Normal cleanup when a person leaves.",
      next: ["Check that it was expected.", "Look at what the account did before."] });
    if (e.id === 1102) add(30, "High", "Security audit log cleared", [e], "The Windows Security log was emptied", {
      why: "Attackers clear logs to remove evidence, so this should normally be investigated.", benign: "Maintenance, or a lab machine being reset.",
      next: ["Find out who cleared it and why.", "Get copies from a SIEM or backup.", "Look closely at the time just before."] });
    if (e.id === 7045) {
      const odd = /\\(?:temp|users|programdata|appdata)\\/i.test(e.path);
      add(odd ? 15 : 5, odd ? "Medium" : "Low", "New service installed", [e], `${e.service || "Unnamed service"}${e.path ? `, running ${e.path}` : ""}`, {
        why: odd ? "It runs from a folder that ordinary users can write to, which is unusual for a service." : "Services start by themselves, so malware can use one to survive a restart.",
        benign: "Most software installers add services.", next: ["Check what was installed at that time.", "Check the file's publisher and signature."] });
    }
    if (e.id === 4104 && /-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|frombase64string|[A-Za-z0-9+/]{200,}={0,2}/i.test(e.script)) add(15, "Medium", "Encoded PowerShell", [e], "The script contains a long encoded text", {
      why: "Encoding can hide what a script does. PowerShell itself is a normal tool.", benign: "Management tools also encode commands so special characters survive.",
      next: ["Decode the text without running it.", "Check which program and user started it."] });
  }

  const rank = { High: 0, Medium: 1, Low: 2 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity] || b.points - a.points);
  const score = [...new Map(findings.flatMap((f) => f.parts || [[f.name, f.points]]))];
  // Rule 5: administrative activity side by side. Shown together, not claimed to be linked.
  const admin = events.filter((e) => [4720, 4726, 1102, 7045].includes(e.id) || ([4728, 4732].includes(e.id) && !EVERYDAY.test(e.group)));
  return { findings, score, total: score.reduce((n, [, p]) => n + p, 0), admin };
}

function eventChain(list) {
  const runs = [];
  for (const { id } of list) runs.length && runs.at(-1)[0] === id ? runs.at(-1)[1]++ : runs.push([id, 1]);
  return runs.map(([id, n]) => (n > 1 ? `${id} × ${n}` : id)).join(" → ");
}

if (typeof module !== "undefined") module.exports = { readEvents, analyzeEvents, WINDOWS_DEFAULTS, readTime };
