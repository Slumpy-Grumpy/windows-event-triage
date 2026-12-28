"use strict";
// Run with Node 20 or newer:  node --test tests/tools.test.js
const test = require("node:test"), assert = require("node:assert"), fs = require("fs"), path = require("path");
const { readTable, splitCsv } = require("../csv.js");
const win = require("../engine.js"), WIN = require("../samples.js").SAMPLES;
const events = (text, change = {}) => { const s = { ...win.WINDOWS_DEFAULTS, ...change }; return win.analyzeEvents(win.readEvents(text, s.dates).events, s); };
const names = (report) => report.findings.map((f) => f.name);

test("CSV: quotes, line breaks, separators, odd column names and broken files", () => {
  assert.deepEqual(splitCsv('a,"b ""x"", y\nz"\r\n1,2', ","), [["a", 'b "x", y\nz'], ["1", "2"]]);
  for (const text of ["Event ID;User\n1;a", "\uFEFFevent_id,user\n1,a", "EventID\tUser\n1\ta"]) {
    assert.deepEqual(readTable(text, { id: ["Event ID"], user: ["User"] }, { id: "an id" }).rows, [{ id: "1", user: "a" }]);
  }
  for (const bad of ["", "   \n", 'id\n"a,b', "id\n", "PK\0\0", "other\n1"]) assert.throws(() => readTable(bad, { id: ["id"] }, { id: "an id" }), Error);
});

test("Windows: demo sequence", () => {
  assert.deepEqual(names(events(WIN["normal day"])), []);
  assert.deepEqual(names(events(WIN["failed logons"])), ["Repeated failed logons"]);
  assert.deepEqual(names(events(WIN["password guessing"])), ["Possible password guessing followed by success"]);
  assert.deepEqual(names(events(WIN["new admin account"])), ["New account granted privileges"]);
  assert.deepEqual(names(events(WIN["log cleared"])), ["Security audit log cleared"]);
  assert.equal(events(WIN["mixed SOC case"]).findings.length, 3);
});

test("Windows: settings, time window and dates", () => {
  assert.deepEqual(names(events(WIN["failed logons"], { failures: 8 })), []);
  const slow = "Event ID,Date and Time,Message\n" + Array.from({ length: 8 }, (_, i) => `4625,2026-12-28 1${i}:00:00,"Account For Which Logon Failed:\n\tAccount Name:\t\tsam"`).join("\n");
  assert.deepEqual(names(events(slow)), []);
  assert.deepEqual(names(events(slow, { minutes: 600 })), ["Repeated failed logons"]);
  assert.equal(win.readTime("28/12/2026 21:05:00", "day"), win.readTime("12/28/2026 9:05:00 PM", "month"));
  assert.match(win.readEvents("Event ID,Date and Time\n4624,03/04/2026 10:00:00").notes.join(), /day first or month first/);
});

test("Windows: unrelated accounts are not joined together", () => {
  const text = WIN["new admin account"].replaceAll("Security ID:\t\tLAB-PC01\\temp-admin\r\n\tAccount Name:\t\t-", "Security ID:\t\tLAB-PC01\\someone-else\r\n\tAccount Name:\t\t-");
  assert.deepEqual(names(events(text)).sort(), ["Added to a privileged group", "User account created"]);
});

test("Page: no outside files, no HTML from data, nothing sent", () => {
  const read = (f) => fs.readFileSync(path.join(__dirname, "..", f), "utf8");
  assert.match(read("index.html"), /default-src 'none'/);
  assert.doesNotMatch(read("index.html"), /(?:src=|<link[^>]*href=)"(?:https?:)?\/\//);
  for (const f of ["app.js", "engine.js", "ui.js", "csv.js"]) {
    assert.doesNotMatch(read(f), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|\bfetch\(|XMLHttpRequest|sendBeacon|WebSocket|localStorage/, f);
  }
});
