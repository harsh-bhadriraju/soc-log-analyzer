const test = require("node:test"), assert = require("node:assert"), fs = require("node:fs");
const { analyze } = require("./analyzer.js");
const fail = (min, user, ip) => `Jan  2 10:${String(min).padStart(2, "0")}:00 h sshd[1]: Failed password for ${user} from ${ip} port 1 ssh2`;
const titles = t => analyze(t).findings.map(f => f.title);

test("sample log gives the planted findings", () => {
  assert.deepEqual(titles(fs.readFileSync(__dirname + "/sample.log", "utf8")).sort(),
    ["Brute force", "Direct root login", "Login after repeated failures", "New account created", "Password spraying", "Root shell through sudo"]);
});
test("one typo is not an attack", () => assert.deepEqual(titles(fail(1, "a", "10.0.0.1")), []));
test("slow failures outside the window are not a burst", () =>
  assert.deepEqual(titles([0, 11, 22, 33, 44].map(m => fail(m, "a", "10.0.0.1")).join("\n")), []));
test("many users means spraying", () =>
  assert.deepEqual(titles(["a", "b", "c", "d", "e"].map((u, i) => fail(i, u, "10.0.0.1")).join("\n")), ["Password spraying"]));
test("text that is not a log", () => assert.equal(analyze("hello\nworld").parsed, 0));

// Regression tests for bugs found in the December 2026 audit
test("a user name cannot forge the source address", () => {
  const f = analyze([0, 1, 2, 3, 4, 5].map(m => fail(m, "invalid user x from 8.8.8.8 port 1 ssh2", "203.0.113.9")).join("\n")).findings;
  assert.equal(f.length, 1);
  assert.match(f[0].detail, /^203\.0\.113\.9:/);
});
test("shortened repeats are counted", () => {
  const line = "Jan  2 10:00:00 h sshd[1]: message repeated 20 times: [ Failed password for root from 203.0.113.9 port 1 ssh2]";
  assert.match(analyze(line).findings[0].detail, /20 failed logins/);
});
test("a login in the middle of an attack is found", () => {
  const log = [0, 1, 2, 3, 4].map(m => fail(m, "a", "203.0.113.9"));
  log.push("Jan  2 10:05:00 h sshd[1]: Accepted password for a from 203.0.113.9 port 1 ssh2");
  log.push(...[6, 7, 8, 9, 10, 11].map(m => fail(m, "b", "203.0.113.9")));
  assert.ok(titles(log.join("\n")).includes("Login after repeated failures"));
});
test("a long attack is analyzed quickly", () => {
  const log = Array.from({ length: 50000 }, (_, i) => fail(i % 60, "a", "203.0.113.9")).join("\n"), start = Date.now();
  analyze(log);
  assert.ok(Date.now() - start < 3000);
});
