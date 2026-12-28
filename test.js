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
