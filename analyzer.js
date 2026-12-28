// Detection rules for Linux auth.log / secure files.
const RULES = { bruteFails: 5, sprayUsers: 4, windowMinutes: 10, successMinutes: 60 };
const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");

function parseTime(line) {
  let m = line.match(/^(\w{3})\s+(\d+)\s+(\d+):(\d+):(\d+)/);
  // Classic syslog has no year. 2024 is used only to compare times.
  if (m && MONTHS.includes(m[1])) return Date.UTC(2024, MONTHS.indexOf(m[1]), +m[2], +m[3], +m[4], +m[5]);
  m = line.match(/^(\d{4}-\d\d-\d\dT\S+)/);
  return m ? Date.parse(m[1]) : NaN;
}
function parseLine(line) {
  const time = parseTime(line);
  if (isNaN(time)) return null;
  const when = line.match(/^(\w{3}\s+\d+\s+[\d:]+|\S+)/)[1];
  let m, count = 1;
  // syslog shortens repeats to: message repeated 5 times: [ original message]
  if ((m = line.match(/^(.*?: )message repeated (\d+) times: \[ ?(.*)\]$/))) {
    line = m[1] + m[3];
    count = Math.min(+m[2], 100000);
  }
  // An attacker chooses the user name, so it can contain a fake "from 8.8.8.8 port 1".
  // The greedy (.*) and the end anchor make sure the last, real address is used.
  if ((m = line.match(/sshd.*?: Failed \S+ for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2.*)?$/))) return { type: "fail", time, when, user: m[1], ip: m[2], count };
  if ((m = line.match(/sshd.*?: Accepted (\S+) for (.*) from (\S+) port \d+(?: ssh2.*)?$/))) return { type: "login", time, when, method: m[1], user: m[2], ip: m[3] };
  if ((m = line.match(/useradd.*?: new user: name=([^,\s]+)/))) return { type: "newuser", time, when, user: m[1] };
  if ((m = line.match(/sudo.*?:\s+(\S+) : .*?USER=root ; COMMAND=(.*)$/))) return { type: "sudo", time, when, user: m[1], command: m[2].trim() };
  return { type: "other", time, when };
}
// The time window with the most failures. Only positions are stored while
// searching, so long logs stay fast.
function busiest(events, minutes) {
  let start = 0, total = 0, best = { total: 0, from: 0, to: 0 };
  for (let end = 0; end < events.length; end++) {
    total += events[end].count;
    while (events[end].time - events[start].time > minutes * 60000) total -= events[start++].count;
    if (total > best.total) best = { total, from: start, to: end + 1 };
  }
  return { total: best.total, events: events.slice(best.from, best.to) };
}
function analyze(text, rules = RULES) {
  const lines = text.split(/\r?\n/).filter(l => l.trim());
  const events = lines.map(parseLine).filter(Boolean).sort((a, b) => a.time - b.time);
  const findings = [], byIp = new Map();
  const add = (severity, title, technique, detail, when, advice) => findings.push({ severity, title, technique, detail, when, advice });
  for (const e of events) {
    if (e.type !== "fail") continue;
    if (!byIp.has(e.ip)) byIp.set(e.ip, []);
    byIp.get(e.ip).push(e);
  }
  for (const [ip, fails] of byIp) {
    const burst = busiest(fails, rules.windowMinutes), users = new Set(burst.events.map(e => e.user));
    if (burst.total < rules.bruteFails) continue;
    const spray = users.size >= rules.sprayUsers;
    add("medium", spray ? "Password spraying" : "Brute force", spray ? "T1110.003" : "T1110.001",
      `${ip}: ${burst.total} failed logins on ${users.size} account(s) within ${rules.windowMinutes} minutes`, burst.events[0].when,
      "Block the address, and use SSH keys instead of passwords.");
  }
  // Check every login, because an attacker may continue after getting in.
  const reported = new Set();
  for (const e of events) {
    if (e.type !== "login" || !byIp.has(e.ip) || reported.has(e.ip + " " + e.user)) continue;
    const before = byIp.get(e.ip).filter(f => f.time <= e.time && e.time - f.time <= rules.successMinutes * 60000)
      .reduce((sum, f) => sum + f.count, 0);
    if (before < rules.bruteFails) continue;
    reported.add(e.ip + " " + e.user);
    add("high", "Login after repeated failures", "T1078", `${e.ip} logged in as ${e.user} after ${before} failures`, e.when,
      "Treat the account as compromised: end its sessions, reset the password and review what it did.");
  }
  for (const e of events) {
    if (e.type === "login" && e.user === "root") add("medium", "Direct root login", "T1078.003", `root logged in from ${e.ip} using ${e.method}`, e.when, "Set PermitRootLogin no and use named accounts.");
    if (e.type === "newuser") add("medium", "New account created", "T1136.001", `Account ${e.user} was created`, e.when, "Confirm that an administrator created it.");
    if (e.type === "sudo" && /\/(ba|z|da)?sh$|\/su\b/.test(e.command)) add("low", "Root shell through sudo", "T1548.003", `${e.user} ran ${e.command}`, e.when, "Check that this user needs a full root shell.");
  }
  const rank = { high: 0, medium: 1, low: 2 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);
  return { findings, lines: lines.length, parsed: events.length, failed: events.reduce((sum, e) => sum + (e.type === "fail" ? e.count : 0), 0),
    logins: events.filter(e => e.type === "login").length, sources: [...byIp].map(([ip, f]) => [ip, f.reduce((sum, e) => sum + e.count, 0)]).sort((a, b) => b[1] - a[1]) };
}
if (typeof module !== "undefined") module.exports = { analyze, parseLine };
