// Detection rules for Linux auth.log / secure files.
const RULES = { bruteFails: 5, sprayUsers: 4, windowMinutes: 10 };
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
  let m;
  if ((m = line.match(/sshd.*?: Failed \S+ for (?:invalid user )?(.*?) from (\S+) port/))) return { type: "fail", time, when, user: m[1], ip: m[2] };
  if ((m = line.match(/sshd.*?: Accepted (\S+) for (\S+) from (\S+) port/))) return { type: "login", time, when, method: m[1], user: m[2], ip: m[3] };
  if ((m = line.match(/useradd.*?: new user: name=([^,\s]+)/))) return { type: "newuser", time, when, user: m[1] };
  if ((m = line.match(/sudo.*?:\s+(\S+) : .*?USER=root ; COMMAND=(.*)$/))) return { type: "sudo", time, when, user: m[1], command: m[2].trim() };
  return { type: "other", time, when };
}
// True when `need` items fall inside one time window.
function busiest(events, minutes) {
  let best = [], start = 0;
  for (let end = 0; end < events.length; end++) {
    while (events[end].time - events[start].time > minutes * 60000) start++;
    if (end - start + 1 > best.length) best = events.slice(start, end + 1);
  }
  return best;
}
function analyze(text, rules = RULES) {
  const lines = text.split(/\r?\n/).filter(l => l.trim());
  const events = lines.map(parseLine).filter(Boolean).sort((a, b) => a.time - b.time);
  const findings = [], byIp = new Map();
  const add = (severity, title, technique, detail, when, advice) => findings.push({ severity, title, technique, detail, when, advice });
  events.filter(e => e.type === "fail").forEach(e => byIp.set(e.ip, [...(byIp.get(e.ip) || []), e]));
  for (const [ip, fails] of byIp) {
    const burst = busiest(fails, rules.windowMinutes), users = new Set(burst.map(e => e.user));
    if (burst.length < rules.bruteFails) continue;
    const spray = users.size >= rules.sprayUsers;
    add("medium", spray ? "Password spraying" : "Brute force", spray ? "T1110.003" : "T1110.001",
      `${ip}: ${burst.length} failed logins on ${users.size} account(s) within ${rules.windowMinutes} minutes`, burst[0].when,
      "Block the address, and use SSH keys instead of passwords.");
    const win = events.find(e => e.type === "login" && e.ip === ip && e.time >= burst.at(-1).time && e.time - burst.at(-1).time < 3600000);
    if (win) add("high", "Login after repeated failures", "T1078", `${ip} logged in as ${win.user} after ${burst.length} failures`, win.when,
      "Treat the account as compromised: end its sessions, reset the password and review what it did.");
  }
  for (const e of events) {
    if (e.type === "login" && e.user === "root") add("medium", "Direct root login", "T1078.003", `root logged in from ${e.ip} using ${e.method}`, e.when, "Set PermitRootLogin no and use named accounts.");
    if (e.type === "newuser") add("medium", "New account created", "T1136.001", `Account ${e.user} was created`, e.when, "Confirm that an administrator created it.");
    if (e.type === "sudo" && /\/(ba|z|da)?sh$|\/su\b/.test(e.command)) add("low", "Root shell through sudo", "T1548.003", `${e.user} ran ${e.command}`, e.when, "Check that this user needs a full root shell.");
  }
  const rank = { high: 0, medium: 1, low: 2 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);
  return { findings, lines: lines.length, parsed: events.length, failed: events.filter(e => e.type === "fail").length,
    logins: events.filter(e => e.type === "login").length, sources: [...byIp].map(([ip, f]) => [ip, f.length]).sort((a, b) => b[1] - a[1]) };
}
if (typeof module !== "undefined") module.exports = { analyze, parseLine };
