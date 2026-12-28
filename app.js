function show() {
  const r = analyze($("log").value), out = $("out");
  out.replaceChildren();
  const s = el("section");
  s.append(el("h2", !r.parsed ? "No log lines recognized" : `${r.findings.length} finding(s)`));
  if (!r.parsed) s.append(el("p", "Paste lines from /var/log/auth.log or /var/log/secure, or load the sample."));
  else {
    s.append(el("p", `${r.parsed} of ${r.lines} lines had a readable time. ${r.failed} failed logins, ${r.logins} successful logins.`, "note"));
    if (r.findings.length) {
      s.append(table(["Severity", "Finding", "ATT&CK", "First seen", "What to do"],
        r.findings.map(f => [[f.severity, f.severity], `${f.title}. ${f.detail}`, f.technique, f.when, f.advice])));
      const b = el("button", "Download report (CSV)", "alt");
      b.onclick = () => download(r.findings);
      s.append(b);
    }
  }
  out.append(s);
  if (r.sources.length) {
    const t = el("section");
    t.append(el("h2", "Failed logins by address"), table(["Address", "Failures"], r.sources.slice(0, 15)));
    out.append(t);
  }
}
function download(findings) {
  const cols = ["severity", "title", "technique", "detail", "when", "advice"];
  // A leading quote stops spreadsheets from running log text as a formula.
  const safe = v => `"${String(v).replace(/^[=+\-@]/, "'$&").replace(/"/g, '""')}"`;
  const csv = [cols.join(","), ...findings.map(f => cols.map(c => safe(f[c])).join(","))].join("\n");
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  a.download = "findings.csv";
  a.click();
  URL.revokeObjectURL(a.href);
}
$("go").onclick = show;
$("file").onchange = async e => { if (e.target.files[0]) { $("log").value = await e.target.files[0].text(); show(); } };
$("sample").onclick = async () => { $("log").value = await (await fetch("sample.log")).text(); show(); };
