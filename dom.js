// Small helpers. Everything is added as text, never as HTML, so pasted
// logs, links and tokens cannot run code in the page.
const $ = id => document.getElementById(id);
function el(tag, text = "", cls = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
function table(headers, rows) {
  const wrap = el("div", "", "scroll"), t = el("table"), head = el("tr");
  headers.forEach(h => head.append(el("th", h)));
  t.append(head);
  rows.forEach(r => {
    const tr = el("tr");
    r.forEach(c => tr.append(Array.isArray(c) ? el("td", c[0], c[1]) : el("td", String(c))));
    t.append(tr);
  });
  wrap.append(t);
  return wrap;
}
