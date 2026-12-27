// CryptoBOM-Guard dashboard: React draws the page, D3 does the gauge and the graph layout.
const h = React.createElement;
const useState = React.useState, useMemo = React.useMemo;

const STATUSES = ["Broken now", "Quantum-vulnerable", "Needs review", "Acceptable"];
const COLOR = {
  "Broken now": "var(--broken)", "Quantum-vulnerable": "var(--quantum)",
  "Needs review": "var(--review)", "Acceptable": "var(--ok)",
};
const label = f => f.algorithm + (f.key_size ? " " + f.key_size : "");

function Gauge({ score }) {
  const w = 260, hgt = 150, r = 110;
  const arc = d3.arc().innerRadius(r - 22).outerRadius(r).startAngle(-Math.PI / 2);
  const colour = score >= 70 ? "var(--ok)" : score >= 40 ? "var(--quantum)" : "var(--broken)";
  const end = -Math.PI / 2 + Math.PI * score / 100;
  return h("svg", { viewBox: `0 0 ${w} ${hgt}`, width: "100%", role: "img",
                    "aria-label": `Quantum readiness score ${score} out of 100` },
    h("g", { transform: `translate(${w / 2},${hgt - 20})` },
      h("path", { d: arc({ endAngle: Math.PI / 2 }), fill: "var(--line)" }),
      h("path", { d: arc({ endAngle: end }), fill: colour }),
      h("text", { textAnchor: "middle", y: -8, fontSize: 40, fontWeight: 700, fill: "var(--text)" }, score),
      h("text", { textAnchor: "middle", y: 14, fontSize: 12, fill: "var(--muted)" }, "out of 100")));
}

function Graph({ findings }) {
  const W = 720, H = 520;
  const layout = useMemo(() => {
    const nodes = [], links = [], byId = {};
    const rank = s => STATUSES.indexOf(s);
    const add = (id, kind, text) => (byId[id] = byId[id] || nodes[nodes.push({ id, kind, text, status: "Acceptable", score: 0 }) - 1]);
    findings.forEach(f => {
      const s = add("s:" + f.service, "service", f.service);
      const a = add("a:" + label(f), "algo", label(f));
      if (rank(f.status) < rank(a.status)) a.status = f.status;
      a.score = Math.max(a.score, f.risk_score);
      if (!links.some(l => l.source === s.id && l.target === a.id)) links.push({ source: s.id, target: a.id });
    });
    const sim = d3.forceSimulation(nodes)
      .force("link", d3.forceLink(links).id(d => d.id).distance(120).strength(0.7))
      .force("charge", d3.forceManyBody().strength(-260))
      .force("x", d3.forceX(W / 2).strength(0.07))
      .force("y", d3.forceY(H / 2).strength(0.07))
      .force("center", d3.forceCenter(W / 2, H / 2))
      .force("collide", d3.forceCollide(d => d.kind === 'service' ? 70 : 44))
      .stop();
    for (let i = 0; i < 300; i++) sim.tick();
    nodes.forEach(n => { n.x = Math.max(70, Math.min(W - 70, n.x)); n.y = Math.max(40, Math.min(H - 50, n.y)); });
    return { nodes, links };
  }, [findings]);

  return h("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", style: { maxWidth: 760, display: "block", margin: "0 auto" }, role: "img",
                    "aria-label": "Dependency graph of services and the algorithms they use" },
    layout.links.map((l, i) => h("line", { key: i, x1: l.source.x, y1: l.source.y, x2: l.target.x, y2: l.target.y,
                                           stroke: "var(--line)", strokeWidth: 2 })),
    layout.nodes.map(n => n.kind === "service"
      ? h("g", { key: n.id, transform: `translate(${n.x},${n.y})` },
          h("rect", { x: -62, y: -16, width: 124, height: 32, rx: 6, fill: "var(--card)", stroke: "var(--accent)", strokeWidth: 2 }),
          h("text", { textAnchor: "middle", y: 5, fontSize: 13, fontWeight: 600, fill: "var(--text)" }, n.text))
      : h("g", { key: n.id, transform: `translate(${n.x},${n.y})` },
          h("title", null, `${n.text}: ${n.status}, highest risk ${n.score}`),
          h("circle", { r: 14 + n.score / 12, fill: COLOR[n.status], opacity: 0.9 }),
          h("text", { textAnchor: "middle", y: 5, fontSize: 12, fontWeight: 700, fill: "#fff" }, n.status === "Acceptable" ? "OK" : "!"),
          h("text", { textAnchor: "middle", y: 32 + n.score / 12, fontSize: 12, fill: "var(--text)" }, n.text))));
}


// One-line fix for each weak algorithm, used in the "Fix this" column.
function fixFor(f) {
  const a = (f.algorithm || "").toUpperCase();
  const n = f.key_size;
  if (a === "AES-ECB") return "Use AES-256-GCM instead of ECB";
  if (f.status === "Acceptable") return /ECB/i.test(f.location) ? "Use GCM instead of ECB" : "None needed";
  if (a === "MD5" || a === "SHA-1" || a === "SHA1") return "Use SHA-256 or SHA-3";
  if (a === "DES" || a === "3DES" || a === "RC4") return "Use AES-256-GCM";
  if (a === "RSA") return n && n < 2048 ? "Use RSA 3072 now, plan ML-DSA / ML-KEM" : "Plan a move to ML-KEM / ML-DSA";
  if (a === "AES") return !n ? "Check the key size and use AES-256" : n < 256 ? "Prefer AES-256, and use GCM instead of ECB" : "None needed";
  if (["ECDH", "ECDSA", "DH", "DSA", "ECC"].includes(a)) return "Plan a move to ML-KEM / ML-DSA";
  return "None needed";
}

function HowScored({ findings }) {
  const top = findings[0];
  return h("div", { className: "card" },
    h("h2", null, "How the score works"),
    h("p", null, "Each finding scores ", h("b", null, "points x tier weight x retention weight"),
      ", scaled so the worst possible finding is 100. The readiness score is 100 minus the average finding score."),
    h("div", { className: "tablewrap" }, h("table", null,
      h("thead", null, h("tr", null, ["Points", "Tier weight", "Retention weight"].map(t => h("th", { key: t }, t)))),
      h("tbody", null, h("tr", null,
        h("td", null, "Broken now 3, Quantum-vulnerable 2, Needs review 1, Acceptable 0"),
        h("td", null, "Tier 0 = 3, tier 1 = 2, other tiers = 1"),
        h("td", null, "Under 2 years = 1, 2 to 5 years = 2, over 5 years = 3")))),
    ),
    top ? h("p", { className: "muted" }, h("b", null, "Example, the top finding: "), label(top) + " in " + top.service + ". " + top.score_formula + ".") : null,
    h("p", { className: "muted" }, "HNDL means Harvest Now, Decrypt Later: someone can record this traffic today and decrypt it once quantum computers exist. Hover over any risk number in the table to see its working."));
}

// One card per service: how many findings, and the worst status it has.
function ServiceSummary({ findings, service, setService }) {
  const names = [...new Set(findings.map(f => f.service))];
  const cards = names.map(name => {
    const mine = findings.filter(f => f.service === name);
    const worst = STATUSES.find(s => mine.some(f => f.status === s)) || "Acceptable";
    const top = Math.max(...mine.map(f => f.risk_score));
    const hndl = mine.filter(f => f.harvest_now_decrypt_later).length;
    return { name, n: mine.length, worst, top, hndl };
  }).sort((a, b) => b.top - a.top);
  return h("div", { className: "card svc-card" },
    h("h2", null, "By service (click one to filter the table)"),
    h("div", { className: "svc-grid" }, cards.map(c =>
      h("button", { key: c.name, className: "svc", style: { borderLeftColor: COLOR[c.worst] },
                    "aria-pressed": service === c.name, onClick: () => setService(service === c.name ? null : c.name) },
        h("b", null, c.name),
        h("span", null, `${c.n} finding${c.n === 1 ? "" : "s"}, highest risk ${c.top}`),
        h("span", { style: { color: COLOR[c.worst], fontWeight: 600 } }, c.worst + (c.hndl ? `, ${c.hndl} HNDL` : ""))))));
}

function lastScanned(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return isNaN(d) ? "" : " Last scanned " + d.toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) + ".";
}

function App() {
  const data = window.RISK;
  const [filter, setFilter] = useState(null);
  const [service, setService] = useState(null);
  if (!data) {
    return h("div", { className: "wrap" }, h("div", { className: "card empty" },
      "No data yet. Run: python merge.py, python cbom\\make_cbom.py, python cbom\\risk.py, then reload this page."));
  }
  const rows = data.findings.filter(f => (!filter || f.status === filter) && (!service || f.service === service));
  return h("div", { className: "wrap" },
    h("h1", null, "CryptoBOM-Guard: quantum readiness"),
    h("p", { className: "sub" }, `${data.findings.length} cryptographic assets found across ${new Set(data.findings.map(f => f.service)).size} services.` + lastScanned(data.scanned_at)),
    h("div", { className: "top" },
      h("div", { className: "card" }, h("h2", null, "Quantum readiness score"), h(Gauge, { score: data.quantum_readiness_score }),
        h("div", { className: "gauge-label" }, "Higher is better")),
      h("div", { className: "counts" }, STATUSES.map(s =>
        h("button", { key: s, className: "count", style: { borderLeftColor: COLOR[s] }, "aria-pressed": filter === s,
                      onClick: () => setFilter(filter === s ? null : s) },
          h("b", null, data.counts[s] || 0), h("span", null, s))))),
    h(ServiceSummary, { findings: data.findings, service, setService }),
    h("div", { className: "card graph" }, h("h2", null, "Who uses which algorithm"),
      data.findings.length ? h(Graph, { findings: data.findings }) : h("div", { className: "empty" }, "No findings."),
      h("div", { className: "legend" }, STATUSES.map(s =>
        h("span", { key: s }, h("i", { className: "dot", style: { background: COLOR[s] } }), s)),
        h("span", null, "Bigger circle = higher risk"))),
    h("div", { className: "card" },
      h("h2", null, (filter || service) ? `Findings: ${[service, filter].filter(Boolean).join(", ")}` : "All findings, highest risk first"),
      (filter || service) ? h("button", { className: "clear", onClick: () => { setFilter(null); setService(null); } }, "Clear filters") : null,
      h("div", { className: "tablewrap" }, h("table", null,
        h("thead", null, h("tr", null, ["Risk", "Status", "Service", "Algorithm", "Where", "Why", "Fix this"].map(t => h("th", { key: t }, t)))),
        h("tbody", null, rows.map((f, i) => h("tr", { key: i },
          h("td", { className: "score", title: f.score_formula }, f.risk_score),
          h("td", null, h("span", { className: "badge", style: { color: COLOR[f.status] } }, f.status),
            f.harvest_now_decrypt_later ? h("span", { className: "tag", title: "Harvest Now, Decrypt Later" }, "HNDL") : null),
          h("td", null, f.service), h("td", null, label(f)),
          h("td", null, f.source + ": " + f.location), h("td", null, f.reason), h("td", null, fixFor(f))))))),
      rows.length ? null : h("div", { className: "empty" }, "Nothing to show.")),
    h(HowScored, { findings: data.findings }));
}

ReactDOM.createRoot(document.getElementById("root")).render(h(App));