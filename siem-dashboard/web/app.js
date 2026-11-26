const {
  useState,
  useEffect,
  useRef,
  useMemo
} = React;
const SEVS = ["informational", "low", "medium", "high", "critical"];
const SEV_COLOR = {
  informational: "#6b7d92",
  low: "#4f8fd6",
  medium: "#e0b13a",
  high: "#f08a3c",
  critical: "#e5365a"
};
Chart.defaults.color = "#7d8fa3";
Chart.defaults.borderColor = "#223245";
Chart.defaults.font.family = '"Segoe UI",system-ui,sans-serif';

// ---------- API helpers
let TOKEN = sessionStorage.getItem("siem_token") || "";
async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: {
      "Content-Type": "application/json",
      ...(TOKEN ? {
        Authorization: "Bearer " + TOKEN
      } : {}),
      ...(opts.headers || {})
    }
  });
  if (res.status === 401 && TOKEN) {
    TOKEN = "";
    sessionStorage.clear();
    window.dispatchEvent(new Event("siem-logout"));
    throw new Error("Session expired. Sign in again.");
  }
  if (!res.ok) {
    let m = res.statusText;
    try {
      const j = await res.json();
      m = j.detail || m;
    } catch (e) {}
    throw new Error(typeof m === "string" ? m : JSON.stringify(m));
  }
  return res;
}
const getJSON = async p => (await api(p)).json();
const qs = o => Object.entries(o).filter(([, v]) => v !== "" && v != null).map(([k, v]) => encodeURIComponent(k) + "=" + encodeURIComponent(v)).join("&");
function useData(path, deps) {
  const [s, set] = useState({
    data: null,
    error: null,
    loading: true
  });
  useEffect(() => {
    let live = true;
    set(p => ({
      ...p,
      loading: true
    }));
    getJSON(path).then(d => live && set({
      data: d,
      error: null,
      loading: false
    })).catch(e => live && set({
      data: null,
      error: e.message,
      loading: false
    }));
    return () => {
      live = false;
    };
  }, deps);
  return s;
}
async function download(fmt, params) {
  const res = await api("/api/events/export?" + qs({
    ...params,
    format: fmt
  }));
  const a = document.createElement("a");
  a.href = URL.createObjectURL(await res.blob());
  a.download = "events." + fmt;
  a.click();
  URL.revokeObjectURL(a.href);
}
const fmtTime = iso => iso ? new Date(iso).toLocaleString([], {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false
}) : "–";
const fmtTick = (t, b) => {
  const d = new Date(t * 1000);
  return b >= 86400 ? d.toLocaleDateString([], {
    month: "short",
    day: "numeric"
  }) : d.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false
  });
};

// ---------- shared bits
const Sev = ({
  v
}) => /*#__PURE__*/React.createElement("span", {
  className: "sev"
}, /*#__PURE__*/React.createElement("i", {
  style: {
    background: SEV_COLOR[v]
  }
}), v);
const Ent = ({
  kind,
  v,
  go
}) => v ? /*#__PURE__*/React.createElement("a", {
  className: "ent",
  href: "#",
  onClick: e => {
    e.preventDefault();
    e.stopPropagation();
    go(kind, v);
  }
}, v) : /*#__PURE__*/React.createElement("span", {
  className: "dim"
}, "–");
const Err = ({
  e
}) => e ? /*#__PURE__*/React.createElement("div", {
  className: "err",
  role: "alert"
}, e) : null;
function ChartBox({
  type,
  data,
  options,
  height = 220,
  onPick
}) {
  const ref = useRef(null),
    chart = useRef(null),
    pick = useRef(onPick);
  pick.current = onPick;
  const key = type + JSON.stringify(data);
  useEffect(() => {
    if (chart.current) chart.current.destroy();
    chart.current = new Chart(ref.current, {
      type,
      data,
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        onClick: (e, els, c) => {
          if (els.length && pick.current) pick.current(c.data.labels[els[0].index], els[0].index);
        },
        ...options
      }
    });
    return () => {
      if (chart.current) {
        chart.current.destroy();
        chart.current = null;
      }
    };
  }, [key]);
  return /*#__PURE__*/React.createElement("div", {
    style: {
      height,
      position: "relative"
    }
  }, /*#__PURE__*/React.createElement("canvas", {
    ref: ref,
    role: "img",
    "aria-label": "chart"
  }));
}
function Heatmap({
  d,
  onCell
}) {
  if (!d || !d.cells.length) return /*#__PURE__*/React.createElement("div", {
    className: "dim"
  }, "No activity in this range.");
  const max = Math.max(...d.cells.map(c => c.n)),
    m = {};
  d.cells.forEach(c => m[c.x + "|" + c.y] = c.n);
  return /*#__PURE__*/React.createElement("div", {
    className: "scroll"
  }, /*#__PURE__*/React.createElement("table", {
    className: "heat"
  }, /*#__PURE__*/React.createElement("thead", null, /*#__PURE__*/React.createElement("tr", null, /*#__PURE__*/React.createElement("th", null), d.y.map(y => /*#__PURE__*/React.createElement("th", {
    key: y
  }, y)))), /*#__PURE__*/React.createElement("tbody", null, d.x.map(x => /*#__PURE__*/React.createElement("tr", {
    key: x
  }, /*#__PURE__*/React.createElement("th", null, x), d.y.map(y => {
    const n = m[x + "|" + y] || 0;
    return /*#__PURE__*/React.createElement("td", {
      key: y,
      title: x + " → " + y + ": " + n,
      style: {
        background: n ? `rgba(121,192,230,${0.12 + 0.88 * n / max})` : "transparent",
        cursor: n ? "pointer" : "default",
        color: n / max > 0.5 ? "#06121b" : "inherit"
      },
      onClick: () => n && onCell(x, y)
    }, n || "");
  }))))));
}
function GeoMap({
  points,
  go
}) {
  const W = 720,
    H = 360,
    gx = lon => (lon + 180) / 360 * W,
    gy = lat => (90 - lat) / 180 * H,
    lines = [];
  for (let lon = -180; lon <= 180; lon += 30) lines.push(/*#__PURE__*/React.createElement("line", {
    key: "x" + lon,
    x1: gx(lon),
    x2: gx(lon),
    y1: "0",
    y2: H
  }));
  for (let lat = -90; lat <= 90; lat += 30) lines.push(/*#__PURE__*/React.createElement("line", {
    key: "y" + lat,
    y1: gy(lat),
    y2: gy(lat),
    x1: "0",
    x2: W
  }));
  if (!points.length) return /*#__PURE__*/React.createElement("div", {
    className: "dim"
  }, "No external sources with a known location. Set GEOIP_DB to a GeoLite2 City file to locate real addresses.");
  return /*#__PURE__*/React.createElement("svg", {
    viewBox: `0 0 ${W} ${H}`,
    style: {
      width: "100%",
      background: "#0a121b",
      border: "1px solid var(--line)",
      borderRadius: 6
    },
    role: "img",
    "aria-label": "Attack origins by latitude and longitude"
  }, /*#__PURE__*/React.createElement("g", {
    stroke: "#1c2b3b",
    strokeWidth: "1"
  }, lines), points.map(p => /*#__PURE__*/React.createElement("circle", {
    key: p.ip,
    cx: gx(p.lon),
    cy: gy(p.lat),
    r: 5 + Math.sqrt(p.count),
    fill: "rgba(229,54,90,.45)",
    stroke: "#e5365a",
    style: {
      cursor: "pointer"
    },
    onClick: () => go("ip", p.ip)
  }, /*#__PURE__*/React.createElement("title", null, p.ip, " · ", p.country, " · ", p.count, " events"))));
}

// ---------- login
function Login({
  onLogin
}) {
  const [u, setU] = useState("admin"),
    [p, setP] = useState(""),
    [err, setErr] = useState("");
  const submit = async e => {
    e.preventDefault();
    setErr("");
    try {
      const r = await (await fetch("/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          username: u,
          password: p
        })
      })).json();
      if (!r.token) throw new Error(r.detail || "Sign-in failed");
      onLogin(r.token, {
        username: r.username,
        role: r.role
      });
    } catch (x) {
      setErr(x.message);
    }
  };
  return /*#__PURE__*/React.createElement("form", {
    className: "login",
    onSubmit: submit
  }, /*#__PURE__*/React.createElement("h1", null, "Mini SIEM"), /*#__PURE__*/React.createElement("p", {
    className: "lede"
  }, "Sign in with your analyst account."), /*#__PURE__*/React.createElement("label", null, "Username", /*#__PURE__*/React.createElement("input", {
    value: u,
    onChange: e => setU(e.target.value),
    autoComplete: "username"
  })), /*#__PURE__*/React.createElement("label", null, "Password", /*#__PURE__*/React.createElement("input", {
    type: "password",
    value: p,
    onChange: e => setP(e.target.value),
    autoComplete: "current-password",
    autoFocus: true
  })), /*#__PURE__*/React.createElement(Err, {
    e: err
  }), /*#__PURE__*/React.createElement("button", {
    className: "btn primary",
    type: "submit"
  }, "Sign in"));
}

// ---------- overview
function Overview({
  ctx
}) {
  const {
      params,
      tick,
      go,
      addTerm,
      drill
    } = ctx,
    q = qs(params);
  const [mode, setMode] = useState("type");
  const sum = useData("/api/stats/summary?" + q, [q, tick]);
  const tl = useData("/api/stats/timeline?" + q, [q, tick]);
  const hm = useData("/api/stats/heatmap?" + qs({
    ...params,
    x: "source_ip",
    y: mode === "type" ? "event_type" : "dest_ip"
  }), [q, mode, tick]);
  const geo = useData("/api/stats/geo?" + q, [q, tick]);
  const esc = useData("/api/stats/escalating?" + q, [q, tick]);
  const al = useData("/api/alerts?status=open&limit=6", [tick]);
  const s = sum.data,
    open = s && s.open_alerts || {},
    nOpen = Object.values(open).reduce((a, b) => a + b, 0);
  const series = tl.data ? tl.data.series : [];
  const sevData = useMemo(() => s ? {
    labels: SEVS.filter(k => s.by_severity[k]),
    datasets: [{
      data: SEVS.filter(k => s.by_severity[k]).map(k => s.by_severity[k]),
      backgroundColor: SEVS.filter(k => s.by_severity[k]).map(k => SEV_COLOR[k]),
      borderColor: "#0d1620",
      borderWidth: 2
    }]
  } : null, [s]);
  const typeKeys = s ? Object.keys(s.by_type).slice(0, 8) : [];
  const palette = ["#79c0e6", "#a78bfa", "#5eead4", "#fbbf24", "#f472b6", "#94a3b8", "#86efac", "#fda4af"];
  const headline = s ? nOpen ? `${nOpen} open alert${nOpen > 1 ? "s" : ""}: ${["critical", "high", "medium", "low"].filter(k => open[k]).map(k => open[k] + " " + k).join(", ")}.` : "No open alerts." : "Loading…";
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("h1", null, headline), /*#__PURE__*/React.createElement("p", {
    className: "lede"
  }, s ? `${s.total.toLocaleString()} events in this range.` : "", tl.data && tl.data.anomalies ? ` ${tl.data.anomalies} time bucket${tl.data.anomalies > 1 ? "s" : ""} above the normal rate (red points).` : ""), /*#__PURE__*/React.createElement(Err, {
    e: sum.error || tl.error
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      marginBottom: 8
    }
  }, tl.data && /*#__PURE__*/React.createElement(ChartBox, {
    type: "line",
    height: 260,
    onPick: (l, i) => drill(series[i].t, tl.data.bucket),
    data: {
      labels: series.map(p => fmtTick(p.t, tl.data.bucket)),
      datasets: [{
        label: "Events",
        data: series.map(p => p.count),
        borderColor: "#79c0e6",
        backgroundColor: "rgba(121,192,230,.12)",
        fill: true,
        tension: 0.25,
        borderWidth: 2,
        pointRadius: series.map(p => p.anomaly ? 6 : 1.5),
        pointBackgroundColor: series.map(p => p.anomaly ? "#e5365a" : "#79c0e6")
      }, {
        label: "Normal rate",
        data: series.map(p => p.baseline),
        borderColor: "#7d8fa3",
        borderDash: [5, 5],
        pointRadius: 0,
        borderWidth: 1
      }]
    },
    options: {
      plugins: {
        legend: {
          display: false
        }
      },
      scales: {
        x: {
          ticks: {
            maxTicksLimit: 10
          },
          grid: {
            display: false
          }
        },
        y: {
          beginAtZero: true
        }
      }
    }
  }), /*#__PURE__*/React.createElement("div", {
    className: "dim",
    style: {
      fontSize: 12
    }
  }, "Click a point to zoom into that interval.")), /*#__PURE__*/React.createElement("div", {
    className: "sect grid2"
  }, /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("h2", null, "Open alerts"), al.data && !al.data.length && /*#__PURE__*/React.createElement("div", {
    className: "dim"
  }, "Nothing to triage."), al.data && al.data.map(a => /*#__PURE__*/React.createElement("div", {
    className: "row",
    key: a.id
  }, /*#__PURE__*/React.createElement("span", null, /*#__PURE__*/React.createElement(Sev, {
    v: a.severity
  }), " ", /*#__PURE__*/React.createElement("a", {
    href: "#",
    onClick: e => {
      e.preventDefault();
      ctx.openAlert(a.id);
    }
  }, a.rule_name), /*#__PURE__*/React.createElement("div", {
    className: "dim mono"
  }, a.group_key)), /*#__PURE__*/React.createElement("span", {
    className: "dim"
  }, "risk ", a.risk))), /*#__PURE__*/React.createElement("p", null, /*#__PURE__*/React.createElement("a", {
    href: "#",
    onClick: e => {
      e.preventDefault();
      ctx.setView("alerts");
    }
  }, "All alerts"))), /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("h2", null, "Escalating sources"), /*#__PURE__*/React.createElement("p", {
    className: "dim",
    style: {
      marginTop: 0
    }
  }, "Suspicious activity in the latest half of the range vs the half before."), esc.data && !esc.data.length && /*#__PURE__*/React.createElement("div", {
    className: "dim"
  }, "No source is ramping up."), esc.data && esc.data.map(r => /*#__PURE__*/React.createElement("div", {
    className: "row",
    key: r.ip
  }, /*#__PURE__*/React.createElement(Ent, {
    kind: "ip",
    v: r.ip,
    go: go
  }), /*#__PURE__*/React.createElement("span", {
    className: "dim"
  }, r.previous, " → ", r.recent, " events"))))), /*#__PURE__*/React.createElement("div", {
    className: "sect grid3"
  }, /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("h2", null, "By severity"), sevData && /*#__PURE__*/React.createElement(ChartBox, {
    type: "doughnut",
    data: sevData,
    onPick: l => addTerm("sev:" + l),
    options: {
      plugins: {
        legend: {
          position: "bottom"
        }
      },
      cutout: "58%"
    }
  })), /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("h2", null, "By event type"), s && /*#__PURE__*/React.createElement(ChartBox, {
    type: "pie",
    data: {
      labels: typeKeys,
      datasets: [{
        data: typeKeys.map(k => s.by_type[k]),
        backgroundColor: palette,
        borderColor: "#0d1620",
        borderWidth: 2
      }]
    },
    onPick: l => addTerm("type:" + l),
    options: {
      plugins: {
        legend: {
          position: "bottom"
        }
      }
    }
  })), /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("h2", null, "Top sources"), /*#__PURE__*/React.createElement("div", {
    className: "bars"
  }, s && Object.entries(s.top_sources).slice(0, 8).map(([ip, n]) => {
    const max = Math.max(...Object.values(s.top_sources));
    return /*#__PURE__*/React.createElement("div", {
      className: "row",
      key: ip
    }, /*#__PURE__*/React.createElement(Ent, {
      kind: "ip",
      v: ip,
      go: go
    }), /*#__PURE__*/React.createElement("span", {
      style: {
        flex: 1,
        margin: "0 12px"
      }
    }, /*#__PURE__*/React.createElement("div", {
      className: "b",
      style: {
        width: n / max * 100 + "%"
      }
    })), /*#__PURE__*/React.createElement("span", {
      className: "dim"
    }, n));
  })))), /*#__PURE__*/React.createElement("div", {
    className: "sect"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      justifyContent: "space-between",
      alignItems: "center"
    }
  }, /*#__PURE__*/React.createElement("h2", null, "Activity by source"), /*#__PURE__*/React.createElement("div", {
    className: "seg"
  }, /*#__PURE__*/React.createElement("button", {
    "aria-pressed": mode === "type",
    onClick: () => setMode("type")
  }, "by event type"), /*#__PURE__*/React.createElement("button", {
    "aria-pressed": mode === "dst",
    onClick: () => setMode("dst")
  }, "by destination"))), /*#__PURE__*/React.createElement(Heatmap, {
    d: hm.data,
    onCell: (x, y) => {
      addTerm("src:" + x);
      addTerm((mode === "type" ? "type:" : "dst:") + y);
      ctx.setView("events");
    }
  })), /*#__PURE__*/React.createElement("div", {
    className: "sect"
  }, /*#__PURE__*/React.createElement("h2", null, "Where attacks come from"), /*#__PURE__*/React.createElement(GeoMap, {
    points: geo.data || [],
    go: go
  }), /*#__PURE__*/React.createElement("div", {
    className: "dim",
    style: {
      fontSize: 12,
      marginTop: 6
    }
  }, "Plain latitude/longitude grid, sized by event count. Internal addresses are not plotted.")));
}

// ---------- events
function Events({
  ctx
}) {
  const {
      params,
      tick,
      go
    } = ctx,
    size = 50,
    [page, setPage] = useState(0),
    [sel, setSel] = useState(null);
  const pk = JSON.stringify(params);
  useEffect(() => setPage(0), [pk]);
  const q = qs({
    ...params,
    limit: size,
    offset: page * size
  });
  const {
    data,
    error,
    loading
  } = useData("/api/events?" + q, [q, tick]);
  const total = data ? data.total : 0;
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("h1", null, "Events"), /*#__PURE__*/React.createElement("p", {
    className: "lede"
  }, loading ? "Searching…" : total.toLocaleString() + " matching events.", " Search syntax: ", /*#__PURE__*/React.createElement("span", {
    className: "mono"
  }, "user:alice ip:10.0.0.5 type:failed_login sev>=high -type:generic dport:22 \"free text\"")), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      gap: 8,
      marginBottom: 12
    }
  }, /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: () => download("csv", params)
  }, "Export CSV"), /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: () => download("json", params)
  }, "Export JSON")), /*#__PURE__*/React.createElement(Err, {
    e: error
  }), /*#__PURE__*/React.createElement("div", {
    className: "scroll"
  }, /*#__PURE__*/React.createElement("table", null, /*#__PURE__*/React.createElement("thead", null, /*#__PURE__*/React.createElement("tr", null, /*#__PURE__*/React.createElement("th", null, "Time"), /*#__PURE__*/React.createElement("th", null, "Severity"), /*#__PURE__*/React.createElement("th", null, "Type"), /*#__PURE__*/React.createElement("th", null, "Source"), /*#__PURE__*/React.createElement("th", null, "Destination"), /*#__PURE__*/React.createElement("th", null, "User"), /*#__PURE__*/React.createElement("th", null, "Host"), /*#__PURE__*/React.createElement("th", null, "Message"))), /*#__PURE__*/React.createElement("tbody", null, data && data.events.map(e => /*#__PURE__*/React.createElement("tr", {
    className: "click",
    key: e.id,
    onClick: () => setSel(e)
  }, /*#__PURE__*/React.createElement("td", {
    className: "mono",
    style: {
      whiteSpace: "nowrap"
    }
  }, fmtTime(e.timestamp)), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Sev, {
    v: e.severity
  })), /*#__PURE__*/React.createElement("td", null, e.event_type), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Ent, {
    kind: "ip",
    v: e.source_ip,
    go: go
  })), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Ent, {
    kind: "ip",
    v: e.dest_ip,
    go: go
  })), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Ent, {
    kind: "user",
    v: e.user,
    go: go
  })), /*#__PURE__*/React.createElement("td", {
    className: "dim"
  }, e.source_host), /*#__PURE__*/React.createElement("td", {
    style: {
      maxWidth: 420,
      overflow: "hidden",
      textOverflow: "ellipsis",
      whiteSpace: "nowrap"
    }
  }, e.message)))))), /*#__PURE__*/React.createElement("div", {
    className: "pager"
  }, /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    disabled: page === 0,
    onClick: () => setPage(page - 1)
  }, "Newer"), /*#__PURE__*/React.createElement("span", null, total ? `${page * size + 1}–${Math.min(total, (page + 1) * size)} of ${total.toLocaleString()}` : ""), /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    disabled: (page + 1) * size >= total,
    onClick: () => setPage(page + 1)
  }, "Older")), sel && /*#__PURE__*/React.createElement("div", {
    className: "drawer",
    role: "dialog",
    "aria-label": "Event details"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      justifyContent: "space-between"
    }
  }, /*#__PURE__*/React.createElement("h2", null, "Event details"), /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: () => setSel(null)
  }, "Close")), /*#__PURE__*/React.createElement("dl", null, [["Time", fmtTime(sel.timestamp)], ["Severity", /*#__PURE__*/React.createElement(Sev, {
    v: sel.severity
  })], ["Type", sel.event_type], ["Source IP", /*#__PURE__*/React.createElement(Ent, {
    kind: "ip",
    v: sel.source_ip,
    go: go
  })], ["Dest IP", /*#__PURE__*/React.createElement(Ent, {
    kind: "ip",
    v: sel.dest_ip,
    go: go
  })], ["User", /*#__PURE__*/React.createElement(Ent, {
    kind: "user",
    v: sel.user,
    go: go
  })], ["Host", sel.source_host || "–"], ["Parser", sel.parser], ["ID", /*#__PURE__*/React.createElement("span", {
    className: "mono"
  }, sel.id)]].map(([k, v]) => /*#__PURE__*/React.createElement(React.Fragment, {
    key: k
  }, /*#__PURE__*/React.createElement("dt", null, k), /*#__PURE__*/React.createElement("dd", null, v)))), /*#__PURE__*/React.createElement("div", {
    style: {
      marginBottom: 10
    }
  }, sel.tags.map(t => /*#__PURE__*/React.createElement("span", {
    className: "tag",
    key: t
  }, t))), /*#__PURE__*/React.createElement("h2", null, "Message"), /*#__PURE__*/React.createElement("pre", null, sel.message), /*#__PURE__*/React.createElement("h2", null, "Raw log line"), /*#__PURE__*/React.createElement("pre", null, sel.raw)));
}

// ---------- alerts
function Alerts({
  ctx
}) {
  const {
      tick,
      go
    } = ctx,
    [status, setStatus] = useState("open"),
    [n, setN] = useState(0),
    [open, setOpen] = useState(ctx.focusAlert || null),
    [detail, setDetail] = useState(null),
    [err, setErr] = useState("");
  const {
    data,
    error
  } = useData("/api/alerts?" + qs({
    status
  }), [status, tick, n]);
  useEffect(() => {
    setDetail(null);
    if (open) getJSON("/api/alerts/" + open).then(setDetail).catch(e => setErr(e.message));
  }, [open, n]);
  const mark = async (id, st) => {
    try {
      await api("/api/alerts/" + id, {
        method: "PATCH",
        body: JSON.stringify({
          status: st
        })
      });
      setN(n + 1);
    } catch (e) {
      setErr(e.message);
    }
  };
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("h1", null, "Alerts"), /*#__PURE__*/React.createElement("p", {
    className: "lede"
  }, "Repeat triggers of the same rule against the same entity are grouped into one alert instead of paging again."), /*#__PURE__*/React.createElement("div", {
    className: "seg",
    style: {
      marginBottom: 14
    }
  }, ["open", "acknowledged", "closed"].map(s => /*#__PURE__*/React.createElement("button", {
    key: s,
    "aria-pressed": status === s,
    onClick: () => setStatus(s)
  }, s))), /*#__PURE__*/React.createElement(Err, {
    e: error || err
  }), /*#__PURE__*/React.createElement("div", {
    className: "scroll"
  }, /*#__PURE__*/React.createElement("table", null, /*#__PURE__*/React.createElement("thead", null, /*#__PURE__*/React.createElement("tr", null, /*#__PURE__*/React.createElement("th", null, "Severity"), /*#__PURE__*/React.createElement("th", null, "Rule"), /*#__PURE__*/React.createElement("th", null, "Entity"), /*#__PURE__*/React.createElement("th", null, "Risk"), /*#__PURE__*/React.createElement("th", null, "Triggers"), /*#__PURE__*/React.createElement("th", null, "First seen"), /*#__PURE__*/React.createElement("th", null, "Last seen"), /*#__PURE__*/React.createElement("th", null))), /*#__PURE__*/React.createElement("tbody", null, data && data.map(a => /*#__PURE__*/React.createElement(React.Fragment, {
    key: a.id
  }, /*#__PURE__*/React.createElement("tr", {
    className: "click",
    onClick: () => setOpen(open === a.id ? null : a.id)
  }, /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Sev, {
    v: a.severity
  })), /*#__PURE__*/React.createElement("td", null, a.rule_name), /*#__PURE__*/React.createElement("td", {
    className: "mono"
  }, a.group_key), /*#__PURE__*/React.createElement("td", null, a.risk), /*#__PURE__*/React.createElement("td", null, a.count), /*#__PURE__*/React.createElement("td", {
    className: "mono"
  }, fmtTime(a.first_seen)), /*#__PURE__*/React.createElement("td", {
    className: "mono"
  }, fmtTime(a.last_seen)), /*#__PURE__*/React.createElement("td", {
    style: {
      whiteSpace: "nowrap"
    }
  }, a.status === "open" && /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: e => {
      e.stopPropagation();
      mark(a.id, "acknowledged");
    }
  }, "Acknowledge"), " ", a.status !== "closed" && /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: e => {
      e.stopPropagation();
      mark(a.id, "closed");
    }
  }, "Close"), " ", a.status === "closed" && /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: e => {
      e.stopPropagation();
      mark(a.id, "open");
    }
  }, "Reopen"))), open === a.id && /*#__PURE__*/React.createElement("tr", null, /*#__PURE__*/React.createElement("td", {
    colSpan: "8",
    style: {
      background: "var(--panel)"
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      margin: "4px 0 8px"
    }
  }, a.summary), detail ? /*#__PURE__*/React.createElement("div", {
    className: "scroll"
  }, /*#__PURE__*/React.createElement("table", null, /*#__PURE__*/React.createElement("tbody", null, detail.events.map(e => /*#__PURE__*/React.createElement("tr", {
    key: e.id
  }, /*#__PURE__*/React.createElement("td", {
    className: "mono"
  }, fmtTime(e.timestamp)), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Sev, {
    v: e.severity
  })), /*#__PURE__*/React.createElement("td", null, e.event_type), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Ent, {
    kind: "ip",
    v: e.source_ip,
    go: go
  })), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Ent, {
    kind: "user",
    v: e.user,
    go: go
  })), /*#__PURE__*/React.createElement("td", null, e.message)))))) : /*#__PURE__*/React.createElement("div", {
    className: "dim"
  }, "Loading evidence…")))))))), data && !data.length && /*#__PURE__*/React.createElement("p", {
    className: "dim"
  }, "No ", status, " alerts."));
}

// ---------- rules
const TEMPLATE = {
  id: "my-rule",
  name: "My rule",
  severity: "medium",
  window: "5m",
  group_by: "source_ip",
  steps: [{
    match: {
      event_type: "failed_login"
    },
    count: 5
  }]
};
const describe = r => r.steps.map(s => (s.distinct ? `${s.count || 1} distinct ${s.distinct} of ` : (s.count || 1) > 1 ? `${s.count}× ` : "") + (s.match.event_type || "event")).join(" → ") + ` per ${[].concat(r.group_by || "source_ip").join("+")} within ${r.window}`;
function Rules({
  ctx
}) {
  const [n, setN] = useState(0),
    {
      data,
      error
    } = useData("/api/rules", [n]),
    [draft, setDraft] = useState(null),
    [err, setErr] = useState(""),
    [local, setLocal] = useState({});
  const admin = ctx.me.role === "admin";
  const tune = async (r, patch) => {
    const t = {
      ...r.tuning,
      ...patch
    };
    setLocal(l => ({
      ...l,
      [r.id]: t
    }));
    try {
      await api(`/api/rules/${r.id}/tuning`, {
        method: "PUT",
        body: JSON.stringify(t)
      });
    } catch (e) {
      setErr(e.message);
    }
  };
  const save = async () => {
    setErr("");
    try {
      const body = JSON.parse(draft);
      const exists = data.some(r => r.id === body.id);
      await api(exists ? "/api/rules/" + body.id : "/api/rules", {
        method: exists ? "PUT" : "POST",
        body: JSON.stringify(body)
      });
      setDraft(null);
      setN(n + 1);
    } catch (e) {
      setErr(e.message);
    }
  };
  const del = async id => {
    if (!confirm("Delete rule " + id + "?")) return;
    try {
      await api("/api/rules/" + id, {
        method: "DELETE"
      });
      setN(n + 1);
    } catch (e) {
      setErr(e.message);
    }
  };
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("h1", null, "Detection rules"), /*#__PURE__*/React.createElement("p", {
    className: "lede"
  }, "Sensitivity changes how many matching events a rule needs: 2× halves each threshold, 0.5× doubles it."), /*#__PURE__*/React.createElement(Err, {
    e: error || err
  }), /*#__PURE__*/React.createElement("div", {
    className: "scroll"
  }, /*#__PURE__*/React.createElement("table", null, /*#__PURE__*/React.createElement("thead", null, /*#__PURE__*/React.createElement("tr", null, /*#__PURE__*/React.createElement("th", null, "On"), /*#__PURE__*/React.createElement("th", null, "Rule"), /*#__PURE__*/React.createElement("th", null, "Severity"), /*#__PURE__*/React.createElement("th", null, "Logic"), /*#__PURE__*/React.createElement("th", null, "Sensitivity"), /*#__PURE__*/React.createElement("th", null))), /*#__PURE__*/React.createElement("tbody", null, data && data.map(r => {
    const t = local[r.id] || r.tuning;
    return /*#__PURE__*/React.createElement("tr", {
      key: r.id
    }, /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement("input", {
      type: "checkbox",
      checked: t.enabled,
      "aria-label": "Enable " + r.name,
      onChange: e => tune(r, {
        enabled: e.target.checked
      })
    })), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement("b", null, r.name), /*#__PURE__*/React.createElement("div", {
      className: "dim"
    }, r.description)), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Sev, {
      v: r.severity
    })), /*#__PURE__*/React.createElement("td", {
      className: "dim"
    }, describe(r)), /*#__PURE__*/React.createElement("td", {
      style: {
        whiteSpace: "nowrap"
      }
    }, /*#__PURE__*/React.createElement("input", {
      type: "range",
      min: "0.5",
      max: "2",
      step: "0.25",
      value: t.sensitivity,
      "aria-label": "Sensitivity for " + r.name,
      onChange: e => setLocal(l => ({
        ...l,
        [r.id]: {
          ...t,
          sensitivity: +e.target.value
        }
      })),
      onMouseUp: () => tune(r, {}),
      onTouchEnd: () => tune(r, {}),
      onKeyUp: () => tune(r, {})
    }), " ", t.sensitivity, "×"), /*#__PURE__*/React.createElement("td", {
      style: {
        whiteSpace: "nowrap"
      }
    }, admin && /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("button", {
      className: "btn sm",
      onClick: () => setDraft(JSON.stringify({
        ...r,
        tuning: undefined
      }, null, 2))
    }, "Edit"), " ", /*#__PURE__*/React.createElement("button", {
      className: "btn sm",
      onClick: () => del(r.id)
    }, "Delete"))));
  })))), admin && /*#__PURE__*/React.createElement("div", {
    className: "sect"
  }, draft === null ? /*#__PURE__*/React.createElement("button", {
    className: "btn",
    onClick: () => setDraft(JSON.stringify(TEMPLATE, null, 2))
  }, "New rule") : /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("h2", null, "Rule definition (JSON)"), /*#__PURE__*/React.createElement("textarea", {
    value: draft,
    onChange: e => setDraft(e.target.value),
    spellCheck: "false",
    "aria-label": "Rule JSON"
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      gap: 8,
      marginTop: 8
    }
  }, /*#__PURE__*/React.createElement("button", {
    className: "btn primary",
    onClick: save
  }, "Save rule"), /*#__PURE__*/React.createElement("button", {
    className: "btn",
    onClick: () => setDraft(null)
  }, "Cancel")))));
}

// ---------- investigate
function Investigate({
  ctx
}) {
  const {
      entity,
      params,
      go,
      addTerm
    } = ctx,
    [kind, setKind] = useState(entity ? entity.kind : "ip"),
    [val, setVal] = useState(entity ? entity.value : "");
  useEffect(() => {
    if (entity) {
      setKind(entity.kind);
      setVal(entity.value);
    }
  }, [entity]);
  const active = entity && entity.value;
  const {
    data,
    error,
    loading
  } = useData(active ? `/api/pivot/${entity.kind}/${encodeURIComponent(entity.value)}?` + qs({
    range: params.range,
    start: params.start,
    end: params.end
  }) : "/api/health", [entity, params.range, params.start, params.end, ctx.tick]);
  const d = active && data && data.value ? data : null;
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("h1", null, "Investigate"), /*#__PURE__*/React.createElement("p", {
    className: "lede"
  }, "Pivot on an address or account to see everything related to it. Click any IP or user elsewhere to land here."), /*#__PURE__*/React.createElement("form", {
    onSubmit: e => {
      e.preventDefault();
      val.trim() && go(kind, val.trim());
    },
    style: {
      display: "flex",
      gap: 8,
      marginBottom: 14
    }
  }, /*#__PURE__*/React.createElement("select", {
    value: kind,
    onChange: e => setKind(e.target.value),
    "aria-label": "Entity type"
  }, /*#__PURE__*/React.createElement("option", {
    value: "ip"
  }, "IP address"), /*#__PURE__*/React.createElement("option", {
    value: "user"
  }, "User")), /*#__PURE__*/React.createElement("input", {
    className: "search",
    value: val,
    onChange: e => setVal(e.target.value),
    placeholder: kind === "ip" ? "203.0.113.50" : "admin",
    "aria-label": "Entity"
  }), /*#__PURE__*/React.createElement("button", {
    className: "btn primary",
    type: "submit"
  }, "Investigate")), /*#__PURE__*/React.createElement(Err, {
    e: error
  }), active && loading && /*#__PURE__*/React.createElement("div", {
    className: "dim"
  }, "Loading…"), d && /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("h2", {
    style: {
      fontSize: 18
    }
  }, /*#__PURE__*/React.createElement("span", {
    className: "mono"
  }, d.value), d.geo && /*#__PURE__*/React.createElement("span", {
    className: "dim",
    style: {
      fontWeight: 400
    }
  }, " · ", d.geo.country)), /*#__PURE__*/React.createElement("p", {
    className: "lede"
  }, d.total.toLocaleString(), " events · first seen ", fmtTime(d.first_seen), " · last seen ", fmtTime(d.last_seen)), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      gap: 8,
      marginBottom: 6
    }
  }, /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: () => {
      addTerm((d.kind === "ip" ? "ip:" : "user:") + d.value);
      ctx.setView("events");
    }
  }, "Open in event search"), /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: () => download("csv", {
      ...params,
      [d.kind]: d.value
    })
  }, "Export CSV"), /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: () => download("json", {
      ...params,
      [d.kind]: d.value
    })
  }, "Export JSON")), /*#__PURE__*/React.createElement("div", {
    className: "sect grid3"
  }, /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("h2", null, "What it did"), Object.entries(d.by_type).map(([k, v]) => /*#__PURE__*/React.createElement("div", {
    className: "row",
    key: k
  }, /*#__PURE__*/React.createElement("span", null, k), /*#__PURE__*/React.createElement("span", {
    className: "dim"
  }, v)))), /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("h2", null, d.kind === "ip" ? "Accounts it touched" : "Addresses it came from"), Object.entries(d.kind === "ip" ? d.related_users : d.related_ips).map(([k, v]) => /*#__PURE__*/React.createElement("div", {
    className: "row",
    key: k
  }, /*#__PURE__*/React.createElement(Ent, {
    kind: d.kind === "ip" ? "user" : "ip",
    v: k,
    go: go
  }), /*#__PURE__*/React.createElement("span", {
    className: "dim"
  }, v)))), /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("h2", null, "Alerts"), !d.alerts.length && /*#__PURE__*/React.createElement("div", {
    className: "dim"
  }, "None."), d.alerts.map(a => /*#__PURE__*/React.createElement("div", {
    className: "row",
    key: a.id
  }, /*#__PURE__*/React.createElement("span", null, /*#__PURE__*/React.createElement(Sev, {
    v: a.severity
  }), " ", /*#__PURE__*/React.createElement("a", {
    href: "#",
    onClick: e => {
      e.preventDefault();
      ctx.openAlert(a.id);
    }
  }, a.rule_name)), /*#__PURE__*/React.createElement("span", {
    className: "dim"
  }, a.status))))), /*#__PURE__*/React.createElement("div", {
    className: "sect"
  }, /*#__PURE__*/React.createElement("h2", null, "Timeline of events"), /*#__PURE__*/React.createElement("div", {
    className: "scroll"
  }, /*#__PURE__*/React.createElement("table", null, /*#__PURE__*/React.createElement("tbody", null, d.events.map(e => /*#__PURE__*/React.createElement("tr", {
    key: e.id
  }, /*#__PURE__*/React.createElement("td", {
    className: "mono",
    style: {
      whiteSpace: "nowrap"
    }
  }, fmtTime(e.timestamp)), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Sev, {
    v: e.severity
  })), /*#__PURE__*/React.createElement("td", null, e.event_type), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Ent, {
    kind: "ip",
    v: e.source_ip,
    go: go
  })), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Ent, {
    kind: "ip",
    v: e.dest_ip,
    go: go
  })), /*#__PURE__*/React.createElement("td", null, /*#__PURE__*/React.createElement(Ent, {
    kind: "user",
    v: e.user,
    go: go
  })), /*#__PURE__*/React.createElement("td", null, e.message)))))))));
}

// ---------- shell
function Console({
  me,
  onLogout
}) {
  const [view, setView] = useState("overview"),
    [range, setRange] = useState("24h"),
    [cs, setCs] = useState(""),
    [ce, setCe] = useState("");
  const [q, setQ] = useState(""),
    [draft, setDraft] = useState(""),
    [minSev, setMinSev] = useState(""),
    [tick, setTick] = useState(0),
    [auto, setAuto] = useState(false);
  const [entity, setEntity] = useState(null),
    [focusAlert, setFocusAlert] = useState(null);
  useEffect(() => setDraft(q), [q]);
  useEffect(() => {
    if (!auto) return;
    const t = setInterval(() => setTick(x => x + 1), 15000);
    return () => clearInterval(t);
  }, [auto]);
  const params = useMemo(() => ({
    range: range === "custom" ? "" : range,
    start: range === "custom" && cs ? new Date(cs).toISOString() : "",
    end: range === "custom" && ce ? new Date(ce).toISOString() : "",
    q,
    min_severity: minSev
  }), [range, cs, ce, q, minSev]);
  const ctx = {
    params,
    tick,
    me,
    view,
    setView,
    entity,
    focusAlert,
    go: (kind, value) => {
      setEntity({
        kind,
        value
      });
      setView("investigate");
    },
    addTerm: t => setQ(p => p.split(/\s+/).includes(t) ? p : (p + " " + t).trim()),
    openAlert: id => {
      setFocusAlert(id);
      setView("alerts");
    },
    drill: (t, b) => {
      setRange("custom");
      const loc = s => {
        const d = new Date(s * 1000);
        d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
        return d.toISOString().slice(0, 16);
      };
      setCs(loc(t));
      setCe(loc(t + b));
    }
  };
  const nav = [["overview", "Overview"], ["events", "Events"], ["alerts", "Alerts"], ["rules", "Rules"], ["investigate", "Investigate"]];
  const body = {
    overview: Overview,
    events: Events,
    alerts: Alerts,
    rules: Rules,
    investigate: Investigate
  }[view];
  const Body = body;
  return /*#__PURE__*/React.createElement("div", {
    className: "shell"
  }, /*#__PURE__*/React.createElement("nav", {
    className: "rail",
    "aria-label": "Main"
  }, /*#__PURE__*/React.createElement("div", {
    className: "brand"
  }, "Mini SIEM"), nav.map(([k, l]) => /*#__PURE__*/React.createElement("button", {
    key: k,
    className: "nav",
    "aria-current": view === k ? "page" : undefined,
    onClick: () => {
      if (k !== "alerts") setFocusAlert(null);
      setView(k);
    }
  }, l)), /*#__PURE__*/React.createElement("div", {
    className: "who"
  }, me.username, " · ", me.role, /*#__PURE__*/React.createElement("br", null), /*#__PURE__*/React.createElement("a", {
    href: "#",
    onClick: e => {
      e.preventDefault();
      onLogout();
    }
  }, "Sign out"))), /*#__PURE__*/React.createElement("main", null, /*#__PURE__*/React.createElement("div", {
    className: "bar"
  }, /*#__PURE__*/React.createElement("div", {
    className: "seg",
    role: "group",
    "aria-label": "Time range"
  }, ["1h", "24h", "7d", "30d", "custom"].map(r => /*#__PURE__*/React.createElement("button", {
    key: r,
    "aria-pressed": range === r,
    onClick: () => setRange(r)
  }, r))), range === "custom" && /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("input", {
    type: "datetime-local",
    value: cs,
    onChange: e => setCs(e.target.value),
    "aria-label": "Start"
  }), /*#__PURE__*/React.createElement("input", {
    type: "datetime-local",
    value: ce,
    onChange: e => setCe(e.target.value),
    "aria-label": "End"
  })), /*#__PURE__*/React.createElement("form", {
    style: {
      display: "contents"
    },
    onSubmit: e => {
      e.preventDefault();
      setQ(draft.trim());
    }
  }, /*#__PURE__*/React.createElement("input", {
    className: "search",
    value: draft,
    onChange: e => setDraft(e.target.value),
    placeholder: "Search events, e.g. user:root type:failed_login sev>=medium",
    "aria-label": "Search"
  })), /*#__PURE__*/React.createElement("select", {
    value: minSev,
    onChange: e => setMinSev(e.target.value),
    "aria-label": "Minimum severity"
  }, /*#__PURE__*/React.createElement("option", {
    value: ""
  }, "All severities"), SEVS.slice(1).map(s => /*#__PURE__*/React.createElement("option", {
    key: s,
    value: s
  }, s, " and above"))), q && /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: () => setQ("")
  }, "Clear search"), /*#__PURE__*/React.createElement("button", {
    className: "btn sm",
    onClick: () => setTick(tick + 1)
  }, "Refresh"), /*#__PURE__*/React.createElement("label", {
    className: "dim"
  }, /*#__PURE__*/React.createElement("input", {
    type: "checkbox",
    checked: auto,
    onChange: e => setAuto(e.target.checked)
  }), " Auto-refresh")), /*#__PURE__*/React.createElement(Body, {
    ctx: ctx
  })));
}
function App() {
  const [token, setToken] = useState(TOKEN),
    [me, setMe] = useState(JSON.parse(sessionStorage.getItem("siem_me") || "null"));
  useEffect(() => {
    const f = () => {
      setToken("");
      setMe(null);
    };
    window.addEventListener("siem-logout", f);
    return () => window.removeEventListener("siem-logout", f);
  }, []);
  if (!token || !me) return /*#__PURE__*/React.createElement(Login, {
    onLogin: (t, m) => {
      TOKEN = t;
      sessionStorage.setItem("siem_token", t);
      sessionStorage.setItem("siem_me", JSON.stringify(m));
      setToken(t);
      setMe(m);
    }
  });
  return /*#__PURE__*/React.createElement(Console, {
    me: me,
    onLogout: () => {
      TOKEN = "";
      sessionStorage.clear();
      setToken("");
      setMe(null);
    }
  });
}
ReactDOM.createRoot(document.getElementById("root")).render(/*#__PURE__*/React.createElement(App, null));
