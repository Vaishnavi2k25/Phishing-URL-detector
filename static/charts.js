// Small SVG charts drawn from real scan data. No external libraries.
window.charts = (() => {
  const LEVELS = ["low", "medium", "high", "critical"];
  const NAMES = ["Low", "Medium", "High", "Critical"];
  const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

  function node(tag, attrs = {}, text) {
    const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function html(tag, text, className) {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = text;
    if (className) n.className = className;
    return n;
  }
  function svg(width, height, label) {
    return node("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": label });
  }
  const put = (id, ...nodes) => document.getElementById(id).replaceChildren(...nodes);
  const total = (row) => LEVELS.reduce((sum, key) => sum + row[key], 0);
  const legend = (counts) => {
    const list = html("p", undefined, "legend");
    LEVELS.forEach((key, i) => list.append(html("span", `${NAMES[i]}${counts ? " " + counts[key] : ""}`, key)));
    return list;
  };

  function axes(chart, width, height, max) {
    for (let i = 0; i <= 4; i++) {
      const y = height - 24 - (i / 4) * (height - 36);
      chart.append(node("line", { x1: 30, x2: width - 6, y1: y, y2: y, class: "gridline" }),
                   node("text", { x: 24, y: y + 3, "text-anchor": "end" }, Math.round((max * i) / 4)));
    }
  }
  const niceMax = (values) => Math.max(4, Math.ceil(Math.max(0, ...values) / 4) * 4);

  function bars(id, rows, label) {
    const W = id === "bars" ? 1000 : 600, H = id === "bars" ? 260 : 220, max = niceMax(rows.map(total));
    const chart = svg(W, H, id + " stacked bar chart");
    axes(chart, W, H, max);
    const slot = (W - 40) / rows.length;
    rows.forEach((row, i) => {
      let y = H - 24;
      LEVELS.forEach((key) => {
        const size = (row[key] / max) * (H - 36);
        y -= size;
        const rect = node("rect", { x: 34 + i * slot, y, width: slot * 0.65, height: size, class: "fill-" + key });
        rect.append(node("title", {}, `${row.label}: ${row[key]} ${key}`));
        chart.append(rect);
      });
      if (rows.length <= 10 || i % 5 === 0)
        chart.append(node("text", { x: 34 + i * slot, y: H - 8 }, label(row.label)));
    });
    put(id, chart, legend());
  }

  function timeline(rows) {
    const W = 1000, H = 260, max = niceMax(rows.map(total));
    const chart = svg(W, H, "Scans per day: all scans and high or critical scans");
    axes(chart, W, H, max);
    const x = (i) => 34 + (i * (W - 50)) / (rows.length - 1);
    const y = (v) => H - 24 - (v / max) * (H - 36);
    for (const [name, value] of [["all", total], ["bad", (r) => r.high + r.critical]]) {
      const line = rows.map((r, i) => `${x(i)},${y(value(r))}`).join(" ");
      chart.append(node("polygon", { points: `${x(0)},${y(0)} ${line} ${x(rows.length - 1)},${y(0)}`, class: "area " + name }),
                   node("polyline", { points: line, class: "line " + name }));
      rows.forEach((r, i) => {
        const dot = node("circle", { cx: x(i), cy: y(value(r)), r: 3, class: "dot " + name });
        dot.append(node("title", {}, `${r.label}: ${value(r)}`));
        chart.append(dot);
      });
    }
    rows.forEach((r, i) => {
      if (rows.length <= 10 || i % 5 === 0)
        chart.append(node("text", { x: x(i), y: H - 8, "text-anchor": "middle" }, r.label.slice(5)));
    });
    const key = html("p", undefined, "legend");
    key.append(html("span", "All scans", "low"), html("span", "High and critical", "critical"));
    put("timeline", chart, key);
  }

  function pie(stats) {
    const chart = svg(42, 42, "Share of scans by risk level");
    chart.append(node("circle", { cx: 21, cy: 21, r: 15.915, class: "track" }));
    let used = 0;
    for (const key of LEVELS) {
      const share = stats.total ? (stats[key] / stats.total) * 100 : 0;
      chart.append(node("circle", { cx: 21, cy: 21, r: 15.915, class: "slice stroke-" + key,
        "stroke-dasharray": `${share} ${100 - share}`, "stroke-dashoffset": 25 - used }));
      used += share;
    }
    chart.classList.add("round");
    put("pie", chart, legend(stats));
  }

  function gauge(value) {
    const chart = svg(120, 78, value === null ? "No scans yet" : `Average risk score ${value}`);
    const arc = "M12 62 A48 48 0 0 1 108 62";
    const level = value === null || value < 25 ? "low" : value < 50 ? "medium" : value < 75 ? "high" : "critical";
    chart.append(node("path", { d: arc, class: "track", pathLength: 100 }),
                 node("path", { d: arc, class: "meter stroke-" + level, pathLength: 100,
                   "stroke-dasharray": `${value || 0} 100` }));
    if (value !== null) {
      const angle = Math.PI * (1 - value / 100);
      chart.append(node("line", { x1: 60, y1: 62, x2: 60 + 38 * Math.cos(angle), y2: 62 - 38 * Math.sin(angle), class: "needle" }));
    }
    chart.append(node("circle", { cx: 60, cy: 62, r: 4, class: "hub" }),
                 node("text", { x: 60, y: 76, "text-anchor": "middle" }, value === null ? "No scans yet" : value + " / 100"));
    put("gauge", chart);
  }

  function heat(grid) {
    const W = 600, H = 190, max = Math.max(1, ...grid.flat());
    const chart = svg(W, H, "Number of scans by weekday and time of day");
    grid.forEach((row, d) => {
      chart.append(node("text", { x: 0, y: d * 24 + 15 }, DAYS[d]));
      row.forEach((count, block) => {
        const cell = node("rect", { x: 36 + block * 94, y: d * 24, width: 90, height: 21, rx: 3,
          class: "heat", "fill-opacity": count ? 0.25 + (0.75 * count) / max : 0.07 });
        cell.append(node("title", {}, `${DAYS[d]} ${block * 4}:00-${block * 4 + 4}:00: ${count}`));
        chart.append(cell);
      });
    });
    for (let b = 0; b < 6; b++) chart.append(node("text", { x: 36 + b * 94, y: H - 6 }, `${b * 4}:00`));
    put("heat", chart);
  }

  function top(items) {
    if (!items.length) return put("top", html("p", "No indicators yet.", "note"));
    put("top", ...items.map(([name, count]) => {
      const row = html("div", undefined, "rank");
      const bar = document.createElement("progress");
      bar.max = items[0][1];
      bar.value = count;
      row.append(html("span", name), html("b", count), bar);
      return row;
    }));
  }

  function threats(list) {
    if (!list.length) return put("threats", html("p", "No high or critical scans yet.", "note"));
    put("threats", ...list.map((s) => {
      const row = html("div", undefined, "threat");
      const text = html("div");
      text.append(html("strong", s.url), html("small", `${s.findings[0] || ""} \u2022 ${new Date(s.created_at).toLocaleString()}`));
      row.append(text, html("span", s.verdict.replace(" risk", ""), "tag " + s.level));
      return row;
    }));
  }

  return {
    render(stats, data, recent) {
      timeline(data.daily);
      bars("bars", data.daily, (d) => d.slice(5));
      bars("monthly", data.monthly, (m) => m.slice(5) + "/" + m.slice(2, 4));
      pie(stats);
      gauge(data.average);
      heat(data.heatmap);
      top(data.indicators);
      threats(recent);
    },
  };
})();
