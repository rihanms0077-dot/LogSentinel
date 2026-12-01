/* Draws the dashboard charts. Chart.js is bundled locally (static/vendor). */
(function () {
  var holder = document.getElementById("chart-data");
  if (!holder || typeof Chart === "undefined") { return; }

  var charts = [];

  function css(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  // Break a long label into short lines so it is not cut off.
  function wrap(text, width) {
    var words = String(text).split(" "), lines = [], line = "";
    words.forEach(function (w) {
      if ((line + " " + w).trim().length > width && line) { lines.push(line); line = w; }
      else { line = (line + " " + w).trim(); }
    });
    if (line) { lines.push(line); }
    return lines;
  }

  function levelColor(level) {
    return level === "High" ? css("--high") : level === "Medium" ? css("--medium") : css("--low");
  }

  function build(data) {
    charts.forEach(function (c) { c.destroy(); });
    charts = [];

    var text = css("--text"), muted = css("--muted"), line = css("--line");
    Chart.defaults.color = muted;
    Chart.defaults.borderColor = line;
    Chart.defaults.font.family = "system-ui, Segoe UI, Roboto, sans-serif";
    var common = { responsive: true, maintainAspectRatio: false };
    var legendSide = window.innerWidth < 600 ? "bottom" : "right";

    // 1. Timeline
    var labels = data.timeline.map(function (b) { return b.label.slice(5); });
    charts.push(new Chart(document.getElementById("chart-timeline"), {
      type: "bar",
      data: {
        labels: labels,
        datasets: [
          { label: "All requests", data: data.timeline.map(function (b) { return b.requests; }),
            backgroundColor: css("--accent"), borderRadius: 3, order: 2 },
          { label: "Attack requests", data: data.timeline.map(function (b) { return b.attacks; }),
            backgroundColor: css("--high"), borderRadius: 3, order: 1 }
        ]
      },
      options: Object.assign({}, common, {
        plugins: { legend: { labels: { color: text } } },
        scales: { x: { ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 12 } },
                  y: { beginAtZero: true, title: { display: true, text: "requests" } } }
      })
    }));

    // 2. Attack types (click to jump to the fix)
    charts.push(new Chart(document.getElementById("chart-attacks"), {
      type: "bar",
      data: {
        labels: data.attack_summary.map(function (a) { return wrap(a.name, 24); }),
        datasets: [{ label: "Requests", data: data.attack_summary.map(function (a) { return a.hits; }),
                     backgroundColor: css("--high"), borderRadius: 3 }]
      },
      options: Object.assign({}, common, {
        indexAxis: "y",
        plugins: { legend: { display: false } },
        scales: { x: { beginAtZero: true } },
        onClick: function (evt, elements) {
          if (!elements.length) { return; }
          var item = data.attack_summary[elements[0].index];
          var box = document.getElementById("fix-" + elements[0].index);
          if (box) { box.open = true; box.scrollIntoView({ behavior: "smooth", block: "center" }); }
        },
        onHover: function (evt, elements) {
          evt.native.target.style.cursor = elements.length ? "pointer" : "default";
        }
      })
    }));

    // 3. Riskiest IPs
    charts.push(new Chart(document.getElementById("chart-ips"), {
      type: "bar",
      data: {
        labels: data.top_ips.map(function (r) { return r.ip; }),
        datasets: [{ label: "Risk score", data: data.top_ips.map(function (r) { return r.score; }),
                     backgroundColor: data.top_ips.map(function (r) { return levelColor(r.level); }),
                     borderRadius: 3 }]
      },
      options: Object.assign({}, common, {
        indexAxis: "y",
        plugins: { legend: { display: false } },
        scales: { x: { beginAtZero: true, max: 100 } }
      })
    }));

    // 4. Status codes
    var statusKeys = Object.keys(data.status_counts);
    var statusColors = { "2xx": css("--low"), "3xx": css("--accent"), "4xx": css("--medium"), "5xx": css("--high") };
    charts.push(new Chart(document.getElementById("chart-status"), {
      type: "doughnut",
      data: {
        labels: statusKeys,
        datasets: [{ data: statusKeys.map(function (k) { return data.status_counts[k]; }),
                     backgroundColor: statusKeys.map(function (k) { return statusColors[k] || muted; }),
                     borderColor: css("--card"), borderWidth: 2 }]
      },
      options: Object.assign({}, common, { plugins: { legend: { position: legendSide, labels: { color: text } } } })
    }));

    // 5. Risk levels
    charts.push(new Chart(document.getElementById("chart-levels"), {
      type: "doughnut",
      data: {
        labels: ["High", "Medium", "Low"],
        datasets: [{ data: [data.levels.High, data.levels.Medium, data.levels.Low],
                     backgroundColor: [css("--high"), css("--medium"), css("--low")],
                     borderColor: css("--card"), borderWidth: 2 }]
      },
      options: Object.assign({}, common, { plugins: { legend: { position: legendSide, labels: { color: text } } } })
    }));
  }

  fetch(holder.getAttribute("data-url"), { credentials: "same-origin" })
    .then(function (r) { if (!r.ok) { throw new Error("HTTP " + r.status); } return r.json(); })
    .then(function (data) {
      build(data);
      // Redraw with the right colours if the computer switches dark/light.
      document.addEventListener("themechange", function () { build(data); });
      if (window.matchMedia) {
        window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () { build(data); });
      }
    })
    .catch(function () {
      holder.textContent = "The charts could not be loaded. Reload the page to try again.";
      holder.className = "flash error";
    });
})();
