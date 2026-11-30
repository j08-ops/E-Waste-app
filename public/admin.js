document.addEventListener("DOMContentLoaded", async function () {
  const app = window.EwasteApp;
  const alertEl = document.getElementById("page-alert");

  const me = await app.requireRole("admin");
  if (!me) return;
  document.getElementById("nav-user").textContent = me.user.name;

  async function loadAll() {
    const [ov, usersData, ratesData, pickupsData, auditData] = await Promise.all([
      app.api("/api/admin/overview", { method: "GET" }),
      app.api("/api/admin/users", { method: "GET" }),
      app.api("/api/rates", { method: "GET" }),
      app.api("/api/admin/pickups", { method: "GET" }),
      app.api("/api/admin/audit", { method: "GET" })
    ]);

    document.getElementById("stats-row").innerHTML = [
      ["Households", ov.total_users],
      ["Collectors", ov.total_collectors],
      ["Total Pickups", ov.total_pickups],
      ["Active Pickups", ov.active_pickups],
      ["Paid/Done", ov.completed_pickups],
      ["Settled Volume", app.formatPaise(ov.settled_paise)]
    ].map(function (s) {
      return '<div class="stat-card"><div class="stat-label">' + s[0] + '</div><div class="stat-value">' + s[1] + "</div></div>";
    }).join("");

    const usersTbody = document.getElementById("users-tbody");
    usersTbody.innerHTML = (usersData.users || []).map(function (u) {
      const chip = u.verified
        ? '<span class="chip chip-ok">Verified</span>'
        : '<span class="chip chip-warn">Unverified</span>';
      const btn = u.role !== "admin"
        ? '<button class="btn btn-sm" data-verify-id="' + u.id + '" data-next="' + (!u.verified) + '">' +
            (u.verified ? "Unverify" : "Verify") + "</button>"
        : '<span class="muted">-</span>';
      return "<tr>" +
        "<td>#" + u.id + "</td>" +
        "<td>" + app.escapeHtml(u.name) + "</td>" +
        "<td>" + app.escapeHtml(u.email) + "</td>" +
        "<td>" + app.escapeHtml(u.role) + "</td>" +
        "<td>" + chip + "</td>" +
        "<td>" + app.formatPaise(u.balance_paise) + "</td>" +
        "<td>" + btn + "</td>" +
        "</tr>";
    }).join("");

    document.getElementById("rates-tbody").innerHTML = (ratesData.rates || []).map(function (r) {
      return '<tr data-rate-cat="' + app.escapeHtml(r.category) + '">' +
        "<td><strong>" + app.escapeHtml(r.category) + "</strong></td>" +
        '<td><input type="number" step="1" min="1" class="rate-kg" value="' + (r.rate_per_kg_paise / 100) + '"></td>' +
        '<td><input type="number" step="1" min="0" class="rate-min" value="' + (r.min_payout_paise / 100) + '"></td>' +
        '<td><input type="number" step="1" min="1" class="rate-max" value="' + (r.max_payout_paise / 100) + '"></td>' +
        '<td><button class="btn btn-primary btn-sm" data-save-rate type="button">Save</button></td>' +
        "</tr>";
    }).join("");

    document.getElementById("pickups-tbody").innerHTML = (pickupsData.pickups || []).map(function (p) {
      return "<tr>" +
        "<td>#" + p.id + "</td>" +
        "<td>" + app.escapeHtml(p.category) + "</td>" +
        "<td>" + app.escapeHtml(p.household_name) + "</td>" +
        "<td>" + (p.collector_name ? app.escapeHtml(p.collector_name) : '<span class="muted">-</span>') + "</td>" +
        "<td>" + (p.quoted_amount_paise ? app.formatPaise(p.quoted_amount_paise) : "-") + "</td>" +
        "<td>" + app.statusChip(p.status) + "</td>" +
        "</tr>";
    }).join("");

    document.getElementById("audit-tbody").innerHTML = (auditData.audit || []).map(function (a) {
      const trans = (a.from_status || a.to_status)
        ? app.escapeHtml(a.from_status) + " -> " + app.escapeHtml(a.to_status)
        : "-";
      return "<tr>" +
        "<td class=\"muted\">" + app.escapeHtml(app.formatDate(a.timestamp)) + "</td>" +
        "<td>" + (a.user_id || "-") + "</td>" +
        "<td><strong>" + app.escapeHtml(a.action) + "</strong></td>" +
        "<td>" + app.escapeHtml(a.entity_type) + " #" + a.entity_id + "</td>" +
        "<td>" + trans + "</td>" +
        "<td class=\"muted\">" + app.escapeHtml(a.ip) + "</td>" +
        "</tr>";
    }).join("");
  }

  document.getElementById("logout-btn").addEventListener("click", app.logout);
  document.getElementById("refresh-btn").addEventListener("click", loadAll);

  document.getElementById("users-tbody").addEventListener("click", async function (e) {
    const btn = e.target.closest("button[data-verify-id]");
    if (!btn) return;
    app.hideNotice(alertEl);
    const id = btn.getAttribute("data-verify-id");
    const next = btn.getAttribute("data-next") === "true";
    try {
      await app.api("/api/admin/users/" + id + "/verify", {
        method: "POST",
        body: JSON.stringify({ verified: next })
      });
      app.showNotice(alertEl, "Updated verification status for user #" + id, "ok");
      await loadAll();
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  document.getElementById("rates-tbody").addEventListener("click", async function (e) {
    const btn = e.target.closest("button[data-save-rate]");
    if (!btn) return;
    const row = btn.closest("tr[data-rate-cat]");
    if (!row) return;
    app.hideNotice(alertEl);
    const cat = row.getAttribute("data-rate-cat");
    const rateRs = parseFloat(row.querySelector(".rate-kg").value);
    const minRs = parseFloat(row.querySelector(".rate-min").value);
    const maxRs = parseFloat(row.querySelector(".rate-max").value);
    try {
      await app.api("/api/admin/rates", {
        method: "POST",
        body: JSON.stringify({
          category: cat,
          rate_per_kg_paise: Math.round(rateRs * 100),
          min_payout_paise: Math.round(minRs * 100),
          max_payout_paise: Math.round(maxRs * 100)
        })
      });
      app.showNotice(alertEl, "Saved buyback rate for " + cat, "ok");
      await loadAll();
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  app.bindPasswordChange("password-form", alertEl);

  await loadAll();
});
