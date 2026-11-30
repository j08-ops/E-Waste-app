document.addEventListener("DOMContentLoaded", async function () {
  const app = window.EwasteApp;
  const alertEl = document.getElementById("page-alert");
  const verifyBanner = document.getElementById("verify-banner");
  const openFeedEl = document.getElementById("open-feed");
  const myJobsEl = document.getElementById("my-jobs");

  const me = await app.requireRole("collector");
  if (!me) return;

  function renderProfile(data) {
    document.getElementById("nav-user").textContent =
      data.user.name + " (" + Number(data.user.rating).toFixed(1) + "★)";
    const badge = document.getElementById("nav-verified");
    if (data.user.verified) {
      badge.textContent = "Verified";
      badge.className = "chip chip-ok";
      verifyBanner.classList.add("hidden");
    } else {
      badge.textContent = "Unverified";
      badge.className = "chip chip-warn";
      verifyBanner.classList.remove("hidden");
      const demo = sessionStorage.getItem("ewaste_demo_code");
      document.getElementById("demo-code-hint").textContent = demo
        ? " (Demo verification code: " + demo + ")"
        : " (Check server logs for your 6-digit demo code)";
    }
    if (data.wallet) {
      document.getElementById("nav-balance").textContent = app.formatPaise(data.wallet.balance_paise);
    }
  }

  renderProfile(me);

  async function loadWallet() {
    const w = await app.api("/api/wallet", { method: "GET" });
    document.getElementById("wallet-bal").textContent = app.formatPaise(w.balance_paise);
    document.getElementById("nav-balance").textContent = app.formatPaise(w.balance_paise);

    const tbody = document.getElementById("tx-tbody");
    if (!w.transactions || w.transactions.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" class="muted">No transactions yet</td></tr>';
      return;
    }
    tbody.innerHTML = w.transactions.map(function (tx) {
      const sign = tx.type === "topup" ? "+" : "-";
      return "<tr>" +
        "<td>" + app.escapeHtml(tx.type) + "</td>" +
        "<td><strong>" + sign + app.formatPaise(tx.amount_paise) + "</strong></td>" +
        "<td class=\"muted\">" + (tx.pickup_id ? "Pickup #" + tx.pickup_id : app.escapeHtml(tx.payout_destination)) + "</td>" +
        "<td class=\"muted\">" + app.escapeHtml(app.formatDate(tx.created_at)) + "</td>" +
        "</tr>";
    }).join("");
  }

  async function loadOpenFeed() {
    const data = await app.api("/api/pickups?feed=open", { method: "GET" });
    const list = data.pickups || [];
    if (list.length === 0) {
      openFeedEl.innerHTML = '<p class="muted">No open pickup requests right now.</p>';
      return;
    }
    openFeedEl.innerHTML = list.map(function (p) {
      return '<div class="pickup-item">' +
        '<div class="pickup-head">' +
          "<strong>#" + p.id + " &middot; " + app.escapeHtml(p.category) + " (" + p.estimated_weight_kg + " kg est.)</strong>" +
          app.statusChip(p.status) +
        "</div>" +
        '<div class="pickup-meta">' +
          "<span>Household: " + app.escapeHtml(p.household_name) + "</span>" +
          "<span>Address: " + app.escapeHtml(p.pickup_address) + "</span>" +
          "<span>Coords: " + p.pickup_lat.toFixed(4) + ", " + p.pickup_lon.toFixed(4) + "</span>" +
        "</div>" +
        (p.notes ? '<div class="muted">Notes: ' + app.escapeHtml(p.notes) + "</div>" : "") +
        '<div class="pickup-actions">' +
          '<button class="btn btn-primary btn-sm" data-act="accept" data-id="' + p.id + '">Accept Job</button>' +
        "</div>" +
      "</div>";
    }).join("");
  }

  async function loadMyJobs() {
    const data = await app.api("/api/pickups", { method: "GET" });
    const list = data.pickups || [];
    if (list.length === 0) {
      myJobsEl.innerHTML = '<p class="muted">You have not accepted any pickups yet.</p>';
      return;
    }
    myJobsEl.innerHTML = list.map(function (p) {
      let actions = "";
      if (p.status === "accepted") {
        actions = '<button class="btn btn-primary btn-sm" data-act="arrive" data-id="' + p.id + '">Mark Arrived</button>' +
          '<button class="btn btn-sm" data-act="release" data-id="' + p.id + '">Release Job</button>';
      } else if (p.status === "arrived") {
        actions = '<form class="inline-form" data-quote-id="' + p.id + '">' +
          '<input type="number" step="0.1" min="0.1" max="1000" value="' + p.estimated_weight_kg + '" class="q-weight" placeholder="Actual kg" required>' +
          '<input type="number" step="1" min="1" class="q-rupees" placeholder="Custom Rs (opt)">' +
          '<button class="btn btn-primary btn-sm" type="submit">Send Quote</button>' +
          "</form>";
      } else if (p.status === "quoted") {
        actions = '<span class="muted">Quote sent (' + app.formatPaise(p.quoted_amount_paise) + '). Waiting for household approval...</span>';
      } else if (p.status === "paid") {
        actions = '<button class="btn btn-primary btn-sm" data-act="complete" data-id="' + p.id + '">Mark Handover Complete</button>';
      }

      return '<div class="pickup-item">' +
        '<div class="pickup-head">' +
          "<strong>#" + p.id + " &middot; " + app.escapeHtml(p.category) + "</strong>" +
          app.statusChip(p.status) +
        "</div>" +
        '<div class="pickup-meta">' +
          "<span>Household: " + app.escapeHtml(p.household_name) + " (" + app.escapeHtml(p.household_phone) + ")</span>" +
          "<span>Address: " + app.escapeHtml(p.pickup_address) + "</span>" +
          (p.quoted_amount_paise > 0 ? "<span>Quote: <strong>" + app.formatPaise(p.quoted_amount_paise) + "</strong> (" + p.actual_weight_kg + " kg)</span>" : "") +
        "</div>" +
        (actions ? '<div class="pickup-actions">' + actions + "</div>" : "") +
      "</div>";
    }).join("");
  }

  async function refreshAll() {
    await Promise.all([loadOpenFeed(), loadMyJobs(), loadWallet()]);
  }

  document.getElementById("logout-btn").addEventListener("click", app.logout);
  document.getElementById("refresh-open-btn").addEventListener("click", loadOpenFeed);
  document.getElementById("refresh-jobs-btn").addEventListener("click", loadMyJobs);

  document.getElementById("verify-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    app.hideNotice(alertEl);
    try {
      await app.api("/api/verify", {
        method: "POST",
        body: JSON.stringify({ code: document.getElementById("verify-code").value.trim() })
      });
      sessionStorage.removeItem("ewaste_demo_code");
      const freshMe = await app.api("/api/me", { method: "GET" });
      renderProfile(freshMe);
      app.showNotice(alertEl, "Collector account verified.", "ok");
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  document.getElementById("resend-verify-btn").addEventListener("click", async function () {
    app.hideNotice(alertEl);
    try {
      const res = await app.api("/api/verify/resend", { method: "POST", body: "{}" });
      if (res.demo_verify_code) {
        sessionStorage.setItem("ewaste_demo_code", res.demo_verify_code);
      }
      const freshMe = await app.api("/api/me", { method: "GET" });
      renderProfile(freshMe);
      app.showNotice(alertEl, "New verification code issued.", "ok");
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  document.getElementById("topup-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    app.hideNotice(alertEl);
    const rs = parseFloat(document.getElementById("topup-rupees").value);
    try {
      await app.api("/api/wallet/topup", {
        method: "POST",
        body: JSON.stringify({ amount_paise: Math.round(rs * 100) })
      });
      app.showNotice(alertEl, "Wallet topped up.", "ok");
      await loadWallet();
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  openFeedEl.addEventListener("click", async function (e) {
    const btn = e.target.closest("button[data-act='accept']");
    if (!btn) return;
    const id = btn.getAttribute("data-id");
    app.hideNotice(alertEl);
    try {
      await app.api("/api/pickups/" + id + "/accept", { method: "POST", body: "{}" });
      app.showNotice(alertEl, "Job #" + id + " accepted.", "ok");
      await refreshAll();
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  myJobsEl.addEventListener("click", async function (e) {
    const btn = e.target.closest("button[data-act]");
    if (!btn) return;
    const act = btn.getAttribute("data-act");
    const id = btn.getAttribute("data-id");
    app.hideNotice(alertEl);
    try {
      if (act === "arrive") {
        await app.api("/api/pickups/" + id + "/arrive", { method: "POST", body: "{}" });
        app.showNotice(alertEl, "Marked arrived at household.", "ok");
      } else if (act === "release") {
        await app.api("/api/pickups/" + id + "/cancel", { method: "POST", body: "{}" });
        app.showNotice(alertEl, "Job released back to open feed.", "ok");
      } else if (act === "complete") {
        await app.api("/api/pickups/" + id + "/complete", { method: "POST", body: "{}" });
        app.showNotice(alertEl, "Pickup #" + id + " completed.", "ok");
      }
      await refreshAll();
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  myJobsEl.addEventListener("submit", async function (e) {
    const form = e.target.closest("form[data-quote-id]");
    if (!form) return;
    e.preventDefault();
    app.hideNotice(alertEl);
    const id = form.getAttribute("data-quote-id");
    const weight = parseFloat(form.querySelector(".q-weight").value);
    const customRsRaw = form.querySelector(".q-rupees").value.trim();
    const payload = { actual_weight_kg: weight };
    if (customRsRaw !== "") {
      payload.quoted_amount_paise = Math.round(parseFloat(customRsRaw) * 100);
    }
    try {
      await app.api("/api/pickups/" + id + "/quote", {
        method: "POST",
        body: JSON.stringify(payload)
      });
      app.showNotice(alertEl, "Quote sent to household for approval.", "ok");
      await refreshAll();
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  app.bindPasswordChange("password-form", alertEl);

  await refreshAll();
  setInterval(refreshAll, 15000);
});
