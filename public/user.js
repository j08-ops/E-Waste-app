document.addEventListener("DOMContentLoaded", async function () {
  const app = window.EwasteApp;
  const alertEl = document.getElementById("page-alert");
  const verifyBanner = document.getElementById("verify-banner");
  const pickupsList = document.getElementById("pickups-list");
  let rates = [];

  const me = await app.requireRole("user");
  if (!me) return;

  function renderProfile(data) {
    document.getElementById("nav-user").textContent = data.user.name;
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
    if (data.user.address && !document.getElementById("pickup-address").value) {
      document.getElementById("pickup-address").value = data.user.address;
    }
    if (data.wallet) {
      document.getElementById("nav-balance").textContent = app.formatPaise(data.wallet.balance_paise);
    }
  }

  renderProfile(me);

  function updateEstPreview() {
    const cat = document.getElementById("pickup-category").value;
    const kg = parseFloat(document.getElementById("pickup-weight").value || "0");
    const rate = rates.find(function (r) { return r.category === cat; });
    const box = document.getElementById("est-preview");
    if (!rate || kg <= 0) {
      box.textContent = "Enter weight to see estimated payout.";
      return;
    }
    const raw = Math.round(kg * rate.rate_per_kg_paise);
    const clamped = Math.max(rate.min_payout_paise, Math.min(rate.max_payout_paise, raw));
    box.textContent = "Estimated payout: " + app.formatPaise(clamped) +
      " (" + app.formatPaise(rate.rate_per_kg_paise) + "/kg, bounds " +
      app.formatPaise(rate.min_payout_paise) + " - " + app.formatPaise(rate.max_payout_paise) + ")";
  }

  async function loadRates() {
    const data = await app.api("/api/rates", { method: "GET" });
    rates = data.rates || [];
    const sel = document.getElementById("pickup-category");
    sel.innerHTML = rates.map(function (r) {
      return '<option value="' + app.escapeHtml(r.category) + '">' + app.escapeHtml(r.category) + "</option>";
    }).join("");
    updateEstPreview();
  }

  async function loadWallet() {
    const w = await app.api("/api/wallet", { method: "GET" });
    document.getElementById("wallet-bal").textContent = app.formatPaise(w.balance_paise);
    document.getElementById("nav-balance").textContent = app.formatPaise(w.balance_paise);

    const nowSec = Math.floor(Date.now() / 1000);
    const holdEl = document.getElementById("wallet-hold");
    if (w.hold_until > nowSec) {
      const mins = Math.ceil((w.hold_until - nowSec) / 60);
      holdEl.textContent = "Safety cooldown active: withdrawals unlock in ~" + mins + " min.";
    } else {
      holdEl.textContent = "Available for withdrawal to UPI/bank.";
    }

    const tbody = document.getElementById("tx-tbody");
    if (!w.transactions || w.transactions.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" class="muted">No transactions yet</td></tr>';
      return;
    }
    tbody.innerHTML = w.transactions.map(function (tx) {
      const sign = tx.type === "withdrawal" ? "-" : "+";
      return "<tr>" +
        "<td>" + app.escapeHtml(tx.type) + "</td>" +
        "<td><strong>" + sign + app.formatPaise(tx.amount_paise) + "</strong></td>" +
        "<td class=\"muted\">" + (tx.pickup_id ? "Pickup #" + tx.pickup_id : app.escapeHtml(tx.payout_destination)) + "</td>" +
        "<td class=\"muted\">" + app.escapeHtml(app.formatDate(tx.created_at)) + "</td>" +
        "</tr>";
    }).join("");
  }

  async function loadPickups() {
    const data = await app.api("/api/pickups", { method: "GET" });
    const list = data.pickups || [];
    if (list.length === 0) {
      pickupsList.innerHTML = '<p class="muted">No pickup requests yet. Create your first request above.</p>';
      return;
    }
    pickupsList.innerHTML = list.map(function (p) {
      let actions = "";
      if (p.status === "quoted") {
        actions = '<button class="btn btn-primary btn-sm" data-act="settle" data-id="' + p.id + '">Approve Quote &amp; Receive ' + app.formatPaise(p.quoted_amount_paise) + "</button>" +
          '<button class="btn btn-sm btn-danger" data-act="reject" data-id="' + p.id + '">Reject Quote</button>';
      } else if (p.status === "requested" || p.status === "accepted" || p.status === "arrived") {
        actions = '<button class="btn btn-sm btn-danger" data-act="cancel" data-id="' + p.id + '">Cancel</button>';
      } else if ((p.status === "paid" || p.status === "completed") && p.collector_rating === null) {
        actions = '<span class="muted">Rate collector:</span> ' +
          [1, 2, 3, 4, 5].map(function (n) {
            return '<button class="btn btn-sm" data-act="rate" data-id="' + p.id + '" data-rating="' + n + '">' + n + "★</button>";
          }).join("");
      } else if (p.collector_rating !== null) {
        actions = '<span class="muted">Rated ' + p.collector_rating + " / 5</span>";
      }

      const collectorLine = p.collector_name
        ? "<span>Collector: <strong>" + app.escapeHtml(p.collector_name) + "</strong> (" + Number(p.collector_avg_rating).toFixed(1) + "★)</span>"
        : '<span class="muted">Waiting for collector</span>';

      const quoteLine = p.quoted_amount_paise > 0
        ? "<span>Actual weight: <strong>" + p.actual_weight_kg + " kg</strong></span>" +
          "<span>Quote: <strong>" + app.formatPaise(p.quoted_amount_paise) + "</strong></span>"
        : "";

      return '<div class="pickup-item">' +
        '<div class="pickup-head">' +
          "<strong>#" + p.id + " &middot; " + app.escapeHtml(p.category) + " (" + p.estimated_weight_kg + " kg est.)</strong>" +
          app.statusChip(p.status) +
        "</div>" +
        '<div class="pickup-meta">' +
          "<span>Address: " + app.escapeHtml(p.pickup_address) + "</span>" +
          collectorLine +
          quoteLine +
        "</div>" +
        (p.notes ? '<div class="muted">Notes: ' + app.escapeHtml(p.notes) + "</div>" : "") +
        (actions ? '<div class="pickup-actions">' + actions + "</div>" : "") +
      "</div>";
    }).join("");
  }

  async function refreshAll() {
    await Promise.all([loadPickups(), loadWallet()]);
  }

  document.getElementById("logout-btn").addEventListener("click", app.logout);
  document.getElementById("refresh-btn").addEventListener("click", refreshAll);
  document.getElementById("pickup-category").addEventListener("change", updateEstPreview);
  document.getElementById("pickup-weight").addEventListener("input", updateEstPreview);
  app.bindPasswordChange("password-form", alertEl);

  document.getElementById("geo-btn").addEventListener("click", function () {
    if (!navigator.geolocation) {
      app.showNotice(alertEl, "Browser geolocation is unavailable.", "err");
      return;
    }
    navigator.geolocation.getCurrentPosition(
      function (pos) {
        document.getElementById("pickup-lat").value = pos.coords.latitude.toFixed(4);
        document.getElementById("pickup-lon").value = pos.coords.longitude.toFixed(4);
        app.showNotice(alertEl, "Location coordinates updated.", "ok");
      },
      function () {
        app.showNotice(alertEl, "Could not read your location permission.", "err");
      }
    );
  });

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
      app.showNotice(alertEl, "Account verified. You can now request pickups.", "ok");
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

  document.getElementById("pickup-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    app.hideNotice(alertEl);
    try {
      await app.api("/api/pickups", {
        method: "POST",
        body: JSON.stringify({
          category: document.getElementById("pickup-category").value,
          estimated_weight_kg: parseFloat(document.getElementById("pickup-weight").value),
          pickup_address: document.getElementById("pickup-address").value.trim(),
          pickup_lat: parseFloat(document.getElementById("pickup-lat").value),
          pickup_lon: parseFloat(document.getElementById("pickup-lon").value),
          notes: document.getElementById("pickup-notes").value.trim()
        })
      });
      document.getElementById("pickup-notes").value = "";
      app.showNotice(alertEl, "Pickup request submitted.", "ok");
      await refreshAll();
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  document.getElementById("withdraw-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    app.hideNotice(alertEl);
    const rs = parseFloat(document.getElementById("withdraw-rupees").value);
    const dest = document.getElementById("withdraw-dest").value.trim();
    try {
      await app.api("/api/wallet/withdraw", {
        method: "POST",
        body: JSON.stringify({
          amount_paise: Math.round(rs * 100),
          destination: dest
        })
      });
      document.getElementById("withdraw-rupees").value = "";
      app.showNotice(alertEl, "Withdrawal recorded.", "ok");
      await loadWallet();
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  pickupsList.addEventListener("click", async function (e) {
    const btn = e.target.closest("button[data-act]");
    if (!btn) return;
    const act = btn.getAttribute("data-act");
    const id = btn.getAttribute("data-id");
    app.hideNotice(alertEl);
    try {
      if (act === "settle") {
        await app.api("/api/pickups/" + id + "/settle", { method: "POST", body: "{}" });
        app.showNotice(alertEl, "Quote approved and payout credited to your wallet!", "ok");
      } else if (act === "reject") {
        await app.api("/api/pickups/" + id + "/reject", { method: "POST", body: "{}" });
        app.showNotice(alertEl, "Quote rejected. Collector can re-weigh and submit a new quote.", "ok");
      } else if (act === "cancel") {
        await app.api("/api/pickups/" + id + "/cancel", { method: "POST", body: "{}" });
        app.showNotice(alertEl, "Pickup cancelled.", "ok");
      } else if (act === "rate") {
        const rating = parseInt(btn.getAttribute("data-rating"), 10);
        await app.api("/api/pickups/" + id + "/rate", {
          method: "POST",
          body: JSON.stringify({ rating: rating })
        });
        app.showNotice(alertEl, "Thanks for rating the collector.", "ok");
      }
      await refreshAll();
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  await loadRates();
  await refreshAll();
  setInterval(refreshAll, 15000);
});
