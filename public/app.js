window.EwasteApp = (function () {
  let csrfToken = "";

  function setCsrf(token) {
    if (token) csrfToken = token;
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatPaise(paise) {
    const val = Number(paise || 0) / 100;
    return "Rs " + val.toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function formatDate(epoch) {
    if (!epoch) return "-";
    return new Date(Number(epoch) * 1000).toLocaleString();
  }

  function statusChip(status) {
    const clean = escapeHtml(status);
    return '<span class="chip chip-' + clean + '">' + clean + "</span>";
  }

  async function api(path, opts) {
    const options = opts ? Object.assign({}, opts) : {};
    const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
    if (options.method && options.method !== "GET" && csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }
    options.headers = headers;
    options.credentials = "same-origin";

    const res = await fetch(path, options);
    let data = {};
    try {
      data = await res.json();
    } catch (_) {
      data = {};
    }
    if (!res.ok) {
      throw new Error(data.error || "Request failed (" + res.status + ")");
    }
    if (data.csrf_token) setCsrf(data.csrf_token);
    return data;
  }

  function showNotice(el, message, kind) {
    if (!el) return;
    el.textContent = message;
    el.className = "banner banner-" + (kind || "ok");
    el.classList.remove("hidden");
  }

  function hideNotice(el) {
    if (!el) return;
    el.classList.add("hidden");
  }

  async function requireRole(expectedRole) {
    try {
      const me = await api("/api/me", { method: "GET" });
      if (!me.user || me.user.role !== expectedRole) {
        if (me.user && me.user.role === "user") window.location.href = "/user.html";
        else if (me.user && me.user.role === "collector") window.location.href = "/collector.html";
        else if (me.user && me.user.role === "admin") window.location.href = "/admin.html";
        else window.location.href = "/";
        return null;
      }
      return me;
    } catch (_) {
      window.location.href = "/";
      return null;
    }
  }

  async function logout() {
    try {
      await api("/api/logout", { method: "POST", body: "{}" });
    } catch (_) {
      /* ignore */
    }
    window.location.href = "/";
  }

  function bindPasswordChange(formId, alertEl) {
    const form = document.getElementById(formId);
    if (!form) return;
    form.addEventListener("submit", async function (e) {
      e.preventDefault();
      hideNotice(alertEl);
      const cur = form.querySelector("[name='current_password']");
      const nxt = form.querySelector("[name='new_password']");
      try {
        await api("/api/password", {
          method: "POST",
          body: JSON.stringify({
            current_password: cur.value,
            new_password: nxt.value
          })
        });
        cur.value = "";
        nxt.value = "";
        showNotice(alertEl, "Password updated and other active sessions signed out.", "ok");
      } catch (err) {
        showNotice(alertEl, err.message, "err");
      }
    });
  }

  return {
    api,
    setCsrf,
    escapeHtml,
    formatPaise,
    formatDate,
    statusChip,
    showNotice,
    hideNotice,
    requireRole,
    logout,
    bindPasswordChange
  };
})();
