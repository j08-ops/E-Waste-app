document.addEventListener("DOMContentLoaded", function () {
  const app = window.EwasteApp;
  const alertEl = document.getElementById("auth-alert");
  const tabLogin = document.getElementById("tab-login");
  const tabReg = document.getElementById("tab-register");
  const loginForm = document.getElementById("login-form");
  const regForm = document.getElementById("register-form");
  const loginRoleInput = document.getElementById("login-role");
  const regRoleInput = document.getElementById("reg-role");
  const regAddressWrap = document.getElementById("reg-address-wrap");
  const regAreaWrap = document.getElementById("reg-area-wrap");

  function redirectByRole(role) {
    if (role === "collector") window.location.href = "/collector.html";
    else if (role === "admin") window.location.href = "/admin.html";
    else window.location.href = "/user.html";
  }

  /* If already logged in, jump straight to dashboard */
  app.api("/api/me", { method: "GET" })
    .then(function (me) {
      if (me && me.user) redirectByRole(me.user.role);
    })
    .catch(function () {});

  /* Load public rate table */
  app.api("/api/rates", { method: "GET" })
    .then(function (data) {
      const tbody = document.getElementById("rates-tbody");
      if (!data.rates || data.rates.length === 0) {
        tbody.innerHTML = '<tr><td colspan="3" class="muted">No rates available</td></tr>';
        return;
      }
      tbody.innerHTML = data.rates.map(function (r) {
        return "<tr>" +
          "<td><strong>" + app.escapeHtml(r.category) + "</strong></td>" +
          "<td>" + app.formatPaise(r.rate_per_kg_paise) + "</td>" +
          "<td class=\"muted\">" + app.formatPaise(r.min_payout_paise) + " - " + app.formatPaise(r.max_payout_paise) + "</td>" +
          "</tr>";
      }).join("");
    })
    .catch(function () {});

  tabLogin.addEventListener("click", function () {
    tabLogin.classList.add("active");
    tabReg.classList.remove("active");
    loginForm.classList.remove("hidden");
    regForm.classList.add("hidden");
    app.hideNotice(alertEl);
  });

  tabReg.addEventListener("click", function () {
    tabReg.classList.add("active");
    tabLogin.classList.remove("active");
    regForm.classList.remove("hidden");
    loginForm.classList.add("hidden");
    app.hideNotice(alertEl);
  });

  function bindRolePicker(containerId, hiddenInput, onChange) {
    const picker = document.getElementById(containerId);
    picker.addEventListener("click", function (e) {
      const btn = e.target.closest(".role-option");
      if (!btn) return;
      picker.querySelectorAll(".role-option").forEach(function (b) {
        b.classList.remove("selected");
      });
      btn.classList.add("selected");
      hiddenInput.value = btn.getAttribute("data-role");
      if (onChange) onChange(hiddenInput.value);
    });
  }

  bindRolePicker("login-role-picker", loginRoleInput);
  bindRolePicker("reg-role-picker", regRoleInput, function (role) {
    if (role === "collector") {
      regAddressWrap.classList.add("hidden");
      regAreaWrap.classList.remove("hidden");
    } else {
      regAddressWrap.classList.remove("hidden");
      regAreaWrap.classList.add("hidden");
    }
  });

  document.querySelectorAll(".password-toggle").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const input = document.getElementById(btn.getAttribute("data-target"));
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
      btn.setAttribute("aria-pressed", show ? "true" : "false");
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    });
  });

  loginForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    app.hideNotice(alertEl);
    try {
      const res = await app.api("/api/login", {
        method: "POST",
        body: JSON.stringify({
          email: document.getElementById("login-email").value.trim(),
          password: document.getElementById("login-password").value,
          role: loginRoleInput.value
        })
      });
      redirectByRole(res.user.role);
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });

  regForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    app.hideNotice(alertEl);
    try {
      const res = await app.api("/api/register", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("reg-name").value.trim(),
          phone: document.getElementById("reg-phone").value.trim(),
          email: document.getElementById("reg-email").value.trim(),
          password: document.getElementById("reg-password").value,
          role: regRoleInput.value,
          address: document.getElementById("reg-address").value.trim(),
          service_area: document.getElementById("reg-area").value.trim()
        })
      });
      if (res.demo_verify_code) {
        sessionStorage.setItem("ewaste_demo_code", res.demo_verify_code);
      }
      redirectByRole(res.user.role);
    } catch (err) {
      app.showNotice(alertEl, err.message, "err");
    }
  });
});
