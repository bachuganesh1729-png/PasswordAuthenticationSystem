/**
 * Password Authentication System — Frontend Integration Script
 *
 * Connects to the Java WebAuthServer (/api/*) when available, preserving the
 * exact PasswordAuthenticationSystem.java logic (4 PasswordRules, MAX_ATTEMPTS = 3,
 * salted SHA-256). When opened statically (e.g. GitHub Pages without Java running),
 * mirrors the exact Java rules and salted SHA-256 hashing via Web Crypto API.
 * Plaintext passwords are never stored or logged.
 */

(function () {
  "use strict";

  const MAX_ATTEMPTS = 3;
  const COMMON_PASSWORDS = new Set([
    "password",
    "password1",
    "password@123",
    "admin@123",
    "qwerty123",
    "welcome@123",
    "letmein123",
    "abc@12345",
    "iloveyou1",
    "12345678"
  ]);

  const DEFAULT_RULES = [
    {
      id: 1,
      name: "Password Length Rule",
      type: "Length",
      description: "Password must contain 8 to 20 characters."
    },
    {
      id: 2,
      name: "Letter Case Rule",
      type: "Complexity",
      description: "Password must contain uppercase and lowercase letters."
    },
    {
      id: 3,
      name: "Digit and Symbol Rule",
      type: "Complexity",
      description: "Password must contain a digit and a special character."
    },
    {
      id: 4,
      name: "Restricted Content Rule",
      type: "Restriction",
      description: "No spaces, no common passwords and must not contain the username."
    }
  ];

  const DEFAULT_CATEGORIES = ["Restriction", "Length", "Complexity"];

  const STORAGE_USERS_KEY = "pas_static_users_v1";
  const STORAGE_SESSION_KEY = "pas_static_session_v1";

  let runtimeMode = "checking"; // "java" | "static"

  // -------- Rule Evaluation (mirrors PasswordAuthenticationSystem.java) --------

  function evaluatePasswordRules(password, username) {
    const cleanUser = (username || "").trim();
    const lenValid = password.length >= 8 && password.length <= 20;

    let hasUpper = false;
    let hasLower = false;
    let hasDigit = false;
    let hasSpecial = false;

    for (const ch of password) {
      if (ch >= "A" && ch <= "Z") {
        hasUpper = true;
      } else if (ch >= "a" && ch <= "z") {
        hasLower = true;
      } else if (ch >= "0" && ch <= "9") {
        hasDigit = true;
      } else if (!/\s/.test(ch)) {
        hasSpecial = true;
      }
    }

    const caseValid = hasUpper && hasLower;
    const digitSymbolValid = hasDigit && hasSpecial;

    const hasSpace = password.includes(" ");
    const isCommon = COMMON_PASSWORDS.has(password.toLowerCase());
    const containsUsername =
      cleanUser.length > 0 &&
      password.toLowerCase().includes(cleanUser.toLowerCase());
    const restrictionValid = !hasSpace && !isCommon && !containsUsername;

    const reasons = [];
    if (password.length < 8) reasons.push("Password is shorter than 8 characters.");
    if (password.length > 20) reasons.push("Password is longer than 20 characters.");
    if (!hasUpper) reasons.push("No uppercase letter found.");
    if (!hasLower) reasons.push("No lowercase letter found.");
    if (!hasDigit) reasons.push("No digit found.");
    if (!hasSpecial) reasons.push("No special character found.");
    if (hasSpace) reasons.push("Password must not contain spaces.");
    if (isCommon) reasons.push("Password is too common and easy to guess.");
    if (containsUsername) reasons.push("Password must not contain the username.");

    return {
      allPassed: lenValid && caseValid && digitSymbolValid && restrictionValid,
      rules: {
        length: lenValid,
        case: caseValid,
        digitSymbol: digitSymbolValid,
        restriction: restrictionValid
      },
      charSets: { hasUpper, hasLower, hasDigit, hasSpecial },
      reasons
    };
  }

  function calculateEntropyBits(password, charSets) {
    if (!password) return 0;
    let poolSize = 0;
    if (charSets.hasLower) poolSize += 26;
    if (charSets.hasUpper) poolSize += 26;
    if (charSets.hasDigit) poolSize += 10;
    if (charSets.hasSpecial) poolSize += 32;
    if (poolSize === 0) return 0;
    return Math.round(password.length * Math.log2(poolSize));
  }

  function updateStrengthUI(password, username, ids) {
    const fill = document.getElementById(ids.fill);
    const label = document.getElementById(ids.text);
    const bar = document.getElementById(ids.bar);
    const ruleList = document.getElementById(ids.ruleList);

    if (!fill || !label || !bar || !ruleList) return;

    const evalResult = evaluatePasswordRules(password, username);
    const items = ruleList.querySelectorAll(".rule-item");
    items.forEach((item) => {
      const key = item.getAttribute("data-rule");
      item.classList.remove("passed", "failed");
      if (password.length > 0 && key in evalResult.rules) {
        item.classList.add(evalResult.rules[key] ? "passed" : "failed");
      }
    });

    fill.className = "strength-fill";
    label.className = "strength-label";

    if (!password) {
      fill.style.width = "0%";
      bar.setAttribute("aria-valuenow", "0");
      label.textContent = ids.emptyLabel || "Strength: Enter a password";
      return;
    }

    const bits = calculateEntropyBits(password, evalResult.charSets);
    const passedCount = Object.values(evalResult.rules).filter(Boolean).length;

    let levelClass = "level-weak";
    let levelText = "Weak";
    let percent = 25;

    if (evalResult.allPassed && bits >= 60) {
      levelClass = "level-strong";
      levelText = "Strong";
      percent = Math.min(100, Math.max(80, Math.round((bits / 95) * 100)));
    } else if (passedCount >= 3) {
      levelClass = "level-good";
      levelText = "Good";
      percent = 65;
    } else if (passedCount === 2) {
      levelClass = "level-fair";
      levelText = "Fair";
      percent = 45;
    }

    fill.style.width = percent + "%";
    fill.classList.add(levelClass);
    label.classList.add(levelClass);
    bar.setAttribute("aria-valuenow", String(percent));
    label.textContent = `Strength: ${levelText} (${bits} bits)`;
  }

  // -------- Web Crypto Static Fallback (never stores plaintext) --------

  function bytesToBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function generateSaltClient() {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return bytesToBase64(bytes);
  }

  async function hashPasswordClient(password, salt) {
    const encoded = new TextEncoder().encode(salt + password);
    const digest = await crypto.subtle.digest("SHA-256", encoded);
    return bytesToBase64(new Uint8Array(digest));
  }

  function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
      diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
  }

  function loadStaticUsers() {
    try {
      const raw = localStorage.getItem(STORAGE_USERS_KEY);
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  }

  function saveStaticUsers(users) {
    localStorage.setItem(STORAGE_USERS_KEY, JSON.stringify(users));
  }

  function findStaticUser(users, username) {
    return users.find((u) => u.username.toLowerCase() === username.toLowerCase()) || null;
  }

  function getStaticSessionUser() {
    return sessionStorage.getItem(STORAGE_SESSION_KEY);
  }

  function setStaticSessionUser(username) {
    if (username) {
      sessionStorage.setItem(STORAGE_SESSION_KEY, username);
    } else {
      sessionStorage.removeItem(STORAGE_SESSION_KEY);
    }
  }

  // -------- Unified API Client --------

  async function detectBackend() {
    const badge = document.getElementById("backend-badge");
    if (window.location.protocol === "file:") {
      runtimeMode = "static";
    } else {
      try {
        const res = await fetch("/api/health", { cache: "no-store" });
        if (res.ok) {
          const data = await res.json();
          runtimeMode = data && data.ok ? "java" : "static";
        } else {
          runtimeMode = "static";
        }
      } catch {
        runtimeMode = "static";
      }
    }

    if (badge) {
      badge.classList.remove("mode-java", "mode-static");
      if (runtimeMode === "java") {
        badge.textContent = "Java Backend";
        badge.classList.add("mode-java");
        badge.title = "Connected to WebAuthServer.java & PasswordAuthenticationSystem.java";
      } else {
        badge.textContent = "Static Demo Mode";
        badge.classList.add("mode-static");
        badge.title = "Running without Java server; mirroring PasswordAuthenticationSystem.java locally";
      }
    }
  }

  async function apiRegister(username, password, confirmPassword) {
    if (runtimeMode === "java") {
      const res = await fetch("/api/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, confirmPassword })
      });
      return await res.json();
    }

    const cleanUser = username.trim();
    const cleanPwd = password.trim();
    const cleanConfirm = confirmPassword.trim();

    if (!cleanUser) {
      return { success: false, field: "username", message: "Username cannot be empty." };
    }
    if (cleanUser.includes(" ")) {
      return { success: false, field: "username", message: "Username must not contain spaces." };
    }

    const users = loadStaticUsers();
    if (findStaticUser(users, cleanUser)) {
      return { success: false, field: "username", message: "Username already exists." };
    }
    if (!cleanPwd) {
      return { success: false, field: "password", message: "Password cannot be empty." };
    }

    const evaluation = evaluatePasswordRules(cleanPwd, cleanUser);
    if (!evaluation.allPassed) {
      return {
        success: false,
        field: "password",
        message: "Password is too weak. Registration cancelled."
      };
    }
    if (cleanConfirm !== cleanPwd) {
      return {
        success: false,
        field: "confirmPassword",
        message: "Passwords do not match. Registration cancelled."
      };
    }

    const salt = generateSaltClient();
    const passwordHash = await hashPasswordClient(cleanPwd, salt);
    users.push({
      username: cleanUser,
      salt,
      passwordHash,
      failedAttempts: 0,
      locked: false
    });
    saveStaticUsers(users);
    return {
      success: true,
      username: cleanUser,
      message: `Registration successful! Welcome, ${cleanUser}.`
    };
  }

  async function apiLogin(username, password) {
    if (runtimeMode === "java") {
      const res = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password })
      });
      return await res.json();
    }

    const cleanUser = username.trim();
    const cleanPwd = password.trim();
    if (!cleanUser || !cleanPwd) {
      return { success: false, message: "Username and password cannot be empty." };
    }

    const users = loadStaticUsers();
    const user = findStaticUser(users, cleanUser);
    if (!user) {
      return { success: false, message: "Login failed: user not found." };
    }
    if (user.locked) {
      return {
        success: false,
        locked: true,
        attemptsLeft: 0,
        message: "Account is locked. Too many failed attempts."
      };
    }

    const attemptHash = await hashPasswordClient(cleanPwd, user.salt);
    if (constantTimeEqual(attemptHash, user.passwordHash)) {
      user.failedAttempts = 0;
      saveStaticUsers(users);
      setStaticSessionUser(user.username);
      return {
        success: true,
        username: user.username,
        locked: false,
        failedAttempts: 0,
        maxAttempts: MAX_ATTEMPTS,
        message: `Login successful! Welcome back, ${user.username}.`
      };
    }

    user.failedAttempts += 1;
    if (user.failedAttempts >= MAX_ATTEMPTS) {
      user.locked = true;
      saveStaticUsers(users);
      return {
        success: false,
        locked: true,
        failedAttempts: user.failedAttempts,
        attemptsLeft: 0,
        message: "Incorrect password. Account has been LOCKED."
      };
    }

    saveStaticUsers(users);
    const attemptsLeft = MAX_ATTEMPTS - user.failedAttempts;
    return {
      success: false,
      locked: false,
      failedAttempts: user.failedAttempts,
      attemptsLeft,
      message: `Incorrect password. Attempts left: ${attemptsLeft}`
    };
  }

  async function apiSession() {
    if (runtimeMode === "java") {
      const res = await fetch("/api/session", { cache: "no-store" });
      return await res.json();
    }

    const users = loadStaticUsers();
    const sessionUser = getStaticSessionUser();
    const user = sessionUser ? findStaticUser(users, sessionUser) : null;

    if (!user) {
      setStaticSessionUser(null);
      return {
        authenticated: false,
        maxAttempts: MAX_ATTEMPTS,
        rulesCount: DEFAULT_RULES.length,
        categoriesCount: DEFAULT_CATEGORIES.length,
        usersCount: users.length
      };
    }

    return {
      authenticated: true,
      username: user.username,
      failedAttempts: user.failedAttempts,
      maxAttempts: MAX_ATTEMPTS,
      locked: user.locked,
      status: user.locked ? "LOCKED" : "ACTIVE",
      rulesCount: DEFAULT_RULES.length,
      categoriesCount: DEFAULT_CATEGORIES.length,
      usersCount: users.length
    };
  }

  async function apiLogout() {
    if (runtimeMode === "java") {
      await fetch("/api/logout", { method: "POST" });
      return;
    }
    setStaticSessionUser(null);
  }

  async function apiChangePassword(username, currentPassword, newPassword, confirmPassword) {
    if (runtimeMode === "java") {
      const res = await fetch("/api/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, currentPassword, newPassword, confirmPassword })
      });
      return await res.json();
    }

    const cleanUser = username.trim();
    const cleanCurrent = currentPassword.trim();
    const cleanNew = newPassword.trim();
    const cleanConfirm = confirmPassword.trim();

    const users = loadStaticUsers();
    const user = findStaticUser(users, cleanUser);
    if (!user) {
      return { success: false, message: "User not found." };
    }
    if (user.locked) {
      return { success: false, message: "Account is locked. Password cannot be changed." };
    }

    const currentHash = await hashPasswordClient(cleanCurrent, user.salt);
    if (!constantTimeEqual(currentHash, user.passwordHash)) {
      return {
        success: false,
        field: "currentPassword",
        message: "Current password is incorrect."
      };
    }

    if (cleanNew === cleanCurrent) {
      return {
        success: false,
        field: "newPassword",
        message: "New password must be different from the current password."
      };
    }

    const evaluation = evaluatePasswordRules(cleanNew, user.username);
    if (!evaluation.allPassed) {
      return {
        success: false,
        field: "newPassword",
        message: "Password change cancelled: new password does not meet all rules."
      };
    }

    if (cleanConfirm !== cleanNew) {
      return {
        success: false,
        field: "confirmPassword",
        message: "Passwords do not match."
      };
    }

    const newSalt = generateSaltClient();
    const newHash = await hashPasswordClient(cleanNew, newSalt);
    user.salt = newSalt;
    user.passwordHash = newHash;
    saveStaticUsers(users);
    return { success: true, message: "Password changed successfully!" };
  }

  async function apiRulesAndUsers() {
    if (runtimeMode === "java") {
      const [rulesRes, catRes, usersRes] = await Promise.all([
        fetch("/api/rules", { cache: "no-store" }),
        fetch("/api/categories", { cache: "no-store" }),
        fetch("/api/users", { cache: "no-store" })
      ]);
      const rulesData = await rulesRes.json();
      const catData = await catRes.json();
      const usersData = await usersRes.json();
      return {
        rules: rulesData.rules || DEFAULT_RULES,
        categories: catData.categories || DEFAULT_CATEGORIES,
        users: usersData.users || []
      };
    }

    const users = loadStaticUsers().map((u) => ({
      username: u.username,
      locked: Boolean(u.locked),
      status: u.locked ? "LOCKED" : "ACTIVE"
    }));
    return {
      rules: DEFAULT_RULES,
      categories: DEFAULT_CATEGORIES,
      users
    };
  }

  // -------- UI Helpers --------

  function showAlert(id, type, text) {
    const el = document.getElementById(id);
    if (!el) return;
    el.className = `alert alert-${type}`;
    el.textContent = text;
    el.classList.remove("hidden");
  }

  function hideAlert(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.add("hidden");
  }

  function setFieldError(inputId, errorId, message) {
    const input = document.getElementById(inputId);
    const err = document.getElementById(errorId);
    if (input) {
      input.classList.remove("is-valid");
      input.classList.toggle("is-invalid", Boolean(message));
    }
    if (err) {
      err.textContent = message || "";
      err.classList.toggle("hidden", !message);
    }
  }

  function markFieldValid(inputId, errorId) {
    const input = document.getElementById(inputId);
    const err = document.getElementById(errorId);
    if (input) {
      input.classList.remove("is-invalid");
      input.classList.add("is-valid");
    }
    if (err) {
      err.textContent = "";
      err.classList.add("hidden");
    }
  }

  function initPasswordToggles() {
    document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-toggle-password");
        const input = document.getElementById(targetId);
        if (!input) return;
        const showing = input.type === "text";
        input.type = showing ? "password" : "text";
        btn.textContent = showing ? "Show" : "Hide";
        btn.setAttribute("aria-pressed", String(!showing));
        btn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
      });
    });
  }

  // -------- Page Controllers --------

  function initLoginPage() {
    const form = document.getElementById("login-form");
    const userInput = document.getElementById("login-username");
    const passInput = document.getElementById("login-password");
    const submitBtn = document.getElementById("login-submit");
    if (!form) return;

    const params = new URLSearchParams(window.location.search);
    if (params.get("registered") === "1") {
      showAlert("login-alert", "success", "Registration successful! Please log in with your new account.");
    } else if (params.get("loggedOut") === "1") {
      showAlert("login-alert", "success", "You have logged out securely.");
    }

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      hideAlert("login-alert");
      setFieldError("login-username", "login-username-error", "");
      setFieldError("login-password", "login-password-error", "");

      const username = userInput.value.trim();
      const password = passInput.value.trim();
      let hasErr = false;

      if (!username) {
        setFieldError("login-username", "login-username-error", "Username cannot be empty.");
        hasErr = true;
      } else if (username.includes(" ")) {
        setFieldError("login-username", "login-username-error", "Username must not contain spaces.");
        hasErr = true;
      }

      if (!password) {
        setFieldError("login-password", "login-password-error", "Password cannot be empty.");
        hasErr = true;
      }

      if (hasErr) return;

      submitBtn.disabled = true;
      try {
        const result = await apiLogin(username, password);
        if (result.success) {
          window.location.href = "dashboard.html";
          return;
        }
        const alertType = result.locked ? "error" : "warning";
        showAlert("login-alert", alertType, result.message || "Login failed.");
        setFieldError("login-password", "login-password-error", result.message || "");
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  function initRegisterPage() {
    const form = document.getElementById("register-form");
    const userInput = document.getElementById("reg-username");
    const passInput = document.getElementById("reg-password");
    const confirmInput = document.getElementById("reg-confirm");
    const submitBtn = document.getElementById("register-submit");
    if (!form) return;

    const strengthIds = {
      fill: "reg-strength-fill",
      text: "reg-strength-text",
      bar: "reg-strength-progressbar",
      ruleList: "reg-rule-list",
      emptyLabel: "Strength: Enter a password"
    };

    const refreshLive = () => {
      updateStrengthUI(passInput.value, userInput.value, strengthIds);

      if (confirmInput.value.length > 0) {
        if (confirmInput.value === passInput.value) {
          markFieldValid("reg-confirm", "reg-confirm-error");
        } else {
          setFieldError("reg-confirm", "reg-confirm-error", "Passwords do not match.");
        }
      }
    };

    userInput.addEventListener("input", () => {
      const val = userInput.value.trim();
      if (!val) {
        setFieldError("reg-username", "reg-username-error", "");
      } else if (val.includes(" ")) {
        setFieldError("reg-username", "reg-username-error", "Username must not contain spaces.");
      } else {
        markFieldValid("reg-username", "reg-username-error");
      }
      refreshLive();
    });

    passInput.addEventListener("input", refreshLive);
    confirmInput.addEventListener("input", refreshLive);

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      hideAlert("register-alert");

      const username = userInput.value.trim();
      const password = passInput.value.trim();
      const confirmPassword = confirmInput.value.trim();

      if (!username) {
        setFieldError("reg-username", "reg-username-error", "Username cannot be empty.");
        return;
      }
      if (username.includes(" ")) {
        setFieldError("reg-username", "reg-username-error", "Username must not contain spaces.");
        return;
      }

      const evalResult = evaluatePasswordRules(password, username);
      if (!evalResult.allPassed) {
        setFieldError(
          "reg-password",
          "reg-password-error",
          evalResult.reasons[0] || "Password does not meet all rules."
        );
        showAlert("register-alert", "error", "Password is too weak. Please satisfy all 4 rules.");
        return;
      }
      markFieldValid("reg-password", "reg-password-error");

      if (confirmPassword !== password) {
        setFieldError("reg-confirm", "reg-confirm-error", "Passwords do not match.");
        return;
      }
      markFieldValid("reg-confirm", "reg-confirm-error");

      submitBtn.disabled = true;
      try {
        const result = await apiRegister(username, password, confirmPassword);
        if (result.success) {
          window.location.href = "index.html?registered=1";
          return;
        }
        showAlert("register-alert", "error", result.message || "Registration failed.");
        if (result.field === "username") {
          setFieldError("reg-username", "reg-username-error", result.message);
        } else if (result.field === "password") {
          setFieldError("reg-password", "reg-password-error", result.message);
        } else if (result.field === "confirmPassword") {
          setFieldError("reg-confirm", "reg-confirm-error", result.message);
        }
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  async function initDashboardPage() {
    const usernameEl = document.getElementById("dash-username");
    const statusEl = document.getElementById("dash-status");
    const attemptsEl = document.getElementById("dash-attempts");
    const rulesEl = document.getElementById("dash-rules-count");
    const categoriesEl = document.getElementById("dash-categories-count");
    const logoutBtn = document.getElementById("logout-btn");

    const session = await apiSession();
    if (!session.authenticated) {
      window.location.href = "index.html";
      return;
    }

    if (usernameEl) usernameEl.textContent = session.username;
    if (statusEl) {
      statusEl.textContent = session.status || "ACTIVE";
      statusEl.className = "metric-value " + (session.locked ? "status-locked" : "status-active");
    }
    if (attemptsEl) {
      attemptsEl.textContent = `${session.failedAttempts || 0} / ${session.maxAttempts || MAX_ATTEMPTS}`;
    }
    if (rulesEl) rulesEl.textContent = String(session.rulesCount ?? 4);
    if (categoriesEl) categoriesEl.textContent = String(session.categoriesCount ?? 3);

    const params = new URLSearchParams(window.location.search);
    if (params.get("changed") === "1") {
      showAlert("dash-alert", "success", "Password changed successfully!");
    }

    if (logoutBtn) {
      logoutBtn.addEventListener("click", async () => {
        await apiLogout();
        window.location.href = "index.html?loggedOut=1";
      });
    }
  }

  async function initChangePasswordPage() {
    const form = document.getElementById("change-password-form");
    const userInput = document.getElementById("cp-username");
    const currentInput = document.getElementById("cp-current");
    const newInput = document.getElementById("cp-new");
    const confirmInput = document.getElementById("cp-confirm");
    const submitBtn = document.getElementById("cp-submit");
    if (!form) return;

    const session = await apiSession();
    if (session.authenticated && session.username) {
      userInput.value = session.username;
      userInput.readOnly = true;
    }

    const strengthIds = {
      fill: "cp-strength-fill",
      text: "cp-strength-text",
      bar: "cp-strength-progressbar",
      ruleList: "cp-rule-list",
      emptyLabel: "Strength: Enter a new password"
    };

    const refreshLive = () => {
      updateStrengthUI(newInput.value, userInput.value, strengthIds);

      if (confirmInput.value.length > 0) {
        if (confirmInput.value === newInput.value) {
          markFieldValid("cp-confirm", "cp-confirm-error");
        } else {
          setFieldError("cp-confirm", "cp-confirm-error", "Passwords do not match.");
        }
      }
    };

    userInput.addEventListener("input", refreshLive);
    newInput.addEventListener("input", refreshLive);
    confirmInput.addEventListener("input", refreshLive);

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      hideAlert("cp-alert");

      const username = userInput.value.trim();
      const currentPassword = currentInput.value.trim();
      const newPassword = newInput.value.trim();
      const confirmPassword = confirmInput.value.trim();

      if (!username) {
        setFieldError("cp-username", "cp-username-error", "Username cannot be empty.");
        return;
      }
      setFieldError("cp-username", "cp-username-error", "");

      if (!currentPassword) {
        setFieldError("cp-current", "cp-current-error", "Current password cannot be empty.");
        return;
      }
      setFieldError("cp-current", "cp-current-error", "");

      if (newPassword === currentPassword) {
        setFieldError("cp-new", "cp-new-error", "New password must be different from the current password.");
        return;
      }

      const evalResult = evaluatePasswordRules(newPassword, username);
      if (!evalResult.allPassed) {
        setFieldError("cp-new", "cp-new-error", evalResult.reasons[0] || "Password does not meet all rules.");
        return;
      }
      markFieldValid("cp-new", "cp-new-error");

      if (confirmPassword !== newPassword) {
        setFieldError("cp-confirm", "cp-confirm-error", "Passwords do not match.");
        return;
      }
      markFieldValid("cp-confirm", "cp-confirm-error");

      submitBtn.disabled = true;
      try {
        const result = await apiChangePassword(username, currentPassword, newPassword, confirmPassword);
        if (result.success) {
          if (session.authenticated) {
            window.location.href = "dashboard.html?changed=1";
          } else {
            showAlert("cp-alert", "success", result.message || "Password changed successfully!");
            form.reset();
            updateStrengthUI("", userInput.value, strengthIds);
          }
          return;
        }
        showAlert("cp-alert", "error", result.message || "Password change failed.");
        if (result.field === "currentPassword") {
          setFieldError("cp-current", "cp-current-error", result.message);
        } else if (result.field === "newPassword") {
          setFieldError("cp-new", "cp-new-error", result.message);
        } else if (result.field === "confirmPassword") {
          setFieldError("cp-confirm", "cp-confirm-error", result.message);
        }
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  async function initRulesPage() {
    const categoriesEl = document.getElementById("categories-list");
    const rulesBody = document.getElementById("rules-table-body");
    const usersBody = document.getElementById("users-table-body");
    const refreshBtn = document.getElementById("refresh-users-btn");

    async function loadAndRender() {
      const data = await apiRulesAndUsers();

      if (categoriesEl) {
        categoriesEl.innerHTML = "";
        data.categories.forEach((cat) => {
          const span = document.createElement("span");
          span.className = "pill";
          span.textContent = cat;
          categoriesEl.appendChild(span);
        });
      }

      if (rulesBody) {
        rulesBody.innerHTML = "";
        data.rules.forEach((r) => {
          const tr = document.createElement("tr");
          const tdId = document.createElement("td");
          const tdName = document.createElement("td");
          const tdType = document.createElement("td");
          const tdDesc = document.createElement("td");
          tdId.textContent = String(r.id);
          tdName.textContent = r.name;
          tdType.textContent = r.type;
          tdDesc.textContent = r.description;
          tr.append(tdId, tdName, tdType, tdDesc);
          rulesBody.appendChild(tr);
        });
      }

      if (usersBody) {
        usersBody.innerHTML = "";
        if (!data.users || data.users.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 3;
          td.className = "empty-cell";
          td.textContent = "No users registered yet.";
          tr.appendChild(td);
          usersBody.appendChild(tr);
        } else {
          data.users.forEach((u, index) => {
            const tr = document.createElement("tr");
            const tdIdx = document.createElement("td");
            const tdUser = document.createElement("td");
            const tdStatus = document.createElement("td");

            tdIdx.textContent = String(index + 1);
            tdUser.textContent = u.username;

            const badge = document.createElement("span");
            badge.className = "status-badge " + (u.locked ? "locked" : "active");
            badge.textContent = u.status || (u.locked ? "LOCKED" : "ACTIVE");
            tdStatus.appendChild(badge);

            tr.append(tdIdx, tdUser, tdStatus);
            usersBody.appendChild(tr);
          });
        }
      }
    }

    await loadAndRender();
    if (refreshBtn) {
      refreshBtn.addEventListener("click", loadAndRender);
    }
  }

  // -------- Bootstrap --------

  document.addEventListener("DOMContentLoaded", async () => {
    initPasswordToggles();
    await detectBackend();

    const page = document.body.getAttribute("data-page");
    if (page === "login") initLoginPage();
    else if (page === "register") initRegisterPage();
    else if (page === "dashboard") await initDashboardPage();
    else if (page === "change-password") await initChangePasswordPage();
    else if (page === "rules") await initRulesPage();
  });
})();
