const API_BASE = "https://api.encling.app";
const invoke = window.__TAURI__?.core?.invoke;

const badge = document.getElementById("status-badge");
const viewSignedOut = document.getElementById("view-signed-out");
const viewMain = document.getElementById("view-main");
const regionSelect = document.getElementById("region-select");
const ksToggle = document.getElementById("killswitch-toggle");
const btnGoogle = document.getElementById("btn-google");
const btnGithub = document.getElementById("btn-github");
const inviteInput = document.getElementById("invite-input");
const btnConnect = document.getElementById("btn-connect");
const btnDisconnect = document.getElementById("btn-disconnect");
const btnSignOut = document.getElementById("btn-signout");
const metrics = document.getElementById("metrics");
const metricData = document.getElementById("metric-data");
const errorBox = document.getElementById("error-box");

let pollTimer = null;

function setState(stateName, errorMsg = "") {
  badge.textContent = stateName;
  errorBox.classList.toggle("hidden", !errorMsg);
  errorBox.textContent = errorMsg;

  const isSignedOut = stateName === "Signed out";
  viewSignedOut.classList.toggle("hidden", !isSignedOut);
  viewMain.classList.toggle("hidden", isSignedOut);

  const isConnected = stateName === "Connected" || stateName === "Connecting";
  btnConnect.classList.toggle("hidden", isConnected);
  btnDisconnect.classList.toggle("hidden", !isConnected);
  metrics.classList.toggle("hidden", stateName !== "Connected");
}

async function pollRealStatus() {
  if (!invoke) return;
  try {
    const reply = await invoke("helper_status");
    if (!reply.ok) {
      setState("Error", reply.error || "Helper status failed");
      return;
    }
    // W10/W12: the UI only claims Connected when the helper reports a fresh
    // handshake AND a verified data-plane probe (reachable === true). A stale or
    // unreachable tunnel degrades to Connecting instead of a false Connected.
    if (
      reply.state === "connected" &&
      (reply.lastHandshake ?? 0) > 0 &&
      reply.reachable === true
    ) {
      metricData.textContent = `RX: ${reply.rx ?? 0} B | TX: ${reply.tx ?? 0} B`;
      setState("Connected");
    } else if (reply.state === "connecting" || reply.state === "connected") {
      setState("Connecting");
    } else if (localStorage.getItem("accessToken")) {
      setState("Ready");
    }
  } catch (err) {
    setState("Error", String(err));
  }
}

ksToggle.addEventListener("change", async () => {
  if (!invoke) return;
  try {
    const reply = await invoke("helper_set_killswitch", { on: ksToggle.checked });
    if (!reply.ok) {
      ksToggle.checked = !ksToggle.checked;
      setState("Error", reply.error || "Kill switch update failed");
    }
  } catch (err) {
    ksToggle.checked = !ksToggle.checked;
    setState("Error", String(err));
  }
});

btnConnect.addEventListener("click", async () => {
  if (!invoke) return;
  setState("Connecting");
  try {
    const token = localStorage.getItem("accessToken");
    let deviceId = localStorage.getItem("deviceId");
    if (!deviceId) {
      const publicKey = await invoke("get_or_create_wg_public_key");
      const platform = navigator.userAgent.includes("Windows") ? "windows" : "linux";
      const regRes = await fetch(`${API_BASE}/v1/devices`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ publicKey, platform }),
      });
      const regJson = await regRes.json();
      if (!regRes.ok) throw new Error(regJson.error?.message || "Device registration failed");
      deviceId = regJson.id;
      localStorage.setItem("deviceId", deviceId);
    }

    const nodeId = regionSelect.value;
    const sessRes = await fetch(`${API_BASE}/v1/sessions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ deviceId, nodeId }),
    });
    const sessJson = await sessRes.json();
    if (!sessRes.ok) throw new Error(sessJson.error?.message || "Session creation failed");

    const reply = await invoke("helper_connect", {
      session: {
        address: sessJson.address[0],
        dns: sessJson.dns[0],
        peerPublicKey: sessJson.peer.publicKey,
        endpoint: sessJson.peer.endpoint,
        allowedIps: sessJson.peer.allowedIps,
        keepalive: sessJson.peer.keepalive,
      },
    });
    if (!reply.ok) {
      throw new Error(reply.error || "Helper connect failed");
    }
    if (!pollTimer) {
      pollTimer = setInterval(pollRealStatus, 2000);
    }
    await pollRealStatus();
  } catch (err) {
    setState("Error", String(err));
  }
});

btnDisconnect.addEventListener("click", async () => {
  if (!invoke) return;
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  const reply = await invoke("helper_disconnect");
  if (!reply.ok) {
    setState("Error", reply.error || "Disconnect failed");
    return;
  }
  setState("Ready");
});

btnSignOut.addEventListener("click", () => {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  localStorage.removeItem("accessToken");
  setState("Signed out");
});

async function loadNodes() {
  const token = localStorage.getItem("accessToken");
  if (!token) return;
  try {
    const res = await fetch(`${API_BASE}/v1/nodes`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const json = await res.json();
    if (!res.ok) return;
    regionSelect.innerHTML = "";
    for (const n of json.nodes || []) {
      const opt = document.createElement("option");
      opt.value = n.id;
      opt.textContent = `${n.region} (${n.healthy ? "healthy" : "down"})`;
      opt.disabled = !n.healthy;
      regionSelect.appendChild(opt);
    }
  } catch (_) {}
}

async function signIn(provider) {
  if (!invoke) return;
  try {
    const pkce = await invoke("start_loopback_pkce");
    const params = new URLSearchParams({
      challenge: pkce.challenge,
      redirect: pkce.redirect_uri,
    });
    if (inviteInput.value.trim()) {
      params.set("invite", inviteInput.value.trim());
    }
    const startUrl = `${API_BASE}/v1/auth/${provider}/start?${params.toString()}`;
    const codePromise = invoke("await_loopback_code", { port: pkce.port });
    await invoke("open_oauth_url", { url: startUrl });
    const code = await codePromise;

    const tokRes = await fetch(`${API_BASE}/v1/auth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, verifier: pkce.verifier }),
    });
    const tokJson = await tokRes.json();
    if (!tokRes.ok) throw new Error(tokJson.error?.message || "Sign-in failed");
    localStorage.setItem("accessToken", tokJson.accessToken);
    localStorage.setItem("refreshToken", tokJson.refreshToken);
    setState("Ready");
    await loadNodes();
  } catch (err) {
    setState("Error", String(err));
  }
}

btnGoogle.addEventListener("click", () => signIn("google"));
btnGithub.addEventListener("click", () => signIn("github"));

setState(localStorage.getItem("accessToken") ? "Ready" : "Signed out");
if (localStorage.getItem("accessToken")) {
  loadNodes();
  if (invoke) {
    pollRealStatus();
    pollTimer = setInterval(pollRealStatus, 2000);
  }
}
