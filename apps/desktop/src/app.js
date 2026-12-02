const API_BASE = "https://api.encling.app";
const invoke = window.__TAURI__?.core?.invoke;

const badge = document.getElementById("status-badge");
const viewSignedOut = document.getElementById("view-signed-out");
const viewMain = document.getElementById("view-main");
const regionSelect = document.getElementById("region-select");
const ksToggle = document.getElementById("killswitch-toggle");
const btnConnect = document.getElementById("btn-connect");
const btnDisconnect = document.getElementById("btn-disconnect");
const btnSignOut = document.getElementById("btn-signout");
const errorBox = document.getElementById("error-box");

function setState(stateName, errorMsg = "") {
  badge.textContent = stateName;
  errorBox.classList.toggle("hidden", !errorMsg);
  errorBox.textContent = errorMsg;

  const isSignedOut = stateName === "Signed out";
  viewSignedOut.classList.toggle("hidden", !isSignedOut);
  viewMain.classList.toggle("hidden", isSignedOut);

  const isConnected = stateName === "Connected";
  btnConnect.classList.toggle("hidden", isConnected);
  btnDisconnect.classList.toggle("hidden", !isConnected);
}

ksToggle.addEventListener("change", async () => {
  if (!invoke) return;
  try {
    await invoke("helper_set_killswitch", { on: ksToggle.checked });
  } catch (err) {
    setState("Error", String(err));
  }
});

btnDisconnect.addEventListener("click", async () => {
  if (!invoke) return;
  await invoke("helper_disconnect");
  setState("Ready");
});

btnSignOut.addEventListener("click", () => {
  localStorage.removeItem("accessToken");
  setState("Signed out");
});

setState(localStorage.getItem("accessToken") ? "Ready" : "Signed out");
