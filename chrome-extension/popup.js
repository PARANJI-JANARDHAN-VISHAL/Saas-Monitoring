/* global chrome */

async function render() {
  const data = await chrome.storage.local.get(["sensor_config", "sensor_status", "pending_events"]);
  const config = data.sensor_config || null;
  const status = data.sensor_status || {};
  const pending = Array.isArray(data.pending_events) ? data.pending_events : [];

  const connectedView = document.getElementById("connected-view");
  const enrollView = document.getElementById("enroll-view");
  const msg = document.getElementById("msg");

  if (config && config.deviceToken) {
    connectedView.style.display = "block";
    enrollView.style.display = "none";
    document.getElementById("st-state").textContent = status.state || "connected";
    document.getElementById("st-user").textContent = config.userId || "—";
    document.getElementById("st-device").textContent = config.hostname || config.deviceId || "—";
    document.getElementById("st-pending").textContent = String(pending.length);
    document.getElementById("st-last").textContent = status.lastSentAt
      ? new Date(status.lastSentAt).toLocaleTimeString()
      : "—";
    if (status.lastError) {
      msg.textContent = status.lastError;
      msg.className = "msg err";
    } else {
      msg.textContent = "";
    }
  } else {
    connectedView.style.display = "none";
    enrollView.style.display = "block";
  }
}

document.getElementById("btn-enroll").addEventListener("click", () => {
  const msg = document.getElementById("msg");
  msg.className = "msg";
  msg.textContent = "Enrolling device...";
  const backendUrl = document.getElementById("in-backend").value.trim();
  const hostname = document.getElementById("in-hostname").value.trim();
  const enrollmentToken = document.getElementById("in-token").value.trim();

  chrome.runtime.sendMessage(
    { type: "ENROLL_DEVICE", backendUrl, hostname, enrollmentToken },
    (resp) => {
      if (resp && resp.ok) {
        document.getElementById("in-token").value = "";
        msg.textContent = "Enrolled successfully.";
        render();
      } else {
        msg.className = "msg err";
        msg.textContent = (resp && resp.error) || "Enrollment failed";
      }
    }
  );
});

document.getElementById("btn-flush").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "FLUSH_QUEUE" }, () => render());
});

document.getElementById("btn-disconnect").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "DISCONNECT_DEVICE" }, () => render());
});

render();
