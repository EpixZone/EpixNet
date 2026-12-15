"use strict";

// Call connectCounter(command) once the Xite's wrapper bridge is ready.
function connectCounter(command) {
  const start = document.getElementById("start");
  const stop = document.getElementById("stop");
  const count = document.getElementById("count");
  const status = document.getElementById("status");
  const controls = document.querySelectorAll("[data-step]");

  start.disabled = false;
  start.onclick = async () => {
    start.disabled = true;
    status.textContent = "Waiting for approval";
    try {
      const session = await openEvxSession(command, "counter", text => {
        // One digit per update. A poll can return several at once.
        count.textContent = text.slice(-1);
      });
      if (!session) {
        status.textContent = "Cancelled";
        return;
      }
      status.textContent = "Running";
      for (const button of controls) {
        button.disabled = false;
        button.onclick = () => session.write(button.dataset.step);
      }
      stop.disabled = false;
      stop.onclick = () => session.stop();
      status.textContent = await session.finished;
    } catch (error) {
      status.textContent = error.message;
    } finally {
      for (const button of controls) button.disabled = true;
      stop.disabled = true;
      start.disabled = false;
    }
  };
}
