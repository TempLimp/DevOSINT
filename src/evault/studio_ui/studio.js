(function () {
  "use strict";

  const token = document.currentScript.dataset.token;
  const message = document.getElementById("message");
  const jobs = document.getElementById("jobs");
  const timeline = document.getElementById("timeline");
  const exportForm = document.getElementById("export");

  // Any request that fails ends up here.
  window.addEventListener("unhandledrejection", function (event) {
    message.textContent = event.reason.message;
    message.hidden = false;
  });

  async function post(path, body) {
    const focused = document.activeElement;
    message.hidden = true;
    // A file dialog is a separate window, so without this the page would still take clicks.
    document.body.inert = true;
    try {
      const response = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Evault-Token": token },
        body: JSON.stringify(body || {}),
      });
      const answer = await response.json();
      if (!response.ok) throw new Error(answer.detail);
      return answer;
    } finally {
      document.body.inert = false;
      focused.focus();
    }
  }

  function isFinished(job) {
    return job.state === "done" || job.state === "failed";
  }

  function show(id, job) {
    let item = document.getElementById(id);
    if (!item) {
      jobs.prepend(document.getElementById("job").content.cloneNode(true));
      item = jobs.firstElementChild;
      item.id = id;
    }
    item.dataset.state = job.state;
    item.classList.toggle("has-warning", job.output.includes("WARNING: "));
    for (const [part, text] of Object.entries(job)) {
      const element = item.querySelector(".job-" + part);
      // Only changes, or a screen reader would repeat the line every second.
      if (element.textContent !== text) element.textContent = text;
    }
    const output = item.querySelector(".job-output");
    output.scrollTop = output.scrollHeight;
  }

  async function watch(id, isNew) {
    for (let refresh = isNew; ; refresh = true) {
      const response = await fetch("/api/jobs/" + id);
      const job = await response.json();
      show(id, job);
      if (isFinished(job)) {
        if (refresh && timeline) timeline.contentWindow.location.reload();
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }

  for (const action of ["new-case", "open-case"]) {
    document.getElementById(action).addEventListener("click", async function () {
      if (await post("/api/" + action)) window.location.reload();
    });
  }

  document.getElementById("quit").addEventListener("click", async function () {
    const isBusy = Array.from(jobs.children).some((item) => !isFinished(item.dataset));
    const warning = "Work is still running. Quit now? It will be finished first, but you will not see whether it succeeded.";
    if (isBusy && !window.confirm(warning)) return;
    await post("/api/shutdown");
    window.close();
    document.body.textContent = "evault studio has stopped. You can close this window.";
  });

  document.querySelectorAll(".capture").forEach(function (form) {
    const source = form.elements.source;
    form.querySelector(".pick-file")?.addEventListener("click", async function () {
      source.value = (await post("/api/pick-file")) || source.value;
    });
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      const id = await post("/api/capture", Object.fromEntries(new FormData(form)));
      // So a second click cannot add the same evidence twice. The note and tags stay for the next.
      source.value = "";
      watch(id, true);
    });
  });

  exportForm?.addEventListener("submit", async function (event) {
    event.preventDefault();
    const id = await post("/api/export", Object.fromEntries(new FormData(exportForm)));
    if (!id) return;
    exportForm.hidePopover();
    watch(id, true);
  });

  jobs.dataset.ids.split(" ").filter(Boolean).forEach((id) => watch(id, false));
})();
