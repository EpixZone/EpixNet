/* Trusted wrapper EVX console. Page messages never enter this view. */
(function () {
  "use strict";
  const MiB = 1024 * 1024;
  const fields = [
    ["memory_bytes", "Wasm memory", "MiB", MiB, 65536],
    ["storage_bytes", "Workspace storage", "MiB", MiB, 0],
    ["process_rss_bytes", "Process memory", "MiB", MiB, 16 * MiB],
    ["wall_seconds", "Run time", "s", 1, 0.1],
    ["process_cpu_seconds", "CPU time", "s", 1, 0.05],
    ["host_call_seconds", "Host call time", "s", 1, 0.05],
    ["fuel", "Instruction fuel", "", 1, 1],
    ["host_calls", "Host calls", "", 1, 1]
  ];
  const rows = value => Array.isArray(value) ? value : [];
  const words = value => String(value || "").replace(/_/g, " ");
  const unit = (value, suffix) => Number.isFinite(value) ? value + (suffix ? " " + suffix : "") : "Unavailable";
  const mib = bytes => Number.isFinite(bytes) ? unit(Number((bytes / MiB).toPrecision(5)), "MiB") : "Unavailable";
  function utc(stamp) {
    const date = new Date(stamp * 1000);
    return Number.isFinite(stamp) && stamp > 0 && Number.isFinite(date.getTime())
      ? date.toISOString().replace("T", " ").replace(".000Z", " UTC") : "Unscheduled";
  }
  const triggerName = trigger => ({job:"Scheduled", manual_job:"Manual job", once:"Run once"})[trigger] || words(trigger);
  const statusName = status => status === "ok" ? "Succeeded" : words(status) || "Unknown outcome";
  const cpuTime = seconds => seconds < 1
    ? unit(Number((1000 * seconds).toPrecision(3)), "ms") : unit(Number(seconds.toPrecision(4)), "s");
  const active = grant => !!grant && grant.enabled === true && !grant.expired;
  function el(tag, text, css) {
    const node = document.createElement(tag);
    if (text != null) node.textContent = String(text);
    if (css) node.className = "evx-console-" + css;
    return node;
  }
  function button(text, action, key) {
    const node = el("button", text, "button");
    node.type = "button";
    node.dataset.evxKey = key || text;
    node.addEventListener("click", action);
    return node;
  }
  function table(headings, body) {
    const node = el("table", null, "table");
    const head = node.createTHead().insertRow();
    headings.forEach(label => { const cell = el("th", label); cell.scope = "col"; head.append(cell); });
    const tbody = node.createTBody();
    body.forEach(values => {
      const row = tbody.insertRow();
      values.forEach(value => { const cell = row.insertCell(); if (value != null) cell.append(value); });
    });
    const scroll = el("div", null, "table-scroll"); scroll.append(node); return scroll;
  }
  function schedule(value) {
    if (!value) return "Schedule unavailable";
    if (value.type === "daily_utc" && Number.isInteger(value.minute)) {
      return "Daily at " + [Math.floor(value.minute / 60), value.minute % 60].map(n => String(n).padStart(2, "0")).join(":") + " UTC";
    }
    return value.type === "interval" ? "Every " + value.seconds + " s" : words(value.type);
  }
  function feedback(result, fallback) {
    if (result && result.error) throw new Error(String(result.error));
    if (result && result.stored) return "This scheduled occurrence already ran. " + feedback(result.result, "Stored result available.");
    if (result && result.result) return feedback(result.result, fallback);
    if (result && (result.granted === false || result.revoked === false || result.recovered === false)) return "Cancelled.";
    if (result && result.status) return [statusName(result.status), result.tracker_refresh || result.message].filter(Boolean).join(". ");
    return fallback;
  }
  function section(title) {
    const node = el("section", null, "section"); node.append(el("h3", title, "heading"));
    const contents = el("div", null, "section-body"); node.append(contents); return {node, contents};
  }
  function metric(value, key, divisor, suffix) {
    return value && Number.isFinite(value[key]) ? unit(value[key] / divisor, suffix) : "Unavailable";
  }

  const sourceLabels = new Map([
    ["unavailable", "Source unavailable"], ["unverified", "Source not checked"],
    ["verified", "Source verified"], ["mismatch", "Source mismatch"]
  ]);
  const sourceNotice = "Verification covers only the Wasm entry. Review its code and permissions, plus any xite scripts and data.";
  function sourceFiles(result) {
    const sources = el("div", null, "source-files");
    for (const [path, text] of [[result.source_path, result.source], [result.recipe_path, result.recipe], ["evx.ts (built-in SDK)", result.sdk]]) {
      if (typeof text !== "string") throw new Error("Missing source files. Inspect this xite again.");
      // The publisher controls every byte of the program. Keep it out of
      // HTML and make invisible text-direction overrides visible for review.
      const code = el("pre", text.replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
        ch => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0")), "source-code");
      code.dir = "ltr";
      code.tabIndex = 0;
      code.setAttribute("aria-label", path);
      sources.append(el("strong", path), code);
      if (code.textContent !== text) sources.append(el("small", "Unicode direction controls are shown as escapes."));
    }
    return sources;
  }

  // The prompt and Console use the same trusted controls. A response only
  // updates the exact inspected program for which the operator asked.
  function sourceReview(wrapper, xite, program, source, changed) {
    const node = el("div", null, "source-review");
    const status = el("span", null, "source-status");
    status.setAttribute("aria-live", "polite");
    const actions = el("div", null, "actions");
    const error = el("div", null, "error"); error.setAttribute("role", "alert");
    const files = el("div"); files.hidden = true;
    const view = button("View source", () => {
      if (!files.childElementCount) return load(false);
      expand(files.hidden);
    }, "evxSource/" + program);
    const verify = button("", () => load(true), "evxVerify/" + program);
    const fingerprint = source && source.fingerprint;
    function expand(open) {
      files.hidden = !open;
      view.textContent = open ? "Hide source" : "View source";
      view.setAttribute("aria-expanded", String(open));
      if (open) node.scrollIntoView({block:"nearest"});
    }
    function show(state) {
      status.dataset.state = state;
      status.textContent = sourceLabels.get(state) || "Source unavailable";
      verify.textContent = state === "verified" || state === "mismatch" ? "Verify again" : "Verify source";
    }
    expand(false);
    show(fingerprint ? source.status : "unavailable");
    actions.append(status);
    if (fingerprint && window.EvxSource) actions.append(view, verify);
    node.append(actions, error, files);
    async function load(check) {
      if (window.ui_restrict || xite !== wrapper.xite_info.address) return;
      view.disabled = verify.disabled = true;
      error.textContent = "";
      status.textContent = check ? "Rebuilding locally…" : "Loading source…";
      status.dataset.state = "pending";
      changed("pending");
      try {
        const result = await window.EvxSource.cmd(wrapper, check ? "evxVerify" : "evxSource", {xite, program, fingerprint});
        if (!node.isConnected || xite !== wrapper.xite_info.address) return;
        if (!result || result.fingerprint !== fingerprint || !sourceLabels.has(result.status)) {
          throw new Error("The source changed. Inspect this xite again.");
        }
        if (!check) {
          files.replaceChildren(sourceFiles(result));
          expand(true);
        }
        show(result.status);
        changed(result.status, check);
      } catch (err) {
        if (!node.isConnected) return;
        expand(false);
        files.replaceChildren();
        show("unverified");
        error.textContent = err.message || String(err);
        changed("error");
      } finally {
        view.disabled = verify.disabled = false;
      }
    }
    return node;
  }

  // A mobile terminal approval or a saved-session prompt covers one program.
  // A new durable grant discloses the usable programs in the declaration.
  window.EvxSourcePrompt = function (wrapper, context, message, buttons, guard) {
    const {payload, xite, program, saved, session} = context;
    const programs = wrapper.evxDeclaration(payload).programs || {};
    const selectedOnly = saved || (session && payload.host && payload.host.mobile_interpreter === true);
    const entries = Object.entries(programs).filter(([id, p]) => p && p.usable && (!selectedOnly || id === program));
    const required = payload.require_verified_source === true;
    if (!required && !entries.some(([, p]) => p.source)) return;
    const section = el("div", null, "source-prompt");
    section.append(el("b", "Source verification"), el("small", sourceNotice));
    if (required) section.append(el("b", "Only programs with verified source can run on this xite."));
    section.addEventListener("click", guard);
    const states = new Map();
    function update() {
      guard();
      const pending = Array.from(states.values()).includes("pending");
      for (const action of buttons.querySelectorAll(".button")) {
        const value = action.hash.slice(1);
        if (value === "deny") continue;
        const runs = value === "once" || value === "start" || (value === "enable" && session);
        action.setAttribute("aria-disabled", String(pending || (required && runs && states.get(program) !== "verified")));
      }
    }
    for (const [id, p] of entries) {
      states.set(id, p.source && p.source.fingerprint ? p.source.status : "unavailable");
      section.append(el("strong", id), sourceReview(wrapper, xite, id, p.source, state => {
        states.set(id, state);
        update();
      }));
    }
    message.append(section);
    update();
  };

  function compiler(wrapper) {
    const panel = el("details", null, "section");
    panel.classList.add("evx-console-compiler");
    const input = el("textarea", null, "source-code");
    input.rows = 8; input.spellcheck = false; input.autocapitalize = "off";
    input.setAttribute("aria-label", "AssemblyScript source");
    input.value = "export function run(): i32 {\n  return 42;\n}\n";
    const result = el("div"); result.setAttribute("aria-live", "polite");
    const library = el("details"); library.hidden = true;
    const sdk = el("pre", null, "source-code"); sdk.tabIndex = 0;
    library.append(el("summary", "Built-in SDK (evx.ts)"), sdk);
    const outputs = el("div", null, "actions");
    function download(name, bytes, type) {
      return button("Download " + name, () => {
        const a = el("a");
        a.download = name;
        a.href = URL.createObjectURL(new Blob([bytes], {type}));
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 30000);
      });
    }
    const build = button("Compile to Wasm", async () => {
      if (window.ui_restrict) return;
      const source = input.value;
      build.disabled = true;
      result.classList.remove("evx-console-error");
      result.textContent = "Compiling locally…";
      outputs.replaceChildren();
      try {
        const compiled = await window.EvxSource.cmd(wrapper, "evxCompile", {source});
        if (!panel.isConnected || source !== input.value) return;
        const bytes = Uint8Array.from(atob(compiled.wasm_b64), ch => ch.charCodeAt(0));
        result.textContent = bytes.length + " bytes · " + compiled.profile;
        sdk.textContent = compiled.sdk;
        library.hidden = !compiled.sdk;
        outputs.append(download("program.ts", source, "text/plain"), download("program.wasm", bytes, "application/wasm"),
          download("build.json", compiled.recipe, "application/json"));
      } catch (err) {
        if (source !== input.value) return;
        result.textContent = err.message || String(err);
        result.classList.add("evx-console-error");
      } finally { build.disabled = false; }
    });
    input.addEventListener("input", () => { outputs.replaceChildren(); result.textContent = ""; });
    panel.append(el("summary", "Compile AssemblyScript"),
      el("p", "Write or paste a program up to 64 KiB. The built-in compiler runs locally and never runs your program."),
      input, build, result, outputs, library,
      el("p", "To publish, put all three files together, declare program.wasm as the EVX entry and sign the xite.", "detail"));
    return panel;
  }

  window.EvxConsoleView = function (wrapper, container) {
    const top = el("div", null, "toolbar");
    const scope = el("select", null, "scope"); scope.setAttribute("aria-label", "EVX activity scope");
    [["site", "This xite"], ["all", "All xites"]].forEach(([value, label]) => {
      const option = el("option", label); option.value = value; scope.append(option);
    });
    let paused = false;
    const refreshButton = button("Refresh", () => refresh());
    const pauseButton = button("Pause updates", () => {
      paused = !paused;
      pauseButton.textContent = paused ? "Resume updates" : "Pause updates";
      pauseButton.setAttribute("aria-pressed",String(paused));
      if (paused) { ++stamp; stopPoll(); } else refresh();
    });
    pauseButton.setAttribute("aria-pressed","false"); top.append(scope, pauseButton, refreshButton);
    const notice = el("p", null, "feedback"); notice.setAttribute("role", "status"); notice.hidden = true;
    const local = el("div", null, "site"); const all = el("div", null, "activity"); all.hidden = true;
    const summary = section("This xite"), currentActivity = section("Activity"), programs = section("Programs"), jobs = section("Jobs");
    const quota = section("Resource limits"), history = section("Recent runs");
    local.append(summary.node);
    if (window.EvxSource && !window.ui_restrict) local.append(compiler(wrapper));
    local.append(history.node, currentActivity.node, programs.node, jobs.node, quota.node);
    container.append(top, notice, local, all);
    let visible = false, destroyed = false, stamp = 0, timer = null, editing = null, address = null, snapshot = null, busy = false;
    const mounted = new WeakMap(), reviews = new Map();
    function message(text, error) {
      notice.textContent = text || ""; notice.hidden = !text; notice.classList.toggle("evx-console-error", !!error);
    }
    function paint(node, model, make) {
      const signature = JSON.stringify(model);
      if (mounted.get(node) === signature) return;
      const focused = node.contains(document.activeElement) && document.activeElement.dataset.evxKey;
      const expanded = new Set(Array.from(node.querySelectorAll("details[data-evx-detail][open]"), item => item.dataset.evxDetail));
      node.replaceChildren(...make()); mounted.set(node, signature);
      for (const item of node.querySelectorAll("details[data-evx-detail]")) item.open = expanded.has(item.dataset.evxDetail);
      if (focused) {
        const restore = Array.from(node.querySelectorAll("[data-evx-key]")).find(item => item.dataset.evxKey === focused);
        if (restore) restore.focus({preventScroll:true});
      }
    }
    function request(command, params) {
      return new Promise(resolve => {
        const timeout = setTimeout(() => resolve({error:"The node did not answer " + command + "."}), 90000);
        try { wrapper.ws.cmd(command, params, result => { clearTimeout(timeout); resolve(result || {error:"Empty response from " + command}); }); }
        catch (err) { clearTimeout(timeout); resolve({error:err.message}); }
      });
    }
    const bound = () => wrapper.xite_info && wrapper.xite_info.address;
    function canAct(xite) { return visible && !destroyed && !window.ui_restrict && scope.value === "site" && xite && xite === bound() && xite === address; }
    function checkResponse(result) { if (result && result.error) throw new Error(String(result.error)); return result; }
    async function act(xite, operation, success) {
      if (busy || !canAct(xite)) return;
      busy = true; local.setAttribute("aria-busy", "true"); message("");
      try {
        const result = await operation();
        const outcome = result && (result.result || result);
        if (canAct(xite)) message(feedback(result, success), !!(outcome && outcome.status && outcome.status !== "ok"));
      }
      catch (err) { if (canAct(xite)) message(err.message || String(err), true); }
      finally { busy = false; local.removeAttribute("aria-busy"); if (canAct(xite)) refresh(); }
    }
    function commandButton(label, xite, command, params, done) {
      return button(label, () => act(xite, () => request(command, Object.assign({xite}, params)), done), command + "/" + (params.program || params.job || ""));
    }
    function consent(label, xite, cmd, program) {
      return button(label, () => act(xite, () => new Promise(resolve => {
        const dispatch = cmd === "evxRequest" ? wrapper.actionEvxRequest : wrapper.actionEvxManage;
        dispatch.call(wrapper, {cmd,params:program ? {program} : {}}, resolve);
      }), cmd === "evxRequestRevoke" ? "EVX turned off." : cmd === "evxRecoverWorkspace" ? "Workspace recovery completed." : "EVX enabled."), cmd + "/" + (program || ""));
    }
    function xiteLink(xite) {
      // Only canonical served addresses become links. Display other values as plain text.
      if (typeof xite !== "string" || !/^epix1(?:[a-z0-9]{38}|[a-z0-9]{58})$/.test(xite)) return String(xite || "");
      const path = "/" + encodeURIComponent(xite) + "/#EpixNet:Console:EVX";
      const here = window.location.href;
      const canonical = wrapper.canonicalXiteLink(path, here, here, "_top");
      if (!canonical && /\.epix$/i.test(window.location.hostname)) return xite;
      const link = el("a", xite);
      link.href = canonical || path;
      return link;
    }
    function liveRows(data, global) {
      const states = [["Running", rows(data.running)], ["Queued", rows(data.queued)]];
      const items = states.flatMap(([state, list]) => list.map(row => [
        ...(global ? [xiteLink(row.xite)] : []), row.program, state, triggerName(row.trigger), utc(row.started_unix)
      ]));
      return items.length ? table([...(global ? ["Xite"] : []), "Program", "State", "Trigger", "Since"], items) : el("p", "No running or queued programs.", "empty");
    }
    // Each scope owns its selection and DOM. A new run can arrive without
    // moving the operator away from the completed run they are inspecting.
    function runInspector(parent) {
      const panel = el("div", null, "run-browser");
      const empty = el("p", "No recent runs.", "empty");
      const column = el("div", null, "run-column");
      const list = el("div", null, "run-list");
      list.setAttribute("role", "group"); list.setAttribute("aria-label", "Choose a run");
      const count = el("p", null, "run-count"); column.append(list, count);
      const detail = el("article", null, "run-detail");
      const header = el("div", null, "run-head");
      const back = button("Back", () => {
        panel.dataset.detailOpen = "false";
        const chosen = list.querySelector('[aria-pressed="true"]');
        if (chosen) chosen.focus();
      });
      back.classList.add("evx-console-run-back");
      const copy = button("Copy details", async () => {
        const fields = Array.from(meta.children, pair => pair.firstChild.textContent + ": " + pair.lastChild.textContent);
        const text = [title.textContent, outcome.textContent, ...fields, "", raw.textContent].join("\n");
        try {
          if (!navigator.clipboard || !navigator.clipboard.writeText) throw new Error("Clipboard unavailable");
          await navigator.clipboard.writeText(text);
          message("Run details copied.");
        } catch (_) {
          const copyEvent = event => {
            if (event.clipboardData) { event.clipboardData.setData("text/plain", text); event.preventDefault(); }
          };
          document.addEventListener("copy", copyEvent);
          let copied = false;
          try { copied = document.execCommand("copy"); } catch (_) { /* Clipboard permissions vary by wrapper origin. */ }
          finally { document.removeEventListener("copy", copyEvent); }
          message(copied ? "Run details copied." : "Clipboard unavailable. Select the run details to copy them.", !copied);
        }
      });
      copy.classList.add("evx-console-run-copy");
      header.append(back, el("h4", "Run details"), copy);
      const outcome = el("p", null, "run-outcome");
      const title = el("h4", null, "run-program");
      const meta = el("dl", null, "run-meta");
      const raw = el("pre", null, "run-message");
      detail.append(header, outcome, title, meta, el("h5", "Run message"), raw);
      panel.dataset.detailOpen = "false"; panel.append(column, detail); parent.append(empty, panel);
      let selected = null, items = new Map(), signature = null, shownDetail = null;
      function select(key, activate) {
        const row = items.get(key);
        if (!row) return;
        selected = key;
        for (const child of list.children) child.setAttribute("aria-pressed", String(child.dataset.evxKey === key));
        const nextDetail = JSON.stringify(row);
        if (shownDetail !== nextDetail) {
          shownDetail = nextDetail;
          title.textContent = row.program;
          outcome.textContent = statusName(row.status); outcome.dataset.outcome = row.status || "unknown";
          const fields = [["Program", row.program], ["Trigger", triggerName(row.trigger)], ["CPU time", row.cpu_seconds > 0 ? cpuTime(row.cpu_seconds) : "Unavailable"],
            ["Peak memory", row.peak_rss > 0 ? mib(row.peak_rss) : "Unavailable"], ["Started", utc(row.started_unix)], ["Finished", utc(row.finished_unix)],
            ["Xite", xiteLink(row.xite)]];
          if (row.job) fields.push(["Job", row.job]);
          if (row.occurrence) fields.push(["Occurrence", row.occurrence]);
          meta.replaceChildren(...fields.map(([label,value]) => {
            const pair = el("div"); const dd = el("dd"); dd.append(value); pair.append(el("dt",label),dd); return pair;
          }));
          raw.textContent = typeof row.message === "string" && row.message.length ? row.message : "No message recorded.";
        }
        if (activate) {
          panel.dataset.detailOpen = "true";
          if (back.getClientRects().length) back.focus({preventScroll:true});
        }
      }
      return function update(input, xite, jobs) {
        const next = JSON.stringify([input,xite,jobs && jobs.map(row => [row.job,row.last_occurrence])]);
        if (next === signature) return;
        signature = next;
        const focusKey = list.contains(document.activeElement) && document.activeElement.dataset.evxKey;
        const old = new Map(Array.from(list.children, node => [node.dataset.evxKey,node]));
        const duplicates = new Map(); items = new Map();
        for (const original of rows(input)) {
          const row = Object.assign({xite},original);
          if (!row.job && row.occurrence && jobs) row.job = (jobs.find(job => job.last_occurrence === row.occurrence) || {}).job;
          const identity = JSON.stringify([row.xite,row.program,row.trigger,row.occurrence,row.started_unix,row.finished_unix,row.artifact_sha256,row.input_digest,row.status,row.message,row.cpu_seconds,row.peak_rss]);
          const duplicate = duplicates.get(identity) || 0;
          duplicates.set(identity, duplicate + 1);
          const key = identity + "/" + duplicate;
          items.set(key,row);
          let item = old.get(key);
          if (!item) {
            item = button("", () => select(key,true), key); item.classList.add("evx-console-run-item");
            const icon = el("span",row.status === "ok" ? "✓" : "!","run-icon"); icon.setAttribute("aria-hidden","true");
            const time = utc(row.started_unix);
            item.append(icon,el("strong",row.program,"run-name"),el("span",[row.xite,triggerName(row.trigger)].filter(Boolean).join(" / "),"run-subtitle"),el("time",time.slice(11,19),"run-time"));
            item.dataset.outcome = row.status || "unknown";
            item.setAttribute("aria-label",[row.program,statusName(row.status),time].join(", "));
          }
          const expected = list.children[items.size-1];
          if (expected !== item) list.insertBefore(item,expected || null);
          old.delete(key);
        }
        for (const unused of old.values()) unused.remove();
        panel.hidden = !items.size; empty.hidden = !!items.size;
        count.textContent = items.size + (items.size === 1 ? " run" : " runs") + " · Times in UTC";
        if (!items.has(selected)) { selected = items.keys().next().value; panel.dataset.detailOpen = "false"; }
        if (selected) select(selected,false);
        if (focusKey && !list.contains(document.activeElement)) {
          const target = Array.from(list.children).find(node => node.dataset.evxKey === focusKey) || list.querySelector('[aria-pressed="true"]');
          if (target) target.focus({preventScroll:true});
        }
      };
    }
    const currentHistory = runInspector(history.contents);
    const globalLive = section("Running and queued"), globalSchedule = section("Scheduled"), globalHistory = section("Recent runs");
    const globalError = el("p", null, "error");
    const updateGlobalHistory = runInspector(globalHistory.contents);
    all.append(globalError,globalHistory.node,globalLive.node,globalSchedule.node);
    function renderGlobal(data) {
      globalError.hidden = !data.error; globalError.textContent = data.error || "";
      for (const area of [globalLive,globalSchedule,globalHistory]) area.node.hidden = !!data.error;
      if (data.error) return;
      paint(globalLive.contents,[data.running,data.queued],() => [liveRows(data,true)]);
      paint(globalSchedule.contents,data.scheduled,() => {
        const queue = rows(data.scheduled);
        return [queue.length ? table(["Xite", "Job", "Program", "Next due", "State"], queue.map(r => [xiteLink(r.xite), r.job, r.program, utc(r.next_due_unix), words(r.waiting_reason) || "Ready"])) : el("p", "No scheduled jobs.", "empty")];
      });
      updateGlobalHistory(rows(data.runs));
    }
    function renderQuota(xite, inspect, usage) {
      const grant = inspect.grant, host = inspect.host && inspect.host.ceiling, defaults = inspect.effective && inspect.effective.limits;
      const asked = inspect.requested && inspect.requested.limits;
      if (!editing || editing.xite !== xite) {
        const form = el("form", null, "limits");
        const storage = el("p", null, "usage");
        const cells = {}, changes = new Map();
        const controls = fields.map(([key, label, suffix, divisor, minimum]) => {
          const input = el("input", null, "limit-input");
          input.type = "number"; input.min = String(minimum / divisor); input.step = key === "host_calls" || key === "fuel" ? "1" : "any";
          input.setAttribute("aria-label", label + (suffix ? " in " + suffix : ""));
          const signed = el("span"), ceiling = el("span"), granted = el("span");
          cells[key] = {input, signed, ceiling, granted};
          input.addEventListener("input", () => {
            if (!changes.size) editing.draftGrant = editing.binding;
            if (!changes.has(key)) changes.set(key, editing.grant && editing.grant.limits[key]);
            if (input.value !== "" && Number(input.value) * divisor === changes.get(key)) changes.delete(key);
            editing.save.disabled = !changes.size;
          });
          return [label + (suffix ? " (" + suffix + ")" : ""), signed, ceiling, granted, input];
        });
        const save = el("button", "Save limits", "button"); save.type = "submit";
        const restore = button("Use signed defaults", () => {
          if (!canAct(xite) || !editing.defaults || !active(editing.grant)) return;
          editing.draftGrant = editing.binding;
          fields.forEach(([key,,,divisor]) => {
            const target = editing.defaults[key];
            if (!Number.isFinite(target)) return;
            cells[key].input.value = String(target / divisor);
            if (target === editing.grant.limits[key]) changes.delete(key);
            else changes.set(key, editing.grant.limits[key]);
          });
          save.disabled = !changes.size;
          message(changes.size ? "Signed defaults loaded within the host ceiling. Save limits to apply." : "The grant already uses the signed defaults.");
        });
        const undo = button("Discard edits", () => { changes.clear(); renderQuota(xite, snapshot.inspect, snapshot.usage); message(""); });
        const actions = el("div", null, "actions"); actions.append(save, restore, undo);
        form.append(storage, table(["Resource", "Signed request", "Host ceiling", "Current grant", "New limit"], controls), actions);
        form.addEventListener("submit", e => { e.preventDefault(); act(xite, () => saveQuota(xite), "Resource limits saved."); });
        quota.contents.replaceChildren(form); editing = {xite, changes, cells, save, restore, undo, storage};
      }
      Object.assign(editing, {grant, defaults, binding: JSON.stringify([inspect.declaration_digest, grant && grant.generation])});
      const used = !usage.error && Number.isFinite(usage.used_bytes) ? mib(usage.used_bytes) : "unavailable";
      editing.storage.textContent = "Workspace used: " + used + (Number.isFinite(usage.entries) ? " · " + usage.entries + " entries" : "") + (usage.error ? " · " + usage.error : "");
      const editable = active(grant) && !!grant.limits && !!host;
      fields.forEach(([key,, ,divisor]) => {
        const {signed, ceiling, granted, input} = editing.cells[key];
        signed.textContent = metric(asked,key,divisor,""); ceiling.textContent = metric(host,key,divisor,"");
        granted.textContent = metric(grant && grant.limits,key,divisor,""); input.disabled = !editable;
        if (host && Number.isFinite(host[key])) input.max = String(host[key] / divisor);
        const current = editable ? String(grant.limits[key] / divisor) : "";
        if (!editing.changes.has(key) && input.value !== current) input.value = current;
      });
      editing.save.disabled = !editable || !editing.changes.size; editing.restore.disabled = !editable || !defaults;
      editing.undo.disabled = !editable;
    }
    async function saveQuota(xite) {
      const editor = editing, selected = snapshot.inspect;
      if (!editor || !editor.changes.size || !canAct(xite)) throw new Error("No changes to save.");
      const changes = new Map(editor.changes);
      const values = new Map(fields.filter(([key]) => changes.has(key)).map(([key]) => [key, editor.cells[key].input.value]));
      const fresh = checkResponse(await request("evxInspect", {xite}));
      if (!canAct(xite) || !active(fresh.grant) || fresh.declaration_digest !== selected.declaration_digest ||
          fresh.grant.generation !== selected.grant.generation || editor.draftGrant !== JSON.stringify([fresh.declaration_digest, fresh.grant.generation])) {
        throw new Error("The declaration or grant changed. Discard edits and review the current limits before saving.");
      }
      const limits = Object.assign({},fresh.grant.limits);
      for (const [key,label,,divisor,minimum] of fields) {
        if (!changes.has(key)) continue;
        if (changes.get(key) !== limits[key]) throw new Error(label + " changed on this node. Discard edits and review its current value.");
        const raw = values.get(key), value = Number(raw) * divisor;
        if (raw.trim() === "" || !Number.isFinite(value) || value < minimum || value > fresh.host.ceiling[key] ||
            (!key.endsWith("seconds") && !Number.isSafeInteger(value))) throw new Error("Enter a valid " + label.toLowerCase() + " within the host ceiling.");
        limits[key] = value;
      }
      if (limits.host_call_seconds > limits.wall_seconds) throw new Error("Host call time must fit within the run time limit.");
      const result = checkResponse(await request("evxSetLimits", {
        xite, limits, expected_generation: fresh.grant.generation, expected_limits_generation: fresh.grant.limits_generation
      }));
      if (editing === editor) {
        for (const [key,,,divisor] of fields) {
          if (changes.has(key) && Number(editor.cells[key].input.value) * divisor === limits[key]) editor.changes.delete(key);
        }
      }
      return result;
    }
    function renderSite(xite, inspect, status, usage, activity) {
      const decl = inspect.declaration || {}, grant = inspect.grant || status.grant, on = active(grant);
      const verified = inspect.integrity === "verified" && !!inspect.declaration_digest;
      const required = inspect.require_verified_source === true;
      const blocked = p => required && !(p && p.source && p.source.status === "verified" && p.source.fingerprint);
      const binding = inspect.source_digest ? {source_digest:inspect.source_digest} : {};
      const absent = /no evx section/i.test(inspect.error || "");
      const available = !inspect.error;
      const tracker = wrapper.evxTrackerConsent(inspect);
      const mobile = inspect.host && inspect.host.mobile_interpreter === true;
      // Mobile terminals are approved per launch. Only the other programs
      // listed in the inspected grant request can be enabled together.
      const canEnable = !mobile || rows(inspect.requested && inspect.requested.programs).length > 0;
      const needsReview = on && (grant.covers_declaration === false || (tracker && tracker.review));
      paint(summary.contents, [xite,inspect.error,inspect.integrity,inspect.declaration_digest,inspect.require_verified_source,canEnable,tracker && tracker.canEnable,inspect.tracker_signer,inspect.tracker_feeds,inspect.tracker_feeds_error,grant,status.running,status.reasons,status.error,status.host], () => {
        const addr = el("p", xite, "address");
        const lines = [addr];
        if (inspect.error) lines.push(el("p", absent ? "This xite has no EVX declaration." : inspect.error, absent ? "empty" : "error"));
        if (status.error && status.error !== inspect.error) lines.push(el("p", status.error, "error"));
        if (available || grant) {
          const state = grant && grant.expired ? "Grant expired" : on ? (needsReview ? "Enabled · review changes" : "Enabled") : "EVX is off";
          lines.push(el("p", state + (status.running ? " · Running" : ""), "state"));
          if (tracker) {
            // This renderer inserts URL text only after HTML escaping. Share it
            // with the prompt so the Console presents the same signed groups.
            const template = document.createElement("template");
            template.innerHTML = wrapper.evxTrackerFeedHtml(tracker);
            lines.push(template.content);
          }
          if (inspect.tracker_signer) lines.push(el("p", "Tracker signer: " + inspect.tracker_signer, "detail"));
          if (inspect.integrity && !verified) lines.push(el("p", "Declaration integrity: " + words(inspect.integrity), "error"));
          if (status.host && status.host.execution === false) lines.push(el("p", status.host.reason || "This host cannot run EVX programs.", "detail"));
          if (typeof inspect.require_verified_source === "boolean") {
            const label = el("label", null, "source-policy");
            const toggle = el("input"); toggle.type = "checkbox"; toggle.checked = required;
            toggle.dataset.evxKey = "evxSetSourcePolicy";
            toggle.addEventListener("change", () => {
              if (busy || !canAct(xite)) { toggle.checked = required; return; }
              toggle.disabled = true;
              act(xite, async () => {
                const result = await request("evxSetSourcePolicy", {xite, required: !required});
                if (result.error) toggle.checked = required;
                return result;
              }, "Source policy saved.").finally(() => { toggle.disabled = false; });
            });
            label.append(toggle, "Require verified source");
            lines.push(label, el("p", "Each changed build must match before it can run. The xite can request a check and a match can resume jobs you already approved.", "detail"));
          }
          const actions = el("div", null, "actions");
          if (verified && canEnable && (!tracker || tracker.canEnable) && (!on || needsReview)) actions.append(consent(on ? "Review changes" : "Review and enable EVX", xite, "evxRequest"));
          if (on) actions.append(consent("Turn off EVX", xite, "evxRequestRevoke"));
          if (rows(status.jobs).some(job => /uncertain|recovery|interrupted|reconcil|quarant/.test(job.paused_reason || "")) || rows(status.runs).some(run => run.status === "effect_unknown")) {
            actions.append(consent("Recover workspace", xite, "evxRecoverWorkspace"));
          }
          if (actions.childElementCount) lines.push(actions);
        }
        return lines;
      });
      currentActivity.node.hidden = !available && !rows(activity.running).length && !rows(activity.queued).length;
      paint(currentActivity.contents,[activity.error,activity.running,activity.queued],() => [activity.error ? el("p",activity.error,"error") : liveRows(activity,false)]);
      programs.node.hidden = !available; jobs.node.hidden = !available && !rows(status.jobs).length;
      quota.node.hidden = !available; history.node.hidden = !available && !rows(status.runs).length;
      if (available) {
        paint(programs.contents, [xite, decl.programs, grant, status.host, inspect.host, inspect.integrity, tracker && tracker.ready, needsReview, required, binding], () => {
          const entries = Object.entries(decl.programs || {});
          for (const id of reviews.keys()) if (!Object.hasOwn(decl.programs || {}, id)) reviews.delete(id);
          if (!entries.length) return [el("p", "No programs declared.", "empty")];
          const cards = entries.map(([id,p]) => {
            const article = el("article", null, "program"); article.append(el("h4",id));
            if (!p.usable) { article.append(el("p",rows(p.reasons).join(" · ") || "Unavailable", "detail")); return article; }
            article.append(el("p",[p.runtime_profile, ...rows(p.capabilities)].filter(Boolean).join(" · "),"detail"));
            if (p.entry) article.append(el("p", p.entry.path || p.entry, "path"));
            if (p.source) {
              let review = reviews.get(id);
              if (!review || review.fingerprint !== p.source.fingerprint || review.status !== p.source.status) {
                review = {fingerprint:p.source.fingerprint, status:p.source.status};
                review.node = sourceReview(wrapper, xite, id, p.source, (state, checked) => {
                  if (sourceLabels.has(state)) review.status = state;
                  if (state === "error") {
                    reviews.delete(id);
                    mounted.delete(programs.contents);
                  }
                  if (checked && canAct(xite)) refresh();
                });
                reviews.set(id, review);
              }
              article.append(review.node);
            }
            if (blocked(p)) article.append(el("p", "Verified source is required to run this program.", "detail"));
            const session = wrapper.evxSessionConsent(p);
            const onceOnly = mobile && session;
            if (p.limits) {
              const limits = el("details", null, "program-limits");
              limits.dataset.evxDetail = id;
              const label = el("summary", "Program limits");
              label.dataset.evxKey = "program-limits/" + id;
              const noGrant = onceOnly ? "Not applicable" : "No active grant";
              limits.append(label, table(["Resource", "Signed request", "Allow-once token", "Enabled xite grant"],
                fields.map(([key, resource, suffix, divisor]) => [
                  resource,
                  metric(p.limits, key, divisor, suffix),
                  p.allow_run_once ? metric(p.effective_limits, key, divisor, suffix) : "Not requested",
                  on && !onceOnly ? metric(grant.limits, key, divisor, suffix) : noGrant
                ])));
              const note = onceOnly ? "Each terminal session requires Allow once. The xite grant does not apply." :
                "An allow-once token uses the program request within the host ceiling. Runs and jobs under an enabled xite use its current grant.";
              limits.append(el("p", note, "detail"));
              article.append(limits);
            }
            const trackerProgram = rows(p.capabilities).includes("trackers.refresh");
            if (session) {
              const template = document.createElement("template");
              template.innerHTML = wrapper.evxSessionHtml(session, inspect.host);
              article.append(template.content);
              article.append(el("p", session.error || "Start an interactive session from the xite.", "detail"));
            } else if (verified && p.allow_run_once && (!trackerProgram || (tracker && tracker.ready)) && (!status.host || status.host.execution !== false)) {
              const programCovered = !trackerProgram && rows(p.capabilities).every(cap => rows(grant && grant.capabilities).includes(cap)) && rows(grant && grant.runtime_profiles).includes(p.runtime_profile);
              const run = on && grant.allow_run_once && (!needsReview || programCovered)
                ? commandButton("Run once",xite,"evxRunOnce",{program:id, ...binding},"Run completed.")
                : consent("Review and run once",xite,"evxRequest",id);
              run.disabled = blocked(p);
              article.append(run);
            }
            return article;
          });
          if (entries.some(([,p]) => p.source && p.source.fingerprint)) cards.unshift(el("p", sourceNotice, "detail"));
          return cards;
        });
        renderQuota(xite,inspect,usage);
      }
      const requestedCaps = inspect.requested && inspect.requested.capabilities;
      paint(jobs.contents, [xite,decl.jobs,decl.programs,status.jobs,grant,verified,tracker && tracker.ready,needsReview,requestedCaps,required,binding], () => {
        const live = rows(status.jobs), declared = Object.entries(decl.jobs || {});
        const ids = new Set([...declared.map(([id]) => id), ...live.map(job => job.job)]);
        if (!ids.size) return [el("p", "No jobs declared.", "empty")];
        return [table(["Job", "Schedule", "Next due", "State", "Actions"], Array.from(ids, id => {
          const d = Object.prototype.hasOwnProperty.call(decl.jobs || {},id) ? decl.jobs[id] : {}, job = live.find(r => r.job === id);
          const actions = el("div",null,"actions");
          if (job && on && d.usable !== false) {
            const paused = !!job.paused_reason || !job.enabled;
            actions.append(commandButton(paused ? "Resume" : "Pause",xite,paused ? "evxJobResume" : "evxJobPause",{job:id},paused ? "Job resumed." : "Job paused."));
            const program = (decl.programs || {})[d.program || job.program];
            const needsTracker = program && rows(program.capabilities).includes("trackers.refresh");
            const otherJobCovered = program && !needsTracker && Array.isArray(requestedCaps) &&
              requestedCaps.every(cap => cap === "trackers.refresh" || rows(grant.capabilities).includes(cap)) && rows(grant.runtime_profiles).includes(program.runtime_profile);
            if (!paused && verified && grant.allow_background && (!needsReview || otherJobCovered) && (!needsTracker || (tracker && tracker.ready))) {
              const run = commandButton("Run now",xite,"evxRunJob",{job:id, ...binding},"Job completed.");
              run.disabled = blocked(program);
              actions.append(run);
            }
          }
          return [id + (d.program || (job && job.program) ? " · " + (d.program || job.program) : ""), schedule(d.schedule || (job && job.schedule)), job ? utc(job.next_due_unix) : "Unscheduled",
            d.usable === false ? rows(d.reasons).join(" · ") : job ? words(job.paused_reason || job.waiting_reason) || "Ready" : "Awaiting grant", actions];
        }))];
      });
      currentHistory(rows(status.runs), xite, rows(status.jobs));
    }
    function stopPoll() { clearTimeout(timer); timer = null; }
    async function refresh() {
      if (!visible || destroyed) return;
      stopPoll(); const generation = ++stamp, global = scope.value === "all", xite = bound();
      local.hidden = global; all.hidden = !global;
      if (window.ui_restrict) {
        top.hidden = true; local.hidden = true; all.hidden = true; message("EVX controls are available on the local node."); return;
      }
      try {
        if (global) {
          const activity = await request("evxActivity", {});
          if (generation === stamp) renderGlobal(activity);
        } else if (!xite) {
          local.hidden = true; message("Waiting for xite information.");
        } else {
          if (address !== xite) { address = xite; editing = null; snapshot = null; reviews.clear(); local.hidden = true; message(""); }
          const [inspect,status,usage,activity] = await Promise.all(["evxInspect","evxStatus","evxWorkspaceUsage","evxActivity"].map(cmd => request(cmd,{xite})));
          if (generation !== stamp || bound() !== xite) return;
          local.hidden = false; snapshot = {inspect,status,usage}; renderSite(xite,inspect,status,usage,activity);
        }
      } catch (err) { if (generation === stamp) message(err.message || String(err),true); }
      finally { if (generation === stamp && visible && !paused) timer = setTimeout(refresh,10000); }
    }
    scope.addEventListener("change", () => { container.scrollTop = 0; message(""); refresh(); });
    function hide() { visible = false; ++stamp; stopPoll(); }
    return {
      show() { if (destroyed) return; visible = true; refresh(); },
      hide,
      destroy() { hide(); destroyed = true; container.replaceChildren(); }
    };
  };
})();
