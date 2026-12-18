(() => {
  "use strict";
  const byId = id => document.getElementById(id);
  const form = byId("settings");
  const search = byId("search");
  const picker = byId("category");
  const review = byId("review");
  const pending = byId("pending");
  const saveBar = byId("bottom-save");
  const restartBar = byId("bottom-restart");
  const changed = new Set();
  const words = text => text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const groups = Array.from(form.querySelectorAll("section"), section => {
    const link = document.querySelector('nav a[href="#' + section.id + '"]');
    const title = section.querySelector("h2").textContent;
    const rows = Array.from(section.querySelectorAll(".setting, .identities-item"), row => {
      // Match the category, label, help, option names and legacy key names.
      // Do not index CSRF tokens, identity addresses or private field values.
      const copy = row.querySelector(".copy, .title") || row;
      const choices = Array.from(row.querySelectorAll("option, button[name=action]"), el => el.textContent);
      const index = words([title, row.dataset.key, row.dataset.aliases, copy.innerText, ...choices].join(" "));
      return {row, index, waiting: !!row.querySelector(".pending")};
    });
    return {section, rows, link};
  });
  let active = groups[0].section.id;
  let mode = "category";

  function visible(item, terms) {
    if (mode === "review") return changed.has(item.row);
    if (mode === "pending") return item.waiting;
    if (mode === "search") {
      return terms.length > 0 && terms.every(term => item.index.some(word => word.startsWith(term)));
    }
    return true;
  }

  function resultsLabel(total) {
    if (mode === "review") return "Unsaved changes";
    if (mode === "pending") return "Waiting for restart";
    if (total === 0) return "No matching settings";
    return total === 1 ? "1 result" : total + " results";
  }

  function show() {
    const terms = words(search.value);
    const browsing = mode === "category";
    let total = 0;
    for (const {section, rows, link} of groups) {
      const selected = browsing && section.id === active;
      let count = 0;
      for (const item of rows) {
        item.row.hidden = !visible(item, terms);
        if (!item.row.hidden) count++;
      }
      section.hidden = !count || (browsing && !selected);
      if (selected) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
      link.querySelector("span").textContent = count;
      total += count;
    }
    picker.value = browsing ? active : "";
    byId("results").parentElement.hidden = browsing;
    byId("clear").textContent = mode === "search" ? "Clear search" : "Back to settings";
    byId("results").textContent = resultsLabel(total);
    review.setAttribute("aria-pressed", String(mode === "review"));
  }

  function navigate(next, id = active) {
    active = groups.find(g => g.section.id === id)?.section.id || groups[0].section.id;
    mode = next;
    if (mode !== "search") search.value = "";
    show();
    globalThis.scrollTo(0, 0);
  }

  function openCategory(id) {
    history.replaceState(null, "", "#" + id);
    navigate("category", id);
  }

  for (const {section, link} of groups) {
    link.addEventListener("click", event => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      openCategory(section.id);
    });
  }
  picker.addEventListener("change", () => openCategory(picker.value));
  globalThis.addEventListener("hashchange", () => navigate("category", location.hash.slice(1)));
  search.addEventListener("input", () => navigate(search.value.trim() ? "search" : "category"));
  search.addEventListener("keydown", event => {
    if (event.key !== "Enter" || event.isComposing || mode !== "search") return;
    event.preventDefault();
    const first = form.querySelector(".setting:not([hidden]) .field > :enabled");
    first?.focus();
  });
  byId("clear").addEventListener("click", () => {
    navigate("category");
    search.focus();
  });
  document.addEventListener("keydown", event => {
    if (event.ctrlKey || event.metaKey || event.altKey || event.isComposing) return;
    if (event.key === "Escape" && mode !== "category") {
      navigate("category");
      search.focus();
    }
    if (event.key === "/" && !event.target.matches("input, textarea, select")) {
      event.preventDefault();
      search.focus();
      search.select();
    }
  });

  const fields = [];
  function value(control) {
    return control.type === "checkbox" ? String(control.checked) : control.value;
  }
  function savedValue(control) {
    if (control.type === "checkbox") return String(control.defaultChecked);
    if (control.tagName === "SELECT") return control.querySelector("option[selected]").value;
    return control.defaultValue;
  }
  function update(event) {
    changed.clear();
    for (const {row, control, initial} of fields) {
      const current = value(control);
      const edited = current !== initial;
      if (edited) changed.add(row);
      row.classList.toggle("edited", edited);
      row.querySelector(".undo").hidden = !edited;
      // When the saved value is the default, Undo already does the same job.
      row.querySelector(".reset").hidden = initial === row.dataset.default || current === row.dataset.default;
    }
    const count = changed.size;
    review.textContent = "Review " + count + (count === 1 ? " change" : " changes");
    saveBar.hidden = !count;
    if (restartBar) restartBar.hidden = !!count;
    // Passing through the original value while typing must not remove
    // the field under the cursor. Refilter on commit or explicit undo.
    if (mode !== "review" || event?.type === "input") return;
    if (!count) navigate("category");
    else show();
  }
  function setValue(control, next) {
    if (control.type === "checkbox") control.checked = next === "true";
    else control.value = next;
    update();
    control.focus();
  }
  for (const row of form.querySelectorAll(".setting[data-default]")) {
    const control = row.querySelector(".field > *");
    if (control.disabled || control.readOnly) continue;
    const initial = savedValue(control);
    fields.push({row, control, initial});
    const label = row.querySelector("label").textContent;
    const reset = row.querySelector(".reset");
    reset.setAttribute("aria-label", "Reset " + label + " to default");
    reset.addEventListener("click", () => setValue(control, row.dataset.default));
    const undo = row.querySelector(".undo");
    undo.setAttribute("aria-label", "Undo change to " + label);
    undo.addEventListener("click", () => setValue(control, initial));
  }
  form.addEventListener("input", update);
  form.addEventListener("change", update);
  review.addEventListener("click", () => navigate(mode === "review" ? "category" : "review"));
  byId("discard").addEventListener("click", () => {
    if (confirm("Discard all unsaved changes?")) {
      form.reset();
      update();
    }
  });
  if (pending) {
    pending.hidden = false;
    pending.addEventListener("click", () => navigate(mode === "pending" ? "category" : "pending"));
  }

  // Reveal invalid inputs before the browser tries to focus them, even
  // when the operator switched sections after editing a numeric field.
  form.addEventListener("invalid", event => {
    if (event.target === form.querySelector(":invalid")) {
      openCategory(event.target.closest("section").id);
    }
  }, true);
  form.addEventListener("submit", event => {
    const action = event.submitter?.name === "action" ? event.submitter : null;
    if (!action && !changed.size) {
      event.preventDefault();
      return;
    }
    if (action && changed.size && !confirm("This action will discard unsaved changes. Continue?")) {
      event.preventDefault();
      return;
    }
    if (action?.dataset.confirm && !confirm(action.dataset.confirm)) {
      event.preventDefault();
      return;
    }
    // The linking flow redirects to a different xite. Do not carry a
    // Config fragment into that xite's URL.
    if (action?.value === "identityLinkStart") return;
    const origin = action || changed.values().next().value;
    form.setAttribute("action", "/Config#" + (mode === "category" ? active : origin.closest("section").id));
  });
  // A search or category switch never unmounts or disables an input.
  // Leave unchanged preferences out of the POST, including stale values
  // in another tab. Browsers without formdata submit the full form.
  form.addEventListener("formdata", ({formData}) => {
    formData.delete("_full");
    for (const {row, control} of fields) {
      if (formData.has("action") || !changed.has(row)) formData.delete(control.name);
      else if (control.type === "checkbox") formData.set(control.name, value(control));
      // Native number inputs also accept whole numbers written as 1e3 or 1000.0.
      else if (control.type === "number") formData.set(control.name, String(control.valueAsNumber));
    }
  });

  globalThis.addEventListener("pageshow", () => update());
  search.parentElement.hidden = false;
  picker.hidden = false;
  navigate("category", location.hash.slice(1));
  update();
})();
