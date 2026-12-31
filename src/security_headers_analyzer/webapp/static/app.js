// Small conveniences only: every page and form also works without this script.
"use strict";

// ---- forms: confirm destructive actions, send once, submit on change ----
document.addEventListener("submit", (event) => {
  const form = event.target;
  if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
    event.preventDefault();
    return;
  }
  if (form.method === "post") {
    for (const button of form.querySelectorAll("button")) button.disabled = true;
  }
});
window.addEventListener("pageshow", () => {
  // the browser's Back button can restore a page with its buttons still disabled
  for (const button of document.querySelectorAll("form button:disabled")) button.disabled = false;
});
document.addEventListener("change", (event) => {
  if (event.target.matches("[data-autosubmit]")) event.target.form.submit();
  if (event.target.name === "when") showScheduleFields();
});

// ---- schedule form: show only the fields the chosen kind needs ----
function showScheduleFields() {
  const chosen = document.querySelector('input[name="when"]:checked');
  if (!chosen) return;
  for (const part of document.querySelectorAll("[data-for]")) {
    part.hidden = !part.dataset.for.split(" ").includes(chosen.value);
  }
}
showScheduleFields();

// ---- chart tooltips (pointer and keyboard) ----
const tip = document.getElementById("tip");
function showTip(event) {
  const mark = event.target.closest ? event.target.closest("[data-tip]") : null;
  tip.hidden = !mark;
  if (!mark) return;
  tip.textContent = mark.dataset.tip;
  const box = mark.getBoundingClientRect();
  const left = box.left + box.width / 2 - tip.offsetWidth / 2;
  tip.style.left = Math.max(8, Math.min(left, window.innerWidth - tip.offsetWidth - 8)) + "px";
  tip.style.top = Math.max(8, box.top - tip.offsetHeight - 6) + "px";
}
document.addEventListener("pointerover", showTip);
document.addEventListener("focusin", showTip);
document.addEventListener("focusout", () => { tip.hidden = true; });
window.addEventListener("scroll", () => { tip.hidden = true; }, { passive: true });

// ---- live regions: refresh quickly while a scan is open, slowly otherwise ----
function refreshLater() {
  const region = document.querySelector("[data-live]");
  if (region) setTimeout(refresh, region.dataset.live === "busy" ? 1500 : 15000);
}
async function refresh() {
  const region = document.querySelector("[data-live]");
  // do not pull a table, button or open section away from someone who is using it
  const inUse = region.contains(document.activeElement) || region.querySelector("details[open]");
  if (!document.hidden && !inUse) {
    try {
      const response = await fetch(location.href, { headers: { "X-Refresh": "1" } });
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      if (response.redirected) {
        location.reload(); // signed out in the meantime: show the sign-in page
        return;
      }
      const fresh = response.ok && page.getElementById(region.id);
      if (fresh && fresh.innerHTML !== region.innerHTML) {
        region.replaceWith(document.adoptNode(fresh));
        tip.hidden = true;
      }
    } catch {
      // the server is stopped or restarting: keep the page and try again later
    }
  }
  refreshLater();
}
refreshLater();

// ---- after a rejected form: go to the first field that needs attention ----
const invalid = document.querySelector("[aria-invalid]");
if (invalid) {
  invalid.scrollIntoView({ block: "center" });
  invalid.focus({ preventScroll: true });
}
