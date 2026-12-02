// Served as /login.js on the waiting page. Waits for the emailed link to be approved, then continues.
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForApproval() {
  for (;;) {
    let status;
    try {
      const res = await fetch("/login/wait", { cache: "no-store" });
      status = (await res.json()).status;
    } catch {
      await pause(5000);
      continue;
    }
    const complete = document.querySelector('form[action="/login/complete"]');
    if (status === "approved") return complete.submit();
    // Another tab finished signing in; the shared cookie already carries the signed-in session.
    if (status === "signed_in") {
      const authz = new URLSearchParams(complete.elements.authz.value);
      authz.delete("prompt");
      return location.assign("/authorize?" + authz);
    }
    if (status === "gone") {
      const p = document.getElementById("wait-status");
      p.textContent = "This sign-in request has expired or was used up. Start again from the application.";
      p.hidden = false;
      return;
    }
    // A second tab on the same session displaces this wait; the pause keeps the two from spinning.
    await pause(1000);
  }
}

waitForApproval();
