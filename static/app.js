document.addEventListener("DOMContentLoaded", () => {
    const scanForm = document.querySelector("[data-scan-form]");
    const overlay = document.getElementById("loadingOverlay");
    const submitButton = scanForm?.querySelector("button[type='submit']");
    const defaultButtonText = submitButton?.textContent?.trim() || "Scan";

    if (!scanForm || !overlay || !submitButton) {
        return;
    }

    const resetLoadingState = () => {
        overlay.classList.remove("is-visible");
        overlay.setAttribute("aria-hidden", "true");
        submitButton.disabled = false;
        submitButton.textContent = defaultButtonText;
    };

    scanForm.addEventListener("submit", () => {
        overlay.classList.add("is-visible");
        overlay.setAttribute("aria-hidden", "false");
        submitButton.disabled = true;
        submitButton.textContent = "Scanning...";
    });

    window.addEventListener("pageshow", resetLoadingState);
});
