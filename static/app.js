document.addEventListener("DOMContentLoaded", () => {
    initMobileNav();
    initFlashMessages();
    initPasswordToggles();
    initRegisterPasswordMatch();
    initCharacterCounters();
    initLivePostFilter();
    initDeleteConfirmations();
});

function initMobileNav() {
    const toggle = document.getElementById("nav-toggle");
    const menu = document.getElementById("nav-menu");
    if (!toggle || !menu) return;

    toggle.addEventListener("click", () => {
        const isOpen = menu.classList.toggle("is-open");
        toggle.setAttribute("aria-expanded", String(isOpen));
    });

    document.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && menu.classList.contains("is-open")) {
            menu.classList.remove("is-open");
            toggle.setAttribute("aria-expanded", "false");
            toggle.focus();
        }
    });
}

function initFlashMessages() {
    const flashes = document.querySelectorAll(".flash");
    flashes.forEach((flashEl) => {
        const closeBtn = flashEl.querySelector(".flash-close");
        const dismiss = () => {
            flashEl.style.opacity = "0";
            flashEl.style.transform = "translateY(-4px)";
            setTimeout(() => flashEl.remove(), 200);
        };

        if (closeBtn) {
            closeBtn.addEventListener("click", dismiss);
        }

        if (flashEl.classList.contains("flash-success")) {
            let timer = setTimeout(dismiss, 5500);
            flashEl.addEventListener("mouseenter", () => clearTimeout(timer));
            flashEl.addEventListener("mouseleave", () => {
                timer = setTimeout(dismiss, 3000);
            });
        }
    });
}

function initPasswordToggles() {
    const toggles = document.querySelectorAll(".password-toggle");
    toggles.forEach((btn) => {
        btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-target");
            const input = targetId ? document.getElementById(targetId) : null;
            if (!input) return;

            const isHidden = input.type === "password";
            input.type = isHidden ? "text" : "password";
            btn.textContent = isHidden ? "Hide" : "Show";
            btn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
        });
    });
}

function initRegisterPasswordMatch() {
    const form = document.getElementById("register-form");
    if (!form) return;

    const password = document.getElementById("password");
    const confirm = document.getElementById("confirm_password");
    const hint = document.getElementById("password-match-hint");
    if (!password || !confirm || !hint) return;

    const updateMatchState = () => {
        if (!confirm.value) {
            hint.textContent = "";
            hint.className = "form-hint";
            confirm.setCustomValidity("");
            return;
        }

        if (password.value === confirm.value) {
            hint.textContent = "Passwords match.";
            hint.className = "form-hint hint-ok";
            confirm.setCustomValidity("");
        } else {
            hint.textContent = "Passwords do not match yet.";
            hint.className = "form-hint hint-error";
            confirm.setCustomValidity("Passwords do not match.");
        }
    };

    password.addEventListener("input", updateMatchState);
    confirm.addEventListener("input", updateMatchState);
}

function initCharacterCounters() {
    const counters = document.querySelectorAll("[data-counter-for]");
    counters.forEach((counter) => {
        const inputId = counter.getAttribute("data-counter-for");
        const max = Number(counter.getAttribute("data-max") || 0);
        const showWords = counter.getAttribute("data-words") === "true";
        const field = inputId ? document.getElementById(inputId) : null;
        if (!field) return;

        const updateCounter = () => {
            const value = field.value || "";
            const length = value.length;
            const formattedLen = length.toLocaleString();
            const formattedMax = max.toLocaleString();

            if (showWords) {
                const words = value.trim() ? value.trim().split(/\s+/).length : 0;
                counter.textContent = `${words.toLocaleString()} word${words === 1 ? "" : "s"} \u00b7 ${formattedLen} / ${formattedMax}`;
            } else {
                counter.textContent = `${formattedLen} / ${formattedMax}`;
            }
        };

        updateCounter();
        field.addEventListener("input", updateCounter);
    });
}

function initLivePostFilter() {
    const searchInput = document.getElementById("post-search-input");
    const grid = document.getElementById("posts-grid");
    const countLabel = document.getElementById("posts-count-label");
    const emptyState = document.getElementById("live-search-empty");
    if (!searchInput || !grid) return;

    // Only live-filter on the full unfiltered index page so all posts are in the DOM.
    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get("q")) return;

    const cards = Array.from(grid.querySelectorAll(".post-card"));
    if (cards.length === 0) return;

    searchInput.addEventListener("input", () => {
        const term = searchInput.value.trim().toLowerCase();
        let visibleCount = 0;

        cards.forEach((card) => {
            const haystack = card.getAttribute("data-search") || "";
            const matches = !term || haystack.includes(term);
            card.classList.toggle("hidden", !matches);
            if (matches) visibleCount += 1;
        });

        if (countLabel) {
            if (term) {
                countLabel.textContent = `Showing ${visibleCount} matching post${visibleCount === 1 ? "" : "s"}`;
            } else {
                countLabel.textContent = `${cards.length} published post${cards.length === 1 ? "" : "s"}`;
            }
        }

        if (emptyState) {
            emptyState.classList.toggle("hidden", visibleCount > 0);
        }
        grid.classList.toggle("hidden", visibleCount === 0);
    });
}

function initDeleteConfirmations() {
    const confirmForms = document.querySelectorAll("form[data-confirm]");
    if (confirmForms.length === 0) return;

    confirmForms.forEach((form) => {
        form.addEventListener("submit", (event) => {
            if (form.dataset.confirmed === "true") return;
            event.preventDefault();

            const message =
                form.getAttribute("data-confirm") ||
                "Are you sure you want to proceed?";
            openConfirmModal(message, () => {
                form.dataset.confirmed = "true";
                form.submit();
            });
        });
    });
}

function openConfirmModal(message, onConfirm) {
    const existing = document.getElementById("confirm-modal-backdrop");
    if (existing) existing.remove();

    const previouslyFocused = document.activeElement;

    const backdrop = document.createElement("div");
    backdrop.id = "confirm-modal-backdrop";
    backdrop.className = "modal-backdrop";
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");
    backdrop.setAttribute("aria-labelledby", "confirm-modal-title");

    const dialog = document.createElement("div");
    dialog.className = "modal-dialog";

    const heading = document.createElement("h2");
    heading.id = "confirm-modal-title";
    heading.textContent = "Confirm Deletion";

    const body = document.createElement("p");
    body.textContent = message;

    const actions = document.createElement("div");
    actions.className = "modal-actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-outline btn-sm";
    cancelBtn.textContent = "Cancel";

    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = "btn btn-danger btn-sm";
    confirmBtn.textContent = "Delete";

    actions.append(cancelBtn, confirmBtn);
    dialog.append(heading, body, actions);
    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);

    const closeModal = () => {
        document.removeEventListener("keydown", handleKeyDown);
        backdrop.remove();
        if (previouslyFocused && typeof previouslyFocused.focus === "function") {
            previouslyFocused.focus();
        }
    };

    const handleKeyDown = (event) => {
        if (event.key === "Escape") {
            closeModal();
        }
    };

    document.addEventListener("keydown", handleKeyDown);
    cancelBtn.addEventListener("click", closeModal);
    backdrop.addEventListener("click", (event) => {
        if (event.target === backdrop) closeModal();
    });
    confirmBtn.addEventListener("click", () => {
        closeModal();
        onConfirm();
    });

    cancelBtn.focus();
}
