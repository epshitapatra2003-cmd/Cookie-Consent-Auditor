"""Tkinter interface for the Cookie Consent Auditor."""

import io
import queue
import threading
import tkinter as tk
from contextlib import redirect_stderr, redirect_stdout
from tkinter import messagebox, ttk

from main import SUMMARY_PATH, normalize_url, run_audit


def _audit_worker(events, url, run_experiments):
    """Run the existing backend off the UI thread and return one queue event."""
    try:
        # The backend prints extensive scan details. Keep those off the Tk window
        # and support launches where stdout/stderr are not attached to a console.
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            report = run_audit(url, run_experiments=run_experiments)
    except Exception as error:
        events.put(("error", str(error)))
    else:
        events.put(("success", report))


def format_audit_results(report):
    """Turn the backend report into a concise, readable GUI summary."""
    consent = report.get("consent") or {}
    diagnostics = report.get("diagnostics") or {}
    monitoring = report.get("cookie_monitor") or {}
    risk = report.get("risk_analysis") or {}
    alerts = report.get("alerts") or {}
    dashboard = report.get("dashboard") or {}
    pdf = report.get("pdf_report") or {}
    experiments = report.get("experiments") or []

    lines = [
        "AUDIT RESULTS",
        "=" * 56,
        f"Website: {report.get('website', 'Unknown')}",
        f"Cookies found: {report.get('cookie_count', 0)}",
        f"Cookie monitoring: {monitoring.get('status', 'unknown').replace('_', ' ').title()}",
        f"Consent banner: {'Detected' if consent.get('banner_present') else 'Not detected'}",
        f"Consent platform: {consent.get('platform') or 'Not identified'}",
        f"Consent controls found: {len(diagnostics.get('consent_controls') or [])}",
        f"Consent experiments: {'Run' if report.get('experiments_requested') else 'Skipped'}",
    ]

    if report.get("cookie_scan_error"):
        lines.append(f"Cookie scan note: {report['cookie_scan_error']}")
    if consent.get("error"):
        lines.append(f"Consent scan note: {consent['error']}")
    if diagnostics.get("error"):
        lines.append(f"Consent diagnostics note: {diagnostics['error']}")

    for experiment in experiments:
        choice = experiment.get("choice", "experiment").replace("_", " ").title()
        clicked = "action completed" if experiment.get("button_clicked") else "action not completed"
        before = experiment.get("cookie_count_before")
        after = experiment.get("cookie_count_after")
        counts = ""
        if before is not None or after is not None:
            counts = f"; cookies {before if before is not None else '?'} → {after if after is not None else '?'}"
        lines.append(f"  {choice}: {clicked}{counts}")
        if experiment.get("saved_file"):
            lines.append(f"    Results: {experiment['saved_file']}")
        if experiment.get("error"):
            lines.append(f"    Note: {experiment['error']}")

    findings = risk.get("findings") or []
    alert_count = alerts.get("alert_count", len(alerts.get("alerts") or []))
    lines.extend([
        f"Risk analysis: {risk.get('status', 'unknown').replace('_', ' ').title()} ({len(findings)} findings)",
        f"Alerts: {alert_count}",
        f"Dashboard: {dashboard.get('status', 'unknown').replace('_', ' ').title()}",
        f"PDF report: {pdf.get('status', 'unknown').replace('_', ' ').title()}",
    ])
    if pdf.get("file"):
        lines.append(f"PDF file: {pdf['file']}")
    if pdf.get("error"):
        lines.append(f"PDF note: {pdf['error']}")
    lines.append(f"Summary JSON: {SUMMARY_PATH}")
    return "\n".join(lines)


class CookieAuditApp:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.running = False

        root.title("Cookie Consent Auditor")
        root.geometry("900x680")
        root.minsize(720, 540)
        root.protocol("WM_DELETE_WINDOW", self._handle_close)

        self.url_var = tk.StringVar()
        self.experiments_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Ready. Enter a website address to begin.")
        self._build_window()
        root.after(100, self._process_events)

    def _build_window(self):
        container = ttk.Frame(self.root, padding=22)
        container.pack(fill="both", expand=True)
        container.columnconfigure(0, weight=1)
        container.rowconfigure(6, weight=1)

        ttk.Label(
            container,
            text="Cookie Consent Auditor",
            font=("Segoe UI", 20, "bold"),
        ).grid(row=0, column=0, sticky="w")
        ttk.Label(
            container,
            text="Check a website for cookies, consent controls, and audit reports.",
        ).grid(row=1, column=0, sticky="w", pady=(4, 18))

        ttk.Label(container, text="Website URL").grid(row=2, column=0, sticky="w")
        self.url_entry = ttk.Entry(container, textvariable=self.url_var, font=("Segoe UI", 11))
        self.url_entry.grid(row=3, column=0, sticky="ew", pady=(6, 10))
        self.url_entry.bind("<Return>", lambda _event: self._start_audit())

        self.experiments_check = ttk.Checkbutton(
            container,
            text="Run consent choice experiments (opens separate browser sessions)",
            variable=self.experiments_var,
        )
        self.experiments_check.grid(row=4, column=0, sticky="w", pady=(0, 12))

        controls = ttk.Frame(container)
        controls.grid(row=5, column=0, sticky="new")
        controls.columnconfigure(1, weight=1)
        self.start_button = ttk.Button(
            controls,
            text="Start Audit",
            command=self._start_audit,
            default="active",
        )
        self.start_button.grid(row=0, column=0, sticky="w", padx=(0, 14))
        self.progress = ttk.Progressbar(controls, mode="indeterminate", length=260)
        self.progress.grid(row=0, column=1, sticky="ew")
        self.status_label = ttk.Label(controls, textvariable=self.status_var, wraplength=800)
        self.status_label.grid(row=1, column=0, columnspan=2, sticky="w", pady=(9, 12))

        results_frame = ttk.LabelFrame(container, text="Results", padding=10)
        results_frame.grid(row=6, column=0, sticky="nsew")
        results_frame.rowconfigure(0, weight=1)
        results_frame.columnconfigure(0, weight=1)
        self.results = tk.Text(
            results_frame,
            wrap="word",
            height=18,
            font=("Consolas", 10),
            borderwidth=0,
            padx=8,
            pady=8,
            state="disabled",
        )
        scrollbar = ttk.Scrollbar(results_frame, orient="vertical", command=self.results.yview)
        self.results.configure(yscrollcommand=scrollbar.set)
        self.results.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        self._show_results("Audit results will appear here when the scan finishes.")

    def _show_results(self, text):
        self.results.configure(state="normal")
        self.results.delete("1.0", "end")
        self.results.insert("1.0", text)
        self.results.configure(state="disabled")

    def _start_audit(self):
        if self.running:
            return
        try:
            url = normalize_url(self.url_var.get())
        except ValueError as error:
            self.status_var.set("Please check the website address and try again.")
            messagebox.showerror("Invalid website address", str(error), parent=self.root)
            self.url_entry.focus_set()
            return

        run_experiments = self.experiments_var.get()
        self.running = True
        self.start_button.configure(state="disabled")
        self.url_entry.configure(state="disabled")
        self.experiments_check.configure(state="disabled")
        self.progress.start(12)
        if run_experiments:
            self.status_var.set(
                "Audit running. Browser windows will open for the scans and consent experiments; keep them open until finished."
            )
        else:
            self.status_var.set(
                "Audit running. Browser windows will open for the scans; keep them open until finished."
            )
        self._show_results(f"Auditing {url}…\n\nPlease wait for the browser scans to finish.")
        threading.Thread(
            target=_audit_worker,
            args=(self.events, url, run_experiments),
            daemon=True,
            name="cookie-audit",
        ).start()

    def _process_events(self):
        try:
            while True:
                event, payload = self.events.get_nowait()
                self.running = False
                self.progress.stop()
                self.start_button.configure(state="normal")
                self.url_entry.configure(state="normal")
                self.experiments_check.configure(state="normal")
                if event == "success":
                    self.status_var.set("Audit finished.")
                    self._show_results(format_audit_results(payload))
                else:
                    self.status_var.set("The audit could not finish. See the details below.")
                    self._show_results(f"AUDIT ERROR\n{'=' * 56}\n{payload}")
        except queue.Empty:
            pass
        self.root.after(100, self._process_events)

    def _handle_close(self):
        if self.running:
            messagebox.showinfo(
                "Audit in progress",
                "Wait for the current audit to finish before closing this window.",
                parent=self.root,
            )
            return
        self.root.destroy()


def main():
    root = tk.Tk()
    CookieAuditApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

