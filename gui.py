import tkinter as tk
from tkinter import ttk, messagebox
from analyzer import analyze_email


class PhishingAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Phishing Email Analyzer")
        self.root.geometry("980x760")
        self.root.minsize(760, 600)
        self.root.configure(bg="#f3f6fb")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background="#f3f6fb")
        style.configure("TLabel", background="#f3f6fb", foreground="#172033", font=("Arial", 10))
        style.configure("Title.TLabel", font=("Arial", 22, "bold"), foreground="#173b70")
        style.configure("Sub.TLabel", font=("Arial", 10), foreground="#53627a")
        style.configure("TButton", font=("Arial", 10, "bold"), padding=9)
        style.configure("Analyze.TButton", background="#1769aa", foreground="white")
        style.map("Analyze.TButton", background=[("active", "#0f5188")])

        main = ttk.Frame(root, padding=22)
        main.pack(fill="both", expand=True)

        ttk.Label(main, text="🛡 Phishing Email Analyzer", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            main,
            text="Paste an email to identify common phishing warning signs.",
            style="Sub.TLabel"
        ).pack(anchor="w", pady=(4, 14))

        ttk.Label(main, text="Email content").pack(anchor="w")
        self.email_box = tk.Text(
            main, height=12, wrap="word", font=("Arial", 11),
            bg="white", fg="#172033", relief="solid", borderwidth=1,
            padx=10, pady=10
        )
        self.email_box.pack(fill="x", pady=(6, 10))

        buttons = ttk.Frame(main)
        buttons.pack(fill="x", pady=(0, 12))
        ttk.Button(buttons, text="Analyze Email", style="Analyze.TButton", command=self.analyze).pack(side="left")
        ttk.Button(buttons, text="Load Sample", command=self.load_sample).pack(side="left", padx=8)
        ttk.Button(buttons, text="Clear", command=self.clear).pack(side="left")

        ttk.Label(main, text="Analysis results").pack(anchor="w")
        self.result_box = tk.Text(
            main, height=17, wrap="word", font=("Arial", 10),
            bg="white", fg="#172033", relief="solid", borderwidth=1,
            padx=10, pady=10, state="disabled"
        )
        self.result_box.pack(fill="both", expand=True, pady=(6, 8))

        ttk.Label(
            main,
            text="Educational tool only. A low score does not guarantee that an email is safe.",
            style="Sub.TLabel"
        ).pack(anchor="w")

    def load_sample(self):
        sample = (
            "Dear Customer,\n\n"
            "URGENT: Your account will be suspended within 24 hours. "
            "Please verify your account and confirm your password immediately:\n"
            "http://secure-account-verify.example.com/login\n\n"
            "Failure to act now may result in your account being closed.\n\n"
            "Thank you,\nAccount Security Team"
        )
        self.email_box.delete("1.0", "end")
        self.email_box.insert("1.0", sample)

    def clear(self):
        self.email_box.delete("1.0", "end")
        self.set_results("Paste an email and click Analyze Email.")

    def set_results(self, content, level=None):
        self.result_box.configure(state="normal")
        self.result_box.delete("1.0", "end")
        self.result_box.insert("1.0", content)
        self.result_box.tag_configure("high", foreground="#b42318")
        self.result_box.tag_configure("medium", foreground="#b54708")
        self.result_box.tag_configure("low", foreground="#067647")
        if level:
            self.result_box.tag_add(level.lower(), "1.0", "2.0")
        self.result_box.configure(state="disabled")

    def analyze(self):
        email_text = self.email_box.get("1.0", "end").strip()
        if not email_text:
            messagebox.showwarning("Missing email", "Please paste an email first.")
            return

        result = analyze_email(email_text)
        lines = [
            f"RISK LEVEL: {result['level'].upper()}",
            f"Risk score: {result['score']} / 100",
            f"Indicators detected: {len(result['indicators'])}",
            "",
            "DETECTED WARNING SIGNS"
        ]

        if result["indicators"]:
            for item in result["indicators"]:
                lines.append(f"\n• {item['category']} (+{item['points']} points)")
                for match in item["matches"]:
                    lines.append(f"    - {match}")
        else:
            lines.append("No matching warning signs were found.")

        lines.extend(["", "SUSPICIOUS LINKS"])
        if result["suspicious_urls"]:
            for item in result["suspicious_urls"]:
                lines.append(f"• {item['url']}")
                for reason in item["reasons"]:
                    lines.append(f"    - {reason}")
        else:
            lines.append("No suspicious URL patterns detected.")

        lines.extend(["", "RECOMMENDATION"])
        if result["level"] == "High":
            lines.append("Do not click links or share passwords/codes. Contact the organization through its official website or phone number.")
        elif result["level"] == "Medium":
            lines.append("Be careful. Verify the sender and links using a separate trusted channel.")
        else:
            lines.append("Few common warning signs were found, but this does not prove the email is safe.")

        lines.extend([
            "",
            "HOW TO READ THE SCORE",
            "0–29: Low | 30–59: Medium | 60–100: High",
            "",
            "This is a rule-based educational checker. It can make mistakes."
        ])
        self.set_results("\n".join(lines), result["level"])


if __name__ == "__main__":
    window = tk.Tk()
    app = PhishingAnalyzerApp(window)
    window.mainloop()
