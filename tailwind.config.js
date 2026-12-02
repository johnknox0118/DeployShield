const v = (n) => `rgb(var(--${n}) / <alpha-value>)`;
/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  darkMode: ["class", '[data-theme="dark"]'],
  theme: {
    extend: {
      colors: {
        app: v("bg-app"), surface: v("bg-surface"), elevated: v("bg-elevated"),
        line: v("border"), fg: v("text-primary"), muted: v("text-secondary"),
        brand: v("brand"), info: v("info"), success: v("success"), warning: v("warning"), danger: v("danger"),
        sev: { critical: v("critical"), high: v("high"), medium: v("medium"), low: v("low") },
      },
      fontFamily: {
        sans: ["Inter", "Geist", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
      borderRadius: { ds: "12px" },
    },
  },
  plugins: [],
};
