/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#0D1117",
        sidebar: "#10151C",
        surface: "#151B23",
        elevated: "#1A222C",
        edge: "#28313D",
        ink: {
          DEFAULT: "#E2E8F0",
          secondary: "#929EAD",
          muted: "#687586",
        },
        accent: {
          DEFAULT: "#5B9E9A",
          hover: "#6EB2AE",
          muted: "#3B6A67",
        },
        semantic: {
          success: "#4EA87E",
          warning: "#C89A4B",
          critical: "#C95D5D",
          info: "#6D8FA8",
        },
      },
      fontFamily: {
        sans: [
          "Inter",
          "-apple-system",
          "BlinkMacSystemFont",
          '"Segoe UI"',
          "Roboto",
          "sans-serif",
        ],
        mono: [
          '"JetBrains Mono"',
          '"Cascadia Code"',
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
};
