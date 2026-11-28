/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "#070B14",
          surface: "#0D1322",
          panel: "#111A2E",
          border: "#1E293B",
          blue: "#3B82F6",
          cyan: "#06B6D4",
          green: "#10B981",
          amber: "#F59E0B",
          red: "#EF4444",
          muted: "#94A3B8",
        },
      },
    },
  },
  plugins: [],
};
