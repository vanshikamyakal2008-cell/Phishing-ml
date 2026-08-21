/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        security: {
          accent: '#06b6d4',  // Cyan accent
          bg: '#09090b',      // Dark black background
          card: '#18181b',    // Zinc 900 card
          border: '#27272a',  // Zinc 800 border
          safe: '#10b981',    // Green
          warning: '#f59e0b', // Yellow
          danger: '#ef4444',  // Red
        }
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
      }
    },
  },
  plugins: [],
}
