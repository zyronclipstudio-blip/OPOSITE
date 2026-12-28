/** @type {import('next').NextConfig} */

// Vercel hosts the static frontend; its browser API calls go to Railway.
// The bundled Railway site keeps its existing same-origin API behaviour.
const railwayApiOrigin = "https://oposite-backend-production.up.railway.app";
const apiOrigin =
  process.env.NEXT_PUBLIC_API_URL ||
  (process.env.VERCEL === "1" ? railwayApiOrigin : "");

const nextConfig = {
  reactStrictMode: true,
  env: {
    NEXT_PUBLIC_API_URL: apiOrigin,
  },
  output: "export",
  trailingSlash: true,
};

module.exports = nextConfig;
