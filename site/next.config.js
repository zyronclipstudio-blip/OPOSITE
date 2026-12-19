/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Static export lets the existing FastAPI service serve the website and API
  // from one Railway service and one origin.
  output: "export",
  trailingSlash: true,
};

module.exports = nextConfig;
