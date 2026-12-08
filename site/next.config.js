/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  async redirects() {
    return [
      {
        // Keeps the download link on our own domain. Visitors never
        // see "github.com" — they just get the file.
        source: "/download",
        destination:
          "https://github.com/zyronclipstudio-blip/OPOSITE/releases/latest/download/OPOSITE.zip",
        permanent: false,
      },
    ];
  },
};

module.exports = nextConfig;
