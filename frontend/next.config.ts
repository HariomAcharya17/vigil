import type { NextConfig } from "next";

// On Vercel, the top-level rewrites in vercel.json send /api to the backend
// service before requests reach Next, so the proxy below is only for local dev
// and Docker.
const backend = process.env.VERCEL ? undefined : (process.env.VIGIL_BACKEND_URL ?? "http://localhost:8000");

const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  // The browser only talks to this origin; Next proxies /api to the backend,
  // so no CORS is needed and the backend can stay on a private network.
  async rewrites() {
    return backend ? [{ source: "/api/:path*", destination: `${backend}/api/:path*` }] : [];
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ],
      },
    ];
  },
};

export default nextConfig;
