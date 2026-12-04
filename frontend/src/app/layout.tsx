import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "Vigil: AI app testing",
  description: "Security, safety and quality testing for AI chatbots and LLM apps.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen">
        <header className="border-b border-zinc-200 bg-white">
          <nav className="mx-auto flex h-14 max-w-5xl items-center gap-8 px-6">
            <Link href="/" className="flex items-center gap-2 text-[15px] font-semibold text-zinc-900">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden>
                <path d="M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5l-8-3Z" fill="#4f46e5" />
                <path d="m8.5 12 2.5 2.5 4.5-5" stroke="#fff" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
              Vigil
            </Link>
            <div className="flex gap-6 text-sm text-zinc-500">
              <Link href="/" className="hover:text-zinc-900">New test</Link>
              <Link href="/history" className="hover:text-zinc-900">History</Link>
            </div>
          </nav>
        </header>
        <main className="mx-auto max-w-5xl px-6 py-10">{children}</main>
      </body>
    </html>
  );
}
