import type { Metadata } from "next";

import "./globals.css";

export const metadata: Metadata = {
  title: "PQ-UPI · post-quantum payment console",
  description:
    "Live visualisation of a UPI transfer secured with hybrid X25519 + ML-KEM key establishment and composite ECDSA + ML-DSA signatures.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
