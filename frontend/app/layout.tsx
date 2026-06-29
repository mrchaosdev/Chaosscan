import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "RuleScan",
  description: "Authorized web security scanning workspace"
};

export default function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="vi">
      <body>{children}</body>
    </html>
  );
}
