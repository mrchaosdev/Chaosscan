import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Chaos — Web Security Scanner",
  description: "Chaos is an authorized web application security scanning platform."
};

// Applied before paint to prevent a light/dark flash. Dark is the default.
const themeScript = `(function(){try{var t=localStorage.getItem('chaos-theme');if(t==='light'){document.documentElement.setAttribute('data-theme','light');}else{document.documentElement.setAttribute('data-theme','dark');}}catch(e){document.documentElement.setAttribute('data-theme','dark');}})();`;

export default function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
