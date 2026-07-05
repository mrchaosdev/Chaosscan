"use client";

import { BookOpen, Globe2, History, ListChecks, LogOut, ShieldCheck, Table2 } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { usePathname } from "next/navigation";
import { ThemeToggle } from "@/components/ThemeToggle";

const navItems = [
  { href: "/",         label: "Findings",  icon: <Table2 size={17} aria-hidden="true" /> },
  { href: "/customers",label: "Jobs",      icon: <Globe2 size={17} aria-hidden="true" /> },
  { href: "/history",  label: "History",   icon: <History size={17} aria-hidden="true" /> },
  { href: "/rules",    label: "Rules",     icon: <ListChecks size={17} aria-hidden="true" /> },
  { href: "/guide",    label: "Guide",     icon: <BookOpen size={17} aria-hidden="true" /> },
];

export function NavRail({ bottom }: { bottom?: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();

  async function handleLogout() {
    await fetch("/api/auth/logout", { method: "POST" });
    router.replace("/login");
    router.refresh();
  }

  return (
    <aside className="navRail" aria-label="Workspace navigation">
      <div className="brandBlock">
        <span className="brandIcon">
          <ShieldCheck size={21} aria-hidden="true" />
        </span>
        <div>
          <strong>Chaos</strong>
          <span>Security Scanner</span>
        </div>
      </div>

      <nav className="railNav">
        {navItems.map(({ href, label, icon }) => (
          <Link
            key={href}
            href={href}
            className={`railItem ${pathname === href ? "active" : ""}`}
          >
            {icon}
            {label}
          </Link>
        ))}
      </nav>

      <div className="railBottom">
        {bottom}
        <ThemeToggle />
        <button
          type="button"
          className="railLogout"
          onClick={handleLogout}
          title="Sign out"
        >
          <LogOut size={15} aria-hidden="true" />
          Sign out
        </button>
      </div>
    </aside>
  );
}
