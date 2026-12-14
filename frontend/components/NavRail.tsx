"use client";

import { BookOpen, Crosshair, Globe2, History, KeyRound, ListChecks, LogOut, Table2 } from "lucide-react";
import Image from "next/image";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { usePathname } from "next/navigation";
import { ThemeToggle } from "@/components/ThemeToggle";

const navItems = [
  { href: "/",         label: "Findings",  icon: <Table2 size={17} aria-hidden="true" /> },
  { href: "/customers",label: "Jobs",      icon: <Globe2 size={17} aria-hidden="true" /> },
  { href: "/targets",  label: "Targets",   icon: <Crosshair size={17} aria-hidden="true" /> },
  { href: "/profiles", label: "Auth Profiles", icon: <KeyRound size={17} aria-hidden="true" /> },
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
          {/* unoptimized: the Docker runtime image has no `sharp`, so
              next/image's /_next/image resize endpoint 400s in production. */}
          <Image
            src="/chaosjpg.jpg"
            alt=""
            width={38}
            height={38}
            className="brandLogo"
            priority
            unoptimized
          />
        </span>
        <div>
          <strong>Chaos</strong>
          <span>Security Scanner</span>
        </div>
      </div>

      <nav className="railNav">
        {navItems.map(({ href, label, icon }) => {
          const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
          return (
            <Link
              key={href}
              href={href}
              className={`railItem ${active ? "active" : ""}`}
            >
              {icon}
              {label}
            </Link>
          );
        })}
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
