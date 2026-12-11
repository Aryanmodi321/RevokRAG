// Small inline icons so no state is conveyed by color alone.
type Name = "check" | "cross" | "question" | "slash" | "plug" | "warn" | "clock" | "lock" | "info" | "spinner";

export function Icon({ name, size = 14, title }: { name: Name; size?: number; title?: string }) {
  const common = {
    width: size,
    height: size,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 2,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": title ? undefined : true,
    role: title ? "img" : undefined,
    className: name === "spinner" ? "icon spin" : "icon",
  };
  const t = title ? <title>{title}</title> : null;
  switch (name) {
    case "check":
      return <svg {...common}>{t}<path d="M3 8.5l3 3 7-7" /></svg>;
    case "cross":
      return <svg {...common}>{t}<path d="M4 4l8 8M12 4l-8 8" /></svg>;
    case "question":
      return <svg {...common}>{t}<path d="M5.5 6a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.4V10.5" /><circle cx="8" cy="13" r=".6" fill="currentColor" /></svg>;
    case "slash":
      return <svg {...common}>{t}<circle cx="8" cy="8" r="5.5" /><path d="M4 12l8-8" /></svg>;
    case "plug":
      return <svg {...common}>{t}<path d="M6 2v3M10 2v3M4.5 5h7v2.5a3.5 3.5 0 0 1-7 0zM8 11v3" /></svg>;
    case "warn":
      return <svg {...common}>{t}<path d="M8 2l6.5 11.5h-13z" /><path d="M8 6.5v3" /><circle cx="8" cy="11.6" r=".5" fill="currentColor" /></svg>;
    case "clock":
      return <svg {...common}>{t}<circle cx="8" cy="8" r="6" /><path d="M8 4.5V8l2.5 1.5" /></svg>;
    case "lock":
      return <svg {...common}>{t}<rect x="3.5" y="7" width="9" height="7" rx="1.5" /><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" /></svg>;
    case "info":
      return <svg {...common}>{t}<circle cx="8" cy="8" r="6" /><path d="M8 7.5v4" /><circle cx="8" cy="5" r=".5" fill="currentColor" /></svg>;
    case "spinner":
      return <svg {...common}>{t}<path d="M8 2a6 6 0 1 1-6 6" /></svg>;
  }
}
