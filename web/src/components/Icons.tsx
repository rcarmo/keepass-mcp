interface IconProps {
  size?: number;
}

export function FluentVaultIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="4" y="9" width="12" height="8" rx="2" />
      <path d="M7 9V6a3 3 0 0 1 6 0v3" />
      <circle cx="10" cy="13" r="1" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function FluentAllIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="3" y="3" width="6" height="6" rx="1.2" />
      <rect x="11" y="3" width="6" height="6" rx="1.2" />
      <rect x="3" y="11" width="6" height="6" rx="1.2" />
      <rect x="11" y="11" width="6" height="6" rx="1.2" />
    </svg>
  );
}

export function FluentOtpIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="10" cy="10.5" r="6.5" />
      <path d="M10 7v3.8l2.5 1.5" />
      <path d="M8 2.5h4" />
    </svg>
  );
}

export function FluentTokenIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <polygon points="10 2.5 16.5 6.2 16.5 13.8 10 17.5 3.5 13.8 3.5 6.2" />
      <circle cx="10" cy="10" r="2.3" />
    </svg>
  );
}

export function FluentKeyIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="7" cy="13" r="3.5" />
      <path d="M9.6 10.4L16.5 3.5" />
      <path d="M14 6l2.2 2.2" />
      <path d="M16 4l1.8 1.8" />
    </svg>
  );
}

export function FluentAuditIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M10 2.5l6.5 2.5v4.5c0 4.2-2.8 6.9-6.5 8-3.7-1.1-6.5-3.8-6.5-8V5L10 2.5z" />
      <path d="M7.5 10.2l1.8 1.8 3.4-3.6" />
    </svg>
  );
}

export function FluentTrashIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M4 5.5h12" />
      <path d="M8 5.5V3.8a.8.8 0 0 1 .8-.8h2.4a.8.8 0 0 1 .8.8v1.7" />
      <path d="M5.5 5.5l.8 10.7a1.3 1.3 0 0 0 1.3 1.3h4.8a1.3 1.3 0 0 0 1.3-1.3l.8-10.7" />
    </svg>
  );
}

export function FluentFolderIcon({ size = 14 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M2.8 5.5a1.5 1.5 0 0 1 1.5-1.5h3.6l1.7 1.8h6.1a1.5 1.5 0 0 1 1.5 1.5v7.2a1.5 1.5 0 0 1-1.5 1.5H4.3a1.5 1.5 0 0 1-1.5-1.5V5.5z" />
    </svg>
  );
}

export function FluentDatabaseIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <ellipse cx="10" cy="5" rx="6" ry="2.3" />
      <path d="M4 5v10c0 1.3 2.7 2.3 6 2.3s6-1 6-2.3V5" />
      <path d="M4 10c0 1.3 2.7 2.3 6 2.3s6-1 6-2.3" />
    </svg>
  );
}

export function FluentNoteIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="4" y="3" width="12" height="14" rx="1.6" />
      <path d="M7 7.5h6M7 10.5h6M7 13.5h3.8" />
    </svg>
  );
}

export function FluentLoginIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="10" cy="6.8" r="3" />
      <path d="M4.5 16.5a5.5 5.5 0 0 1 11 0" />
    </svg>
  );
}

export function FluentSearchIcon({ size = 14 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="8.8" cy="8.8" r="5.3" />
      <path d="M13 13l3.8 3.8" />
    </svg>
  );
}

export function FluentMenuIcon({ size = 18 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M4 6h16M4 12h16M4 18h16" />
    </svg>
  );
}

export function FluentAlertIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M12 3 2 20h20Z" />
      <path d="M12 10v4M12 17h.01" />
    </svg>
  );
}

export function KindFluentIcon({ kind, size = 15 }: { kind: string; size?: number }) {
  switch (kind) {
    case "service_token":
    case "api_key":
      return <FluentTokenIcon size={size} />;
    case "ssh_key":
    case "tls_cert":
    case "gpg_key":
    case "age_key":
      return <FluentKeyIcon size={size} />;
    case "database":
      return <FluentDatabaseIcon size={size} />;
    case "note":
      return <FluentNoteIcon size={size} />;
    default:
      return <FluentLoginIcon size={size} />;
  }
}
