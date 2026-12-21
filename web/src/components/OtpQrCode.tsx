import { useMemo, useState } from "preact/hooks";
import { encode } from "uqr";
import { copyToClipboard } from "../api";
import { FluentAlertIcon } from "./Icons";

export interface OtpQrCodeProps {
  /** Full otpauth://totp/... URI or raw Base32 secret */
  uriOrSecret: string;
  issuer?: string;
  account?: string;
  size?: number;
  onCopy?: (label: string) => void;
}

/**
 * Builds a canonical otpauth://totp/... URI when given a raw Base32 secret,
 * or returns the trimmed otpauth:// URI directly.
 */
export function normalizeOtpAuthUri(raw: string, issuer?: string, account?: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^otpauth:\/\//i.test(trimmed)) {
    return trimmed;
  }
  const cleanSecret = trimmed.toUpperCase().replace(/[\s\-=]+/g, "");
  if (!/^[A-Z2-7]{8,}$/.test(cleanSecret)) {
    return null;
  }
  const cleanIssuer = (issuer || "KeePass").trim();
  const cleanAccount = (account || "account").trim();
  const label = encodeURIComponent(`${cleanIssuer}:${cleanAccount}`);
  const params = new URLSearchParams({
    secret: cleanSecret,
    issuer: cleanIssuer,
    algorithm: "SHA1",
    digits: "6",
    period: "30",
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

/**
 * Self-contained Preact QR Code component for enrolling or inspecting TOTP tokens.
 * Renders a crisp vector SVG QR matrix inside a high-contrast white quiet-zone pad
 * so mobile authenticator cameras scan reliably in both light and dark OS themes.
 */
export function OtpQrCode({
  uriOrSecret,
  issuer,
  account,
  size = 164,
  onCopy,
}: OtpQrCodeProps) {
  const [showRawUri, setShowRawUri] = useState(false);

  const normalizedUri = useMemo(
    () => normalizeOtpAuthUri(uriOrSecret, issuer, account),
    [uriOrSecret, issuer, account]
  );

  const qrSvgData = useMemo(() => {
    if (!normalizedUri) return null;
    try {
      const matrix = encode(normalizedUri, { ecc: "M", border: 2 });
      let d = "";
      for (let y = 0; y < matrix.size; y++) {
        const row = matrix.data[y];
        if (!row) continue;
        for (let x = 0; x < matrix.size; x++) {
          if (row[x]) {
            d += `M${x} ${y}h1v1h-1z`;
          }
        }
      }
      return { gridSize: matrix.size, pathData: d };
    } catch {
      return null;
    }
  }, [normalizedUri]);

  if (!normalizedUri || !qrSvgData) {
    return (
      <div class="notice" role="status">
        <FluentAlertIcon size={16} />
        <span class="notice-body">
          Enter a valid Base32 secret (A–Z, 2–7) or <code>otpauth://totp/…</code> URI to render a QR code.
        </span>
      </div>
    );
  }

  const copyUri = async () => {
    await copyToClipboard(normalizedUri);
    onCopy?.("Copied otpauth:// URI");
  };

  return (
    <div class="otp-qr-panel">
      <div class="otp-qr-pad" title="Scan with your authenticator app">
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${qrSvgData.gridSize} ${qrSvgData.gridSize}`}
          shape-rendering="crispEdges"
          role="img"
          aria-label={`TOTP QR code for ${issuer || "issuer"} ${account || ""}`.trim()}
        >
          <rect width={qrSvgData.gridSize} height={qrSvgData.gridSize} fill="#ffffff" />
          <path d={qrSvgData.pathData} fill="#000000" />
        </svg>
      </div>

      <div class="otp-qr-meta">
        <div>
          <div style={{ fontWeight: 600 }}>
            {issuer ? `${issuer}` : "Authenticator token"}
          </div>
          {account && <div class="mono muted">{account}</div>}
        </div>

        <p class="form-hint">
          Scan with any TOTP app (Ente Auth, Aegis, 1Password, Raivo, Google or Microsoft Authenticator) to enroll 2FA.
        </p>

        <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
          <button type="button" class="quiet sm" onClick={copyUri}>
            Copy otpauth:// URI
          </button>
          <button
            type="button"
            class="sm"
            onClick={() => setShowRawUri((v) => !v)}
          >
            {showRawUri ? "Hide URI" : "Inspect URI"}
          </button>
        </div>

        {showRawUri && (
          <pre class="notes-block" style={{ fontSize: "12px", userSelect: "all" }}>
            {normalizedUri}
          </pre>
        )}
      </div>
    </div>
  );
}
