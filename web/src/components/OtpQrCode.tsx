import { useMemo, useState } from "preact/hooks";
import { encode } from "uqr";
import { copyToClipboard } from "../api";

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
 * Small self-contained Preact QR Code component for enrolling or inspecting TOTP tokens.
 * Renders a crisp vector SVG QR matrix inside a high-contrast quiet-zone frame
 * so mobile authenticator cameras scan reliably in both light and dark OS themes.
 */
export function OtpQrCode({
  uriOrSecret,
  issuer,
  account,
  size = 176,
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
      <div class="alert-box alert-warning">
        Enter a valid Base32 secret (A–Z, 2–7) or <code>otpauth://totp/...</code> URI to render a QR code.
      </div>
    );
  }

  const copyUri = async () => {
    await copyToClipboard(normalizedUri);
    onCopy?.("Copied otpauth:// URI");
  };

  return (
    <div class="otp-qr-panel">
      <div class="otp-qr-pad" title="Scan with your Authenticator app">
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
          <div style={{ fontWeight: 600, fontSize: "13.5px" }}>
            {issuer ? `${issuer}` : "Authenticator Token"}
          </div>
          {account && (
            <div class="mono" style={{ color: "var(--colorNeutralForeground3)", fontSize: "12px" }}>
              {account}
            </div>
          )}
        </div>

        <div class="form-hint">
          Scan this QR code with any TOTP app (Ente Auth, Aegis, 1Password, Raivo, Google/Microsoft Authenticator) to enroll 2FA.
        </div>

        <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
          <button type="button" class="f-btn f-btn-sm" onClick={copyUri}>
            Copy otpauth:// URI
          </button>
          <button
            type="button"
            class="f-btn f-btn-sm f-btn-subtle"
            onClick={() => setShowRawUri((v) => !v)}
          >
            {showRawUri ? "Hide URI" : "Inspect URI"}
          </button>
        </div>

        {showRawUri && (
          <div
            class="field-value-box mono"
            style={{ fontSize: "11.5px", wordBreak: "break-all", userSelect: "all" }}
          >
            {normalizedUri}
          </div>
        )}
      </div>
    </div>
  );
}
