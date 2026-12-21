import { useEffect, useState } from "preact/hooks";
import { api, copyToClipboard, type OTPCodeResult } from "../api";
import { OtpQrCode } from "./OtpQrCode";

interface OtpLiveCardProps {
  uuid: string;
  onToast: (msg: string) => void;
}

function formatOtpCode(code: string): string {
  if (code.length === 6) {
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }
  if (code.length === 8) {
    return `${code.slice(0, 4)} ${code.slice(4)}`;
  }
  return code;
}

export function OtpLiveCard({ uuid, onToast }: OtpLiveCardProps) {
  const [otp, setOtp] = useState<OTPCodeResult | null>(null);
  const [remaining, setRemaining] = useState<number>(30);
  const [showQr, setShowQr] = useState(false);
  const [qrUri, setQrUri] = useState<string>("");
  const [err, setErr] = useState<string>("");

  const loadOtp = async (withQr = false) => {
    try {
      const res = await api.getOtp(uuid, withQr);
      setOtp(res);
      setRemaining(res.remaining_seconds);
      if (res.otpauth_uri) {
        setQrUri(res.otpauth_uri);
      }
      setErr("");
    } catch (e: any) {
      setErr(e?.message || "Failed to load OTP");
    }
  };

  useEffect(() => {
    setShowQr(false);
    setQrUri("");
    loadOtp(false);
  }, [uuid]);

  useEffect(() => {
    if (!otp) return;
    const timer = window.setInterval(() => {
      setRemaining((prev) => {
        if (prev <= 1) {
          void loadOtp(showQr);
          return otp.period || 30;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [otp, uuid, showQr]);

  const toggleQr = async () => {
    const next = !showQr;
    setShowQr(next);
    if (next && !qrUri) {
      await loadOtp(true);
    }
  };

  const copyCode = async () => {
    if (!otp) return;
    await copyToClipboard(otp.code);
    onToast("Copied TOTP code");
  };

  if (err) {
    return (
      <div class="f-card">
        <div class="alert-box alert-danger">OTP Error: {err}</div>
      </div>
    );
  }

  if (!otp) {
    return null;
  }

  const period = otp.period || 30;
  const pct = Math.max(0, Math.min(100, (remaining / period) * 100));

  return (
    <div class="f-card">
      <div class="f-card-header" style={{ marginBottom: "8px" }}>
        <div>
          <h3 class="f-card-title">One-Time Password (TOTP)</h3>
          <span class="form-hint">
            {otp.algorithm} · {otp.digits} digits · {period}s window
          </span>
        </div>
        <span class={`f-badge ${remaining <= 5 ? "f-badge-warning" : "f-badge-brand"}`}>
          {remaining}s left
        </span>
      </div>

      <div class="otp-live-row">
        <div class="otp-digits" onClick={copyCode} style={{ cursor: "pointer" }} title="Click to copy">
          {formatOtpCode(otp.code)}
        </div>
        <div style={{ display: "flex", gap: "8px" }}>
          <button type="button" class="f-btn f-btn-primary" onClick={copyCode}>
            Copy Code
          </button>
          <button type="button" class="f-btn" onClick={toggleQr}>
            {showQr ? "Hide QR Code" : "QR Code"}
          </button>
        </div>
      </div>

      <div class="otp-progress-track">
        <div
          class={`otp-progress-fill ${remaining <= 5 ? "expiring" : ""}`}
          style={{ width: `${pct}%` }}
        />
      </div>

      {showQr && qrUri && (
        <OtpQrCode
          uriOrSecret={qrUri}
          issuer={otp.issuer}
          account={otp.account}
          onCopy={onToast}
        />
      )}
    </div>
  );
}
