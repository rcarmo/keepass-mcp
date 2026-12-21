import { useEffect, useState } from "preact/hooks";
import { api, copyToClipboard, type OTPCodeResult } from "../api";
import { FluentAlertIcon } from "./Icons";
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
    void loadOtp(false);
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
      <section class="section">
        <div class="notice bad" role="alert">
          <FluentAlertIcon size={16} />
          <span class="notice-body">OTP error: {err}</span>
        </div>
      </section>
    );
  }

  if (!otp) {
    return null;
  }

  const period = otp.period || 30;
  const pct = Math.max(0, Math.min(100, (remaining / period) * 100));

  return (
    <section class="section" aria-labelledby="otp-section-heading">
      <div class="section-head">
        <h3 id="otp-section-heading">One-time password</h3>
        <span class="form-hint">
          {otp.algorithm} · {otp.digits} digits · {remaining}s remaining
        </span>
      </div>

      <div class="otp-block">
        <div class="otp-live-row">
          <div class="otp-digits mono" onClick={copyCode} title="Click to copy code">
            {formatOtpCode(otp.code)}
          </div>
          <div style={{ display: "flex", gap: "0.4rem" }}>
            <button type="button" class="primary sm" onClick={copyCode}>
              Copy code
            </button>
            <button
              type="button"
              class="quiet sm"
              aria-expanded={showQr}
              onClick={toggleQr}
            >
              {showQr ? "Hide QR code" : "QR code"}
            </button>
          </div>
        </div>

        <div class="meter" role="progressbar" aria-valuemin={0} aria-valuemax={period} aria-valuenow={remaining}>
          <i class={remaining <= 5 ? "expiring" : ""} style={{ width: `${pct}%` }} />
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
    </section>
  );
}
