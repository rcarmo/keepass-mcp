import { describe, expect, test } from "bun:test";
import { renderToString } from "preact-render-to-string";
import { normalizeOtpAuthUri, OtpQrCode } from "./OtpQrCode";

describe("OtpQrCode & normalizeOtpAuthUri", () => {
  test("normalizes raw Base32 secret with spaces/hyphens into canonical otpauth:// URI", () => {
    const uri = normalizeOtpAuthUri("jbsw y3dp-ehpk 3pxp==", "GitHub", "ada@example.com");
    expect(uri).not.toBeNull();
    expect(uri!).toStartWith("otpauth://totp/GitHub%3Aada%40example.com?");
    expect(uri!).toContain("secret=JBSWY3DPEHPK3PXP");
    expect(uri!).toContain("issuer=GitHub");
  });

  test("preserves existing otpauth:// URI verbatim", () => {
    const raw = "otpauth://totp/Cloudflare:ops?secret=JBSWY3DPEHPK3PXP&digits=6&period=30";
    expect(normalizeOtpAuthUri(raw)).toBe(raw);
  });

  test("rejects non-Base32 input", () => {
    expect(normalizeOtpAuthUri("not-base32-1890!")).toBeNull();
  });

  test("renders SVG QR code matrix for valid OTP URI", () => {
    const html = renderToString(
      <OtpQrCode
        uriOrSecret="JBSWY3DPEHPK3PXP"
        issuer="GitHub"
        account="ada@example.com"
      />
    );
    expect(html).toContain("<svg");
    expect(html).toContain("otp-qr-pad");
    expect(html).toContain("GitHub");
    expect(html).toContain("ada@example.com");
  });
});
